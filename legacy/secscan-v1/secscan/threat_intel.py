"""실시간 위협 정보: NVD CVE API 2.0 + CISA KEV 피드, SQLite 로컬 캐싱.

- NVD: CWE별로 최근 N일(기본 14일) 공개된 CVE를 조회해 건수·CVSS 통계·상위 CVE를 요약한다.
- KEV: CISA '실제 악용 중인 취약점' 목록에서 CWE별 등재 건수와 최근 180일 신규 등재 건수를 센다.
- 캐시 TTL(기본 24h) 안에서는 네트워크를 쓰지 않고, 조회 실패 시 만료된 캐시(stale)로 대체한다.
표준 라이브러리만 사용해 CI 러너에서 추가 설치 없이 동작한다.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from secscan.models import ThreatInfo

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_RECENT_DAYS = 180
TOP_CVES = 5
USER_AGENT = "secscan-prototype/0.1"

Fetcher = Callable[[str], Any]


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: float = 30.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (고정된 https URL)
        return json.loads(resp.read().decode("utf-8"))


def _cvss_of(cve: dict) -> tuple[float | None, str]:
    """CVSS v4.0 → v3.1 → v3.0 → v2 순으로 점수/등급을 고른다."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            data = m.get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or m.get("baseSeverity") or ""
            if score is not None:
                return float(score), sev.lower()
    return None, ""


def summarize_nvd(payload: dict, cwe: str, window_days: int, kev_ids: set[str] | None = None) -> dict:
    kev_ids = kev_ids or set()
    items = []
    for vuln in payload.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        score, sev = _cvss_of(cve)
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        cve_id = cve.get("id", "")
        items.append({
            "id": cve_id,
            "cvss": score,
            "severity": sev,
            "published": cve.get("published", "")[:10],
            "description": desc[:220] + ("…" if len(desc) > 220 else ""),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "kev": cve_id in kev_ids,
        })
    scores = [i["cvss"] for i in items if i["cvss"] is not None]
    items.sort(key=lambda i: (i["kev"], i["cvss"] or 0, i["published"]), reverse=True)
    return {
        "cwe": cwe,
        "window_days": window_days,
        "recent_cve_count": int(payload.get("totalResults", len(items))),
        "max_cvss": max(scores) if scores else None,
        "avg_cvss": round(sum(scores) / len(scores), 2) if scores else None,
        "critical_count": sum(1 for s in scores if s >= 9.0),
        "top_cves": items[:TOP_CVES],
    }


def summarize_kev(payload: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=KEV_RECENT_DAYS)).date().isoformat()
    by_cwe: dict[str, dict] = {}
    ids: list[str] = []
    for v in payload.get("vulnerabilities", []):
        ids.append(v.get("cveID", ""))
        entry = {
            "id": v.get("cveID", ""),
            "name": v.get("vulnerabilityName", ""),
            "date_added": v.get("dateAdded", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
        }
        for cwe in v.get("cwes", []) or []:
            b = by_cwe.setdefault(cwe, {"total": 0, "recent": 0, "latest": []})
            b["total"] += 1
            if entry["date_added"] >= cutoff:
                b["recent"] += 1
            b["latest"].append(entry)
    for b in by_cwe.values():
        b["latest"] = sorted(b["latest"], key=lambda e: e["date_added"], reverse=True)[:3]
    return {"by_cwe": by_cwe, "ids": ids, "catalog_version": payload.get("catalogVersion", "")}


class _Cache:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.conn.execute("CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, fetched_at REAL, payload TEXT)")

    def get(self, key: str) -> tuple[float, Any] | None:
        with self.lock:
            row = self.conn.execute("SELECT fetched_at, payload FROM cache WHERE key = ?", (key,)).fetchone()
        return (row[0], json.loads(row[1])) if row else None

    def put(self, key: str, payload: Any) -> float:
        now = time.time()
        with self.lock, self.conn:
            self.conn.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (key, now, json.dumps(payload)))
        return now


class ThreatIntel:
    def __init__(
        self,
        cache_dir: str | Path = ".secscan-cache",
        *,
        ttl_hours: float = 24,
        window_days: int = 14,
        offline: bool = False,
        api_key: str | None = None,
        fetcher: Fetcher | None = None,
        timeout: float = 30.0,
    ):
        self.cache = _Cache(Path(cache_dir) / "threat_intel.sqlite")
        self.ttl = ttl_hours * 3600
        self.window_days = window_days
        self.offline = offline
        self.api_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "").strip() or None
        self.timeout = timeout
        self._fetch = fetcher or self._default_fetch
        # NVD 무키 호출 한도: 30초에 5회 → 요청 간 6.5초 간격 (키가 있으면 30초에 50회)
        self._min_interval = 0.7 if self.api_key else 6.5
        self._last_nvd_call = 0.0
        self.notes: list[str] = []

    def _default_fetch(self, url: str) -> Any:
        headers = {"apiKey": self.api_key} if self.api_key and url.startswith(NVD_URL) else None
        return _http_get_json(url, headers, self.timeout)

    def _cached(self, key: str, loader: Callable[[], Any]) -> tuple[Any | None, str, float | None]:
        hit = self.cache.get(key)
        if hit and (self.offline or time.time() - hit[0] < self.ttl):
            return hit[1], "cache", hit[0]
        if self.offline:
            return None, "offline", None
        try:
            data = loader()
        except Exception as exc:  # 네트워크/파싱 오류 → stale 캐시로 대체
            if hit:
                self.notes.append(f"{key} 실시간 조회 실패({type(exc).__name__}) — 만료된 캐시 사용")
                return hit[1], "stale-cache", hit[0]
            self.notes.append(f"{key} 실시간 조회 실패({type(exc).__name__}) — 위협 정보 없이 진행")
            return None, "unavailable", None
        return data, "live", self.cache.put(key, data)

    def _load_kev(self) -> dict:
        return summarize_kev(self._fetch(KEV_URL))

    def _load_nvd(self, cwe: str, kev_ids: set[str]) -> dict:
        wait = self._min_interval - (time.monotonic() - self._last_nvd_call)
        if self._last_nvd_call and wait > 0:
            time.sleep(wait)
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=self.window_days)
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        query = urllib.parse.urlencode({
            "cweId": cwe,
            "pubStartDate": start.strftime(fmt),
            "pubEndDate": end.strftime(fmt),
            "resultsPerPage": 2000,
        })
        try:
            payload = self._fetch(f"{NVD_URL}?{query}")
        finally:
            self._last_nvd_call = time.monotonic()
        return summarize_nvd(payload, cwe, self.window_days, kev_ids)

    def lookup(self, cwes: list[str]) -> dict[str, ThreatInfo]:
        self.notes = []
        kev, kev_source, _ = self._cached("kev", self._load_kev)
        kev_ids = set(kev["ids"]) if kev else set()
        out: dict[str, ThreatInfo] = {}
        for cwe in cwes:
            nvd, source, fetched = self._cached(f"nvd:{cwe}:{self.window_days}d", lambda c=cwe: self._load_nvd(c, kev_ids))
            info = ThreatInfo(cwe=cwe, source=source, fetched_at=fetched, window_days=self.window_days)
            if nvd:
                for k in ("recent_cve_count", "max_cvss", "avg_cvss", "critical_count", "top_cves"):
                    setattr(info, k, nvd[k])
            if kev:
                b = kev["by_cwe"].get(cwe, {})
                info.kev_total, info.kev_recent, info.kev_latest = b.get("total", 0), b.get("recent", 0), b.get("latest", [])
            if kev_source in ("unavailable", "offline") and source not in ("unavailable", "offline"):
                info.source = f"{source} (KEV {kev_source})"
            out[cwe] = info
        return out


def to_jsonable(intel: dict[str, ThreatInfo]) -> dict[str, dict]:
    return {k: asdict(v) for k, v in intel.items()}
