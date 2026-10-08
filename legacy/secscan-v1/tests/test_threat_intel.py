from datetime import datetime, timezone

from secscan.threat_intel import KEV_URL, NVD_URL, ThreatIntel, summarize_kev, summarize_nvd

NOW = datetime(2026, 9, 23, tzinfo=timezone.utc)

NVD_PAYLOAD = {
    "totalResults": 3,
    "vulnerabilities": [
        {"cve": {"id": "CVE-2026-0001", "published": "2026-09-20T10:00:00.000",
                 "descriptions": [{"lang": "en", "value": "SQLi in foo"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        {"cve": {"id": "CVE-2026-0002", "published": "2026-09-21T10:00:00.000",
                 "descriptions": [{"lang": "en", "value": "SQLi in bar"}],
                 "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 6.0, "baseSeverity": "MEDIUM"}}]}}},
        {"cve": {"id": "CVE-2026-0003", "published": "2026-09-22T10:00:00.000", "descriptions": [], "metrics": {}}},
    ],
}
KEV_PAYLOAD = {
    "catalogVersion": "2026.09.22",
    "vulnerabilities": [
        {"cveID": "CVE-2026-0002", "dateAdded": "2026-09-01", "cwes": ["CWE-89"], "vulnerabilityName": "Bar SQLi",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2020-1111", "dateAdded": "2021-01-01", "cwes": ["CWE-89"], "vulnerabilityName": "Old"},
        {"cveID": "CVE-2026-0009", "dateAdded": "2026-08-01", "cwes": ["CWE-78"], "vulnerabilityName": "Cmd"},
    ],
}


def test_summarize_nvd_stats_and_kev_priority():
    s = summarize_nvd(NVD_PAYLOAD, "CWE-89", 14, kev_ids={"CVE-2026-0002"})
    assert s["recent_cve_count"] == 3
    assert s["max_cvss"] == 9.8 and s["avg_cvss"] == 7.9 and s["critical_count"] == 1
    assert s["top_cves"][0]["id"] == "CVE-2026-0002" and s["top_cves"][0]["kev"]  # KEV 등재 CVE 우선


def test_summarize_kev_recent_window():
    k = summarize_kev(KEV_PAYLOAD, now=NOW)
    assert k["by_cwe"]["CWE-89"]["total"] == 2
    assert k["by_cwe"]["CWE-89"]["recent"] == 1
    assert k["by_cwe"]["CWE-89"]["latest"][0]["ransomware"] is True


class FakeFetch:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, url):
        self.calls.append(url)
        if self.fail:
            raise TimeoutError("network down")
        return KEV_PAYLOAD if url == KEV_URL else NVD_PAYLOAD


def test_lookup_uses_cache_then_stale_on_failure(tmp_path):
    fetch = FakeFetch()
    ti = ThreatIntel(tmp_path, fetcher=fetch, api_key="k")
    ti._min_interval = 0
    info = ti.lookup(["CWE-89"])["CWE-89"]
    assert info.source == "live" and info.recent_cve_count == 3 and info.kev_total == 2
    assert any(c.startswith(NVD_URL) and "cweId=CWE-89" in c for c in fetch.calls)

    n = len(fetch.calls)
    assert ti.lookup(["CWE-89"])["CWE-89"].source == "cache"
    assert len(fetch.calls) == n  # TTL 내 재조회 없음

    stale = ThreatIntel(tmp_path, fetcher=FakeFetch(fail=True), ttl_hours=0, api_key="k")
    info = stale.lookup(["CWE-89"])["CWE-89"]
    assert info.source == "stale-cache" and info.recent_cve_count == 3
    assert any("만료된 캐시" in note for note in stale.notes)


def test_lookup_unavailable_and_offline(tmp_path):
    ti = ThreatIntel(tmp_path / "a", fetcher=FakeFetch(fail=True), api_key="k")
    assert ti.lookup(["CWE-78"])["CWE-78"].source == "unavailable"
    off = ThreatIntel(tmp_path / "b", fetcher=FakeFetch(), offline=True)
    assert off.lookup(["CWE-78"])["CWE-78"].source == "offline"
