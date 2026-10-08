"""스캔 엔진: 파일 수집 → (선택적) 대상 축소 → 룰 매칭 → 위협 정보 반영 → 게이트 판정."""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from secscan.cwe import CATALOG
from secscan.models import Finding, ScanResult, escalate, sev_rank
from secscan.rules import CONFIG, JAVA, JS, PY, is_placeholder, rules_for

if TYPE_CHECKING:
    from secscan.ai import Advisor
    from secscan.threat_intel import ThreatIntel

DEFAULT_EXCLUDES = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target",
    ".secscan-cache", ".idea", ".vscode", ".pytest_cache", ".mypy_cache", ".tox",
})
LANG_BY_EXT = {
    ".py": PY,
    ".js": JS, ".jsx": JS, ".ts": JS, ".tsx": JS, ".mjs": JS, ".cjs": JS,
    ".java": JAVA,
    ".yml": CONFIG, ".yaml": CONFIG, ".json": CONFIG, ".properties": CONFIG, ".xml": CONFIG,
    ".ini": CONFIG, ".cfg": CONFIG, ".toml": CONFIG, ".conf": CONFIG, ".env": CONFIG,
}
MAX_FILE_BYTES = 1_000_000
SUPPRESS_TOKENS = ("secscan:ignore", "nosec")
_COMMENT_PREFIX = {PY: ("#",), JS: ("//", "/*", "*"), JAVA: ("//", "/*", "*"), CONFIG: ()}

# 심각도 상향 기준: 최근 180일 내 CISA KEV에 같은 CWE의 CVE가 5건 이상 새로 등재됐거나(실제 악용 추세),
# 최근 NVD CVE 평균 CVSS가 9.0 이상이면 한 단계 올린다.
KEV_ESCALATION_MIN = 5
AVG_CVSS_ESCALATION = 9.0


def language_of(path: str) -> str | None:
    name = PurePosixPath(path).name.lower()
    if name == ".env" or name.startswith(".env."):
        return CONFIG
    return LANG_BY_EXT.get(PurePosixPath(name).suffix)


def _is_excluded(rel: str, excludes: frozenset[str], extra: tuple[str, ...]) -> bool:
    parts = PurePosixPath(rel).parts
    if any(p in excludes for p in parts[:-1]):
        return True
    return any(rel == e or rel.startswith(e.rstrip("/") + "/") for e in extra)


def iter_repo_files(root: Path, exclude: tuple[str, ...] = ()) -> list[str]:
    extra = tuple(e.strip("/").replace("\\", "/") for e in exclude if e)
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = [
            d for d in dirnames
            if d not in DEFAULT_EXCLUDES and not _is_excluded(f"{rel_dir}/{d}".lstrip("/"), frozenset(), extra)
        ]
        for fn in filenames:
            rel = f"{rel_dir}/{fn}".lstrip("/")
            if language_of(rel) and not _is_excluded(rel, DEFAULT_EXCLUDES, extra):
                out.append(rel)
    out.sort()
    return out


def normalize_changed(changed: list[str], root: Path, exclude: tuple[str, ...] = ()) -> tuple[list[str], list[str]]:
    """변경 파일 목록을 저장소 기준 상대경로로 정규화한다. (스캔 대상, 제외된 목록) 반환."""
    extra = tuple(e.strip("/").replace("\\", "/") for e in exclude if e)
    root_resolved = root.resolve()
    targets: list[str] = []
    skipped: list[str] = []
    for raw in dict.fromkeys(c.strip() for c in changed if c and c.strip()):
        rel = raw.replace("\\", "/").removeprefix("./")
        candidate = (root / rel).resolve()
        # 저장소 밖을 가리키는 경로(../ 등)는 스캔하지 않는다.
        if not candidate.is_relative_to(root_resolved) or not candidate.is_file():
            skipped.append(raw)
            continue
        rel = candidate.relative_to(root_resolved).as_posix()
        if not language_of(rel) or _is_excluded(rel, DEFAULT_EXCLUDES, extra):
            skipped.append(raw)
            continue
        targets.append(rel)
    return targets, skipped


def _mask(line: str, match) -> str:
    start, end = (match.span(1) if match.groups() else match.span())
    value = line[start:end]
    masked = value[:2] + "*" * min(max(len(value) - 2, 4), 12)
    return (line[:start] + masked + line[end:]).strip()


def scan_file(root: Path, rel: str) -> list[Finding]:
    lang = language_of(rel)
    if not lang:
        return []
    path = root / rel
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rules = rules_for(lang)
    prefixes = _COMMENT_PREFIX[lang]
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if any(tok in line for tok in SUPPRESS_TOKENS):
            continue
        stripped = line.lstrip()
        is_comment = bool(prefixes) and stripped.startswith(prefixes)
        seen_cwes: set[str] = set()
        for rule in rules:
            if rule.cwe in seen_cwes or (is_comment and rule.skip_comments):
                continue
            m = rule.pattern.search(line)
            if not m or is_placeholder(rule, m):
                continue
            seen_cwes.add(rule.cwe)  # 한 줄에서 같은 CWE는 한 번만 보고
            snippet = _mask(line, m) if rule.secret else stripped.rstrip()
            snippet = snippet[:200]
            severity = rule.severity or CATALOG[rule.cwe].base_severity
            fp = hashlib.sha1(f"{rule.id}|{rel}|{snippet.strip()}".encode()).hexdigest()[:16]
            findings.append(Finding(
                rule_id=rule.id, cwe=rule.cwe, severity=severity, base_severity=severity,
                file=rel, line=lineno, snippet=snippet, message=rule.message,
                remediation=CATALOG[rule.cwe].remediation, fingerprint=fp,
            ))
    return findings


def apply_threat_intel(findings: list[Finding], intel: dict) -> None:
    for f in findings:
        info = intel.get(f.cwe)
        if not info:
            continue
        reasons = []
        if info.kev_recent >= KEV_ESCALATION_MIN:
            reasons.append(f"최근 180일 CISA KEV 신규 등재 {info.kev_recent}건 (실제 악용 중)")
        if info.avg_cvss is not None and info.avg_cvss >= AVG_CVSS_ESCALATION:
            reasons.append(f"최근 NVD CVE 평균 CVSS {info.avg_cvss:.1f}")
        if reasons and f.severity != "critical":
            f.severity = escalate(f.severity)
            f.escalation_reason = "; ".join(reasons)


def scan(
    root: str | Path,
    changed_files: list[str] | None = None,
    *,
    exclude: tuple[str, ...] = (),
    fail_on: str = "high",
    threat_intel: ThreatIntel | None = None,
    advisor: Advisor | None = None,
    target_label: str | None = None,
) -> ScanResult:
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"스캔 대상 디렉터리가 없습니다: {root}")
    t0 = time.perf_counter()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    notes: list[str] = []
    timings: dict[str, float] = {}

    # None → 전수 분석. 빈 목록(예: 문서만 바뀐 PR) → 선택적 분석 대상 0개.
    if changed_files is not None:
        mode = "selective"
        targets, skipped = normalize_changed(changed_files, root, exclude)
        if skipped:
            notes.append(f"변경 파일 {len(skipped)}개는 삭제됐거나 스캔 대상 형식이 아니어서 제외했습니다.")
    else:
        mode = "full"
        targets = iter_repo_files(root, exclude)
    timings["collect"] = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    findings: list[Finding] = []
    for rel in targets:
        findings.extend(scan_file(root, rel))
    timings["match"] = (time.perf_counter() - t1) * 1000

    intel: dict = {}
    if threat_intel is not None and findings:
        t2 = time.perf_counter()
        intel = threat_intel.lookup(sorted({f.cwe for f in findings}))
        notes.extend(threat_intel.notes)
        apply_threat_intel(findings, intel)
        timings["threat_intel"] = (time.perf_counter() - t2) * 1000

    findings.sort(key=lambda f: (-sev_rank(f.severity), f.file, f.line))

    if advisor is not None and findings:
        t3 = time.perf_counter()
        notes.extend(advisor.enrich(findings, root))
        timings["ai"] = (time.perf_counter() - t3) * 1000

    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target=target_label or str(root),
        mode=mode,
        started_at=started,
        elapsed_ms=(time.perf_counter() - t0) * 1000,
        files_scanned=len(targets),
        changed_files=list(changed_files or []),
        findings=findings,
        threat_intel=intel,
        fail_on=fail_on,
        notes=notes,
        timings_ms=timings,
    )
