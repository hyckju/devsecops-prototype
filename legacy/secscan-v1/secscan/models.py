from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def sev_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0


def escalate(severity: str) -> str:
    return SEVERITY_ORDER[min(sev_rank(severity) + 1, len(SEVERITY_ORDER) - 1)]


@dataclass
class Finding:
    rule_id: str
    cwe: str
    severity: str
    file: str  # 저장소 루트 기준 POSIX 상대경로
    line: int
    snippet: str
    message: str
    base_severity: str = ""
    escalation_reason: str | None = None
    remediation: str = ""
    remediation_source: str = "template"  # template | ai
    fingerprint: str = ""


@dataclass
class ThreatInfo:
    """CWE 하나에 대한 실시간 위협 정보 (NVD 최근 CVE + CISA KEV)."""

    cwe: str
    source: str  # live | cache | stale-cache | unavailable | offline
    fetched_at: float | None = None
    window_days: int = 0
    recent_cve_count: int = 0
    max_cvss: float | None = None
    avg_cvss: float | None = None
    critical_count: int = 0
    top_cves: list[dict] = field(default_factory=list)
    kev_total: int = 0
    kev_recent: int = 0
    kev_latest: list[dict] = field(default_factory=list)


@dataclass
class ScanResult:
    scan_id: str
    target: str
    mode: str  # selective | full
    started_at: str
    elapsed_ms: float
    files_scanned: int
    changed_files: list[str]
    findings: list[Finding]
    threat_intel: dict[str, ThreatInfo]
    fail_on: str
    notes: list[str] = field(default_factory=list)
    timings_ms: dict[str, float] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        counts = {s: 0 for s in reversed(SEVERITY_ORDER)}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    @property
    def blocking(self) -> list[Finding]:
        if self.fail_on == "none":
            return []
        threshold = sev_rank(self.fail_on)
        return [f for f in self.findings if sev_rank(f.severity) >= threshold]

    @property
    def passed(self) -> bool:
        return not self.blocking

    def to_dict(self) -> dict:
        data = asdict(self)
        data["counts"] = self.counts
        data["gate"] = {
            "fail_on": self.fail_on,
            "passed": self.passed,
            "blocking_count": len(self.blocking),
        }
        return data
