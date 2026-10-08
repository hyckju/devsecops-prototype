import asyncio

from app.core.constants import StepStatus
from app.services.pipeline.steps.report_step import ReportStep
from app.services.pipeline.steps.security_scan_step import SecurityScanStep


class FakeSemgrep:
    def __init__(self, fail_for=(), findings=None):
        self.fail_for = set(fail_for)
        self.findings = findings or {}
        self.calls = []

    def run_cwe_scan(self, repo_path, cwe_ids, cve_map):
        cwe = cwe_ids[0]
        self.calls.append(cwe)
        if cwe in self.fail_for:
            raise RuntimeError("Semgrep auth/config/runtime error detected.")
        return self.findings.get(cwe, [])


class FakeCveService:
    async def fetch_cves_by_cwe(self, cwe_ids):
        return {cwe_ids[0]: []}

    async def fetch_kev_cve_ids(self):
        return {"CVE-2026-0001"}


def _step(semgrep):
    step = SecurityScanStep()
    step._semgrep_service = semgrep
    return step


def _run(step, repo, cwes):
    return asyncio.run(step.run(repo_path=str(repo), language="python", cve_list=[],
                                selected_cwe_ids=cwes, cve_service=FakeCveService()))


def test_java_only_rules_are_not_applicable_without_java_files(tmp_path):
    (tmp_path / "app.py").write_text("print(1)\n")
    semgrep = FakeSemgrep()
    result = _run(_step(semgrep), tmp_path, ["CWE-89", "CWE-22", "CWE-918"])
    assert result.status == StepStatus.SUCCESS
    assert set(result.metadata["cwe_not_applicable"]) == {"CWE-22", "CWE-918"}
    assert semgrep.calls == ["CWE-89"]  # Java 전용 룰은 실행하지 않음


def test_java_rules_run_when_java_files_exist(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text("class A {}\n")
    semgrep = FakeSemgrep()
    result = _run(_step(semgrep), tmp_path, ["CWE-22"])
    assert result.metadata["cwe_not_applicable"] == {}
    assert semgrep.calls == ["CWE-22"]


def test_all_selected_cwes_failing_fails_the_step(tmp_path):
    (tmp_path / "app.py").write_text("print(1)\n")
    result = _run(_step(FakeSemgrep(fail_for={"CWE-89", "CWE-79"})), tmp_path, ["CWE-89", "CWE-79"])
    assert result.status == StepStatus.FAILED
    assert "failed for all selected CWEs" in result.error


def test_partial_failure_is_reported_not_hidden(tmp_path):
    (tmp_path / "app.py").write_text("print(1)\n")
    finding = {"rule_id": "x.sql", "file_path": "app.py", "line_start": 1, "message": "SQLi",
               "severity": "high", "detected_cwe": "CWE-89", "cve_id": "CVE-2026-0001",
               "cvss_score": 9.8, "cpe_list": ["cpe:2.3:a:x:y:1"]}
    result = _run(_step(FakeSemgrep(fail_for={"CWE-79"}, findings={"CWE-89": [finding]})), tmp_path,
                  ["CWE-89", "CWE-79"])
    assert result.status == StepStatus.SUCCESS
    assert set(result.metadata["cwe_scan_errors"]) == {"CWE-79"}
    [vuln] = result.metadata["vulnerabilities"]
    assert vuln["severity"] == "critical"  # CVSS 9.8 → critical (원본 규칙)
    assert vuln["kev_listed"] is True and vuln["cpe_list"] == ["cpe:2.3:a:x:y:1"]

    report = asyncio.run(ReportStep().run(
        pipeline_id="p", vulnerabilities=result.metadata["vulnerabilities"], step_results=[],
        selected_cwe_ids=["CWE-89", "CWE-79", "CWE-22"], selected_cve_fields=["cve_id", "kev_listed", "cpe_list"],
        cwe_scan_times=result.metadata["cwe_scan_times"], cwe_scan_errors=result.metadata["cwe_scan_errors"],
        cwe_not_applicable={"CWE-22": "no .java files"},
    ))
    text = report.metadata["report_text"]
    assert "Scan error" in text and "N/A (Java only)" in text and "1 finding(s)" in text
    assert "CISA Known Exploited" in text and "cpe:2.3:a:x:y:1" in text
    assert report.metadata["selected_cve_fields"] == ["cve_id", "kev_listed", "cpe_list"]
