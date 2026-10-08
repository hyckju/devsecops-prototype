import importlib.util
import json
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "ci_scan", Path(__file__).resolve().parents[3] / "scripts" / "ci_scan.py")
ci_scan = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ci_scan)

STEPS = [{"type": t, "status": "skipped" if t in ("install", "test", "build") else "success", "log": "", "error": ""}
         for t in ci_scan.STEP_ORDER]
STEPS[-1]["metadata"] = {"selected_cwe_ids": ["CWE-89", "CWE-22"], "selected_cve_fields": ["cve_id", "cvss_score"],
                         "cwe_scan_errors": {}, "cwe_not_applicable": {"CWE-22": "no .java files"}}
DETAIL = {"id": "11111111-2222-3333-4444-555555555555", "status": "success", "commit_sha": "a" * 40, "steps": STEPS}
VULNS = [
    {"severity": "high", "title": "SQL injection | bad", "rule_id": "python.sql",
     "file_path": "/tmp/pipeline_11111111_abc/repo_11111111/app/db.py", "line_number": 7,
     "detected_cwe": "CWE-89", "cve_id": "CVE-2026-1", "nvd_link": "https://nvd.nist.gov/vuln/detail/CVE-2026-1",
     "cvss_score": 8.1, "kev_listed": False, "code_snippet": "cur.execute(q)", "suggestion": "use params"},
    {"severity": "medium", "title": "XSS", "rule_id": "x", "file_path": "C:\\T\\pipeline_11111111_x\\repo_11111111\\web\\a.js",
     "line_number": 3, "detected_cwe": "CWE-79", "cve_id": None, "cvss_score": 5.0},
]


@pytest.fixture
def fake_server(monkeypatch):
    calls = []

    def fake_request(server, method, path, body=None, timeout=30):
        calls.append((method, path, body))
        if path == "/health":
            return {"status": "ok"}
        if method == "POST":
            return {"id": DETAIL["id"]}
        if path.endswith("/vulnerabilities"):
            return VULNS
        return DETAIL

    monkeypatch.setattr(ci_scan, "request", fake_request)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return calls


def _run(tmp_path, *extra):
    md, js = tmp_path / "r.md", tmp_path / "r.json"
    code = ci_scan.main(["--repo-url", "https://github.com/a/b", "--ref", "abc123", "--cwe", "CWE-89,CWE-22",
                         "--fields", "cve_id,cvss_score", "--poll", "0", "--out-md", str(md), "--out-json", str(js), *extra])
    return code, md.read_text(encoding="utf-8"), json.loads(js.read_text(encoding="utf-8"))


def test_report_mode_never_blocks(tmp_path, fake_server):
    code, md, data = _run(tmp_path)
    assert code == 0
    assert md.startswith(ci_scan.COMMENT_MARKER) and "리포트 모드" in md
    assert "`app/db.py:7`" in md and "`web/a.js:3`" in md  # 서버 작업 폴더 접두어 제거
    assert "SQL injection \\| bad" in md  # 표 깨짐 방지
    assert "해당 없음" in md and "use params" in md
    assert "| 심각도 | 내용 | 위치 | 관련 CVE | CVSS |" in md  # 선택한 항목(cve_id, cvss_score)만 열로 표시
    assert len(data["vulnerabilities"]) == 2
    post = next(c for c in fake_server if c[0] == "POST")
    assert post[2]["ref"] == "abc123" and post[2]["selected_cwe_ids"] == ["CWE-89", "CWE-22"]


def test_fail_on_threshold(tmp_path, fake_server):
    assert _run(tmp_path, "--fail-on", "high")[0] == 1
    assert _run(tmp_path, "--fail-on", "critical")[0] == 0
    code, md, _ = _run(tmp_path, "--fail-on", "medium")
    assert code == 1 and "차단" in md and "2건" in md


def test_failed_pipeline_returns_error(tmp_path, monkeypatch, fake_server):
    failed = dict(DETAIL, status="failed",
                  steps=[{"type": "clone", "status": "failed", "error": "git clone failed: not found", "log": ""}])
    monkeypatch.setattr(ci_scan, "request", lambda s, m, p, b=None, timeout=30: {"status": "ok"} if p == "/health"
                        else {"id": DETAIL["id"]} if m == "POST" else failed)
    code, md, data = _run(tmp_path, "--fail-on", "high")
    assert code == 2 and "파이프라인 실패" in md and "git clone failed" in md
    assert data["vulnerabilities"] == []


def test_unreachable_server_returns_error(tmp_path, monkeypatch):
    monkeypatch.setattr(ci_scan, "request", lambda *a, **k: (_ for _ in ()).throw(ci_scan.ApiError("연결 실패")))
    md = tmp_path / "r.md"
    code = ci_scan.main(["--repo-url", "https://github.com/a/b", "--wait-server", "0", "--out-md", str(md)])
    assert code == 2 and "실행 오류" in md.read_text(encoding="utf-8")


def test_rejects_unknown_cwe_and_too_many_fields():
    with pytest.raises(SystemExit):
        ci_scan.parse_args(["--repo-url", "x", "--cwe", "CWE-1"])
    with pytest.raises(SystemExit):
        ci_scan.parse_args(["--repo-url", "x", "--fields", "a,b,c,d,e"])
