"""원본 API(/api/v1/pipelines)로 파이프라인을 만들고, 백그라운드 실행이 SQLite에서 끝까지 진행되는지 확인한다.

Clone/보안 검사 스텝은 네트워크 없이 가짜 결과로 대체한다.
"""

import time
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.constants import StepStatus, StepType
from app.main import app
from app.services.pipeline import step_executor
from app.services.pipeline.step_executor import StepResult


def _fake_execute_factory(repo_path):
    async def fake_execute(self, step_type, context):
        now = datetime.now(tz=timezone.utc)
        if step_type == StepType.CLONE:
            return StepResult("clone", StepStatus.SUCCESS, started_at=now, finished_at=now,
                              metadata={"repo_path": str(repo_path), "commit_sha": "a" * 40, "branch": "main"})
        if step_type == StepType.SECURITY_SCAN:
            vuln = {"rule_id": "python.sql", "severity": "high", "title": "SQL injection", "description": "desc",
                    "file_path": "app.py", "line_number": 3, "cwe": "CWE-89", "detected_cwe": "CWE-89",
                    "cvss_score": 8.1, "related_cve_ids": ["CVE-2026-1234"], "suggestion": "use params",
                    "raw_output": {"detected_cwe": "CWE-89", "cvss_score": 8.1, "cve_id": "CVE-2026-1234"}}
            return StepResult("security_scan", StepStatus.SUCCESS, started_at=now, finished_at=now,
                              metadata={"vulnerabilities": [vuln], "cwe_scan_times": {"CWE-89": 1.0}})
        return await real_execute(self, step_type, context)

    real_execute = step_executor.StepExecutor.execute
    return fake_execute


def test_pipeline_runs_to_completion_and_exposes_results(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("print(1)\n")
    monkeypatch.setattr(step_executor.StepExecutor, "execute", _fake_execute_factory(tmp_path))
    monkeypatch.setattr(settings, "CI_STEPS_ENABLED", False)  # 액션 모드: 설치·테스트·빌드 건너뜀

    with TestClient(app) as client:
        res = client.post("/api/v1/pipelines/", json={
            "github_url": "https://github.com/example/demo",
            "selected_cwe_ids": ["CWE-89"],
            "selected_cve_fields": ["cve_id", "cvss_score"],
        })
        assert res.status_code == 202
        pid = res.json()["id"]

        detail = None
        for _ in range(100):
            detail = client.get(f"/api/v1/pipelines/{pid}").json()
            if detail["status"] in ("success", "failed"):
                break
            time.sleep(0.1)
        assert detail["status"] == "success", detail
        assert [s["type"] for s in detail["steps"]] == ["clone", "install", "test", "security_scan", "build", "report"]
        assert [s["status"] for s in detail["steps"]][1:3] == ["skipped", "skipped"]  # CI 단계 비활성화 시 install/test 건너뜀
        assert detail["branch"] == "main"

        report = detail["steps"][-1]["metadata"]
        assert report["summary"]["high"] == 1
        assert report["selected_cve_fields"] == ["cve_id", "cvss_score"]

        vulns = client.get(f"/api/v1/pipelines/{pid}/vulnerabilities", params={"min_cvss": 8}).json()
        assert len(vulns) == 1
        v = vulns[0]
        assert v["cve_id"] == "CVE-2026-1234" and v["nvd_link"].endswith("CVE-2026-1234")
        assert v["suggestion"] == "use params"
        assert client.get(f"/api/v1/pipelines/{pid}/vulnerabilities", params={"min_cvss": 9}).json() == []

        assert client.get("/").status_code == 200  # 웹 화면
        assert any(p["github_url"] == "https://github.com/example/demo" for p in client.get("/api/v1/projects/").json())
