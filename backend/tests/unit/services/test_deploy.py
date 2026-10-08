"""CD(배포) 단계: 앱 진입점 찾기, 보안·CI 게이트, 실제 로컬 배포와 무중단 교체를 확인한다.

실제 배포 테스트는 가상환경에 fastapi·uvicorn을 설치하므로 PyPI 접근이 필요하다.
"""

import asyncio
import urllib.request

import pytest

from app.core.config import settings
from app.core.constants import StepStatus
from app.services.deployment import local_deployer
from app.services.pipeline.step_executor import StepResult
from app.services.pipeline.steps.deploy_step import DeployStep, blocking_vulnerabilities


def _fastapi_repo(root, message="v1"):
    repo = root / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        f"@app.get('/')\ndef index():\n    return {{'message': '{message}'}}\n"
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_x.py").write_text("from fastapi import FastAPI\nfake = FastAPI()\n")
    (repo / "requirements.txt").write_text("fastapi\n")
    return repo


def _context(repo, vulns=(), statuses=None):
    statuses = statuses or {"install": StepStatus.SUCCESS, "test": StepStatus.SUCCESS,
                            "security_scan": StepStatus.SUCCESS, "build": StepStatus.SUCCESS}
    return {
        "repo_path": str(repo), "github_url": "https://github.com/demo/shop", "pipeline_id": "abcdef12-0000",
        "language": "python", "vulnerabilities": list(vulns),
        "_step_result_objects": [StepResult(t, s) for t, s in statuses.items()],
    }


@pytest.fixture(autouse=True)
def _deploy_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "DEPLOY_DIR", str(tmp_path / "deployments"))
    monkeypatch.setattr(settings, "DEPLOY_BLOCK_SEVERITY", "high")
    yield
    for dep in local_deployer.list_deployments():
        local_deployer.stop_deployment(dep["key"])


def test_find_app_entry_prefers_app_package_and_skips_tests(tmp_path):
    repo = _fastapi_repo(tmp_path)
    entry = local_deployer.find_app_entry(str(repo))
    assert (entry.kind, entry.target) == ("asgi", "app.main:app")


def test_find_app_entry_flask(tmp_path):
    (tmp_path / "server.py").write_text("from flask import Flask\napplication = Flask(__name__)\n")
    entry = local_deployer.find_app_entry(str(tmp_path))
    assert (entry.kind, entry.target) == ("wsgi", "server:application")


def test_blocking_vulnerabilities_threshold():
    vulns = [{"severity": "critical"}, {"severity": "high"}, {"severity": "medium"}]
    assert len(blocking_vulnerabilities(vulns, "high")) == 2
    assert len(blocking_vulnerabilities(vulns, "critical")) == 1
    assert blocking_vulnerabilities(vulns, "none") == []


def test_security_gate_blocks_deploy(tmp_path):
    repo = _fastapi_repo(tmp_path)
    res = asyncio.run(DeployStep().run(_context(repo, vulns=[{"severity": "high"}, {"severity": "low"}])))
    assert res.status == StepStatus.FAILED
    assert res.metadata["blocked"] and "high 1건" in res.error
    assert local_deployer.list_deployments() == []


def test_failed_tests_skip_deploy(tmp_path):
    repo = _fastapi_repo(tmp_path)
    statuses = {"install": StepStatus.SUCCESS, "test": StepStatus.FAILED,
                "security_scan": StepStatus.SUCCESS, "build": StepStatus.SUCCESS}
    res = asyncio.run(DeployStep().run(_context(repo, statuses=statuses)))
    assert res.status == StepStatus.SKIPPED and "test" in res.log


def test_deploy_runs_app_and_replaces_previous_version(tmp_path):
    repo = _fastapi_repo(tmp_path, "v1")
    first = asyncio.run(DeployStep().run(_context(repo)))
    assert first.status == StepStatus.SUCCESS, first.error
    url1 = first.metadata["url"]
    assert b'"v1"' in urllib.request.urlopen(url1 + "/", timeout=5).read()

    (repo / "app" / "main.py").write_text((repo / "app" / "main.py").read_text().replace("v1", "v2"))
    ctx = _context(repo)
    ctx["pipeline_id"] = "99999999-0000"
    second = asyncio.run(DeployStep().run(ctx))
    assert second.status == StepStatus.SUCCESS, second.error
    url2 = second.metadata["url"]
    assert url2 != url1
    assert b'"v2"' in urllib.request.urlopen(url2 + "/", timeout=5).read()
    assert "이전 버전 종료" in second.log
    assert not local_deployer.is_listening(first.metadata["port"])  # 새 버전 확인 후 이전 버전 종료

    deps = local_deployer.list_deployments()
    assert [(d["key"], d["running"]) for d in deps] == [("demo__shop", True)]
    assert local_deployer.stop_deployment("demo__shop")
    assert not local_deployer.is_listening(second.metadata["port"])


def test_broken_app_keeps_previous_version(tmp_path):
    repo = _fastapi_repo(tmp_path, "v1")
    first = asyncio.run(DeployStep().run(_context(repo)))
    assert first.status == StepStatus.SUCCESS, first.error

    (repo / "app" / "main.py").write_text("import does_not_exist\nfrom fastapi import FastAPI\napp = FastAPI()\n")
    ctx = _context(repo)
    ctx["pipeline_id"] = "88888888-0000"
    second = asyncio.run(DeployStep().run(ctx))
    assert second.status == StepStatus.FAILED and "이전 버전은 그대로" in second.error
    assert local_deployer.is_listening(first.metadata["port"])
