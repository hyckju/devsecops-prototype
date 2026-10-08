"""웹 화면용 CI 단계(설치·테스트·빌드)가 격리 가상환경에서 실제로 실행되는지 확인한다.

가상환경 생성과 pip 설치(pytest, build)에 PyPI 접근이 필요하다.
"""

import asyncio
import sys

import pytest

from app.core.config import settings
from app.core.constants import StepStatus, StepType
from app.services.pipeline.python_env import venv_python
from app.services.pipeline.step_executor import StepExecutor


def _make_repo(root, test_body: str):
    repo = root / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "requirements.txt").write_text("")
    (repo / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=69"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "ci-demo"\nversion = "0.1.0"\n\n[tool.setuptools]\npy-modules = ["calc"]\n'
    )
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "tests" / "test_calc.py").write_text(f"from calc import add\n\n\ndef test_add():\n    {test_body}\n")
    return repo


def _run_ci(tmp_path, repo):
    context = {
        "repo_path": str(repo),
        "workspace_dir": str(tmp_path),
        "language": "python",
        "package_manager": "pip",
    }
    executor = StepExecutor()
    results = {}
    for step in (StepType.INSTALL, StepType.TEST, StepType.BUILD):
        results[step] = asyncio.run(executor.execute(step, context))
        context[f"{step.value}_status"] = results[step].status.value
    return results


@pytest.fixture(autouse=True)
def _ci_enabled(monkeypatch):
    monkeypatch.setattr(settings, "CI_STEPS_ENABLED", True)


def test_ci_steps_run_in_isolated_venv(tmp_path):
    repo = _make_repo(tmp_path, "assert add(1, 2) == 3")
    results = _run_ci(tmp_path, repo)

    assert results[StepType.INSTALL].status == StepStatus.SUCCESS, results[StepType.INSTALL].log
    py = venv_python(str(tmp_path))
    assert results[StepType.INSTALL].metadata["python"] == py
    assert py != sys.executable  # 서버 파이썬이 아닌 격리 환경

    test = results[StepType.TEST]
    assert test.status == StepStatus.SUCCESS, test.log
    assert test.metadata["passed"] == 1 and test.metadata["failed"] == 0

    build = results[StepType.BUILD]
    assert build.status == StepStatus.SUCCESS, build.log
    assert any((repo / "dist").glob("ci_demo-0.1.0*.whl"))


def test_failing_tests_mark_test_step_failed(tmp_path):
    repo = _make_repo(tmp_path, "assert add(1, 2) == 4")
    results = _run_ci(tmp_path, repo)

    assert results[StepType.INSTALL].status == StepStatus.SUCCESS
    test = results[StepType.TEST]
    assert test.status == StepStatus.FAILED
    assert test.metadata["failed"] == 1


def test_ci_steps_skipped_when_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "CI_STEPS_ENABLED", False)
    repo = _make_repo(tmp_path, "assert True")
    results = _run_ci(tmp_path, repo)
    assert {r.status for r in results.values()} == {StepStatus.SKIPPED}
