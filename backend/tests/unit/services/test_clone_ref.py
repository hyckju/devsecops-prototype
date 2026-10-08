import asyncio
import subprocess

import pytest
from pydantic import ValidationError

from app.core.constants import StepStatus
from app.schemas.pipeline import PipelineCreate
from app.services.pipeline.steps.clone_step import CloneStep


def _git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def source_repo(tmp_path):
    repo = tmp_path / "src"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")  # GitHub처럼 SHA 직접 fetch 허용
    (repo / "a.py").write_text("v1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "one")
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "a.py").write_text("v2\n")
    _git(repo, "commit", "-q", "-am", "two")
    _git(repo, "branch", "feature", first)
    return repo, first


def _clone(repo, ws, ref):
    return asyncio.run(CloneStep().run(repo.as_uri(), str(ws), "0123456789", ref=ref))


def test_clone_specific_commit_sha(source_repo, tmp_path):
    repo, first = source_repo
    result = _clone(repo, tmp_path / "ws1", first)
    assert result.status == StepStatus.SUCCESS
    assert result.metadata["commit_sha"] == first
    assert (tmp_path / "ws1" / "src_01234567" / "a.py").read_text().strip() == "v1"


def test_clone_branch_ref(source_repo, tmp_path):
    repo, first = source_repo
    result = _clone(repo, tmp_path / "ws2", "feature")
    assert result.metadata["commit_sha"] == first and result.metadata["branch"] == "feature"


def test_clone_without_ref_uses_default_branch(source_repo, tmp_path):
    repo, first = source_repo
    result = _clone(repo, tmp_path / "ws3", None)
    assert result.metadata["commit_sha"] != first and result.metadata["branch"] == "main"


@pytest.mark.parametrize("ref", ["--upload-pack=touch /tmp/x", "-c", "a b", "main;rm", "$(id)", ""])
def test_ref_rejects_option_like_or_unsafe_values(ref):
    with pytest.raises(ValidationError):
        PipelineCreate(github_url="https://github.com/a/b", ref=ref)


@pytest.mark.parametrize("ref", ["main", "feature/login", "refs/pull/12/head", "v1.2.3", "b6a4f97afd466e83e1f60781494252dec1c37039"])
def test_ref_accepts_normal_refs(ref):
    assert PipelineCreate(github_url="https://github.com/a/b", ref=ref).ref == ref
