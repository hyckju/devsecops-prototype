"""파이썬 저장소용 격리 가상환경.

검사 대상 저장소의 의존성을 웹 서버 자신의 파이썬 환경에 설치하면 서버가 깨질 수 있으므로,
파이프라인마다 작업 폴더 안에 별도 가상환경을 만들어 설치·테스트·빌드를 그 안에서 실행한다.
"""

import os
import sys

_VENV_DIRNAME = ".ci-venv"


def venv_dir(workspace_dir: str) -> str:
    return os.path.join(workspace_dir, _VENV_DIRNAME)


def venv_python(workspace_dir: str) -> str:
    """가상환경의 파이썬 경로. 아직 만들지 않았으면 존재하지 않는 경로를 돌려준다."""
    sub = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    return os.path.join(venv_dir(workspace_dir), *sub)


def python_for(workspace_dir: str | None) -> str:
    """설치 스텝이 만든 가상환경이 있으면 그 파이썬을, 없으면 'python'을 쓴다."""
    if workspace_dir:
        candidate = venv_python(workspace_dir)
        if os.path.isfile(candidate):
            return candidate
    return "python"


def create_venv_cmd(workspace_dir: str) -> list[str]:
    return [sys.executable, "-m", "venv", venv_dir(workspace_dir)]
