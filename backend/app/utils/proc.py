"""subprocess.run 래퍼 — Windows에서도 원본 스텝 코드가 그대로 동작하도록 보정한다.

- 실행 파일 경로 해석: Windows의 npm/yarn/gradle 등은 .cmd 파일이라 이름만으로는 CreateProcess가 찾지 못한다.
- 출력 디코딩: text=True의 기본 인코딩은 로캘(cp949 등)이라 UTF-8 출력에서 디코딩 오류가 나면
  stdout이 None이 되어 호출부의 `stdout + stderr`가 TypeError로 죽는다 → UTF-8 + errors="replace".
"""

from __future__ import annotations

import shutil
import subprocess
from typing import Any


def run_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
    if cmd and not any(sep in cmd[0] for sep in ("/", "\\")):
        resolved = shutil.which(cmd[0])
        if resolved:
            cmd = [resolved, *cmd[1:]]
    if kwargs.get("text") or kwargs.get("universal_newlines"):
        kwargs.setdefault("encoding", "utf-8")
        kwargs.setdefault("errors", "replace")
    return subprocess.run(cmd, **kwargs)
