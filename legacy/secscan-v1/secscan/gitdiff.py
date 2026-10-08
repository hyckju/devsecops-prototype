from __future__ import annotations

import subprocess
from pathlib import Path


def changed_files_from_git(root: Path, base: str) -> list[str]:
    """base...HEAD 사이에 추가/수정/이름변경된 파일 목록 (PR diff와 동일한 기준)."""
    cmd = ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        raise RuntimeError(f"git diff 실패: {proc.stderr.strip()}")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
