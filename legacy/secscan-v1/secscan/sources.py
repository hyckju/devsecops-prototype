"""웹에서 가져온 스캔 대상(소스) 관리: 데모 · 폴더/ZIP 업로드 · Git 저장소 · 코드 붙여넣기.

업로드된 코드는 스캔 가능한 형식의 파일만 저장하고, 경로 조작(zip-slip, ../, 절대경로)을 막으며,
일정 시간(TTL)이 지나거나 개수 한도를 넘으면 오래된 것부터 삭제한다.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
import subprocess
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable
from urllib.parse import urlparse

from secscan.scanner import iter_repo_files, language_of

MAX_FILES = 20_000
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 200 * 1024 * 1024  # 압축 해제 후 합계
GIT_TIMEOUT = 180
DEFAULT_GIT_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
_REF = re.compile(r"^(?!-)[\w./-]{1,100}$")
_REPO_PATH = re.compile(r"^/[\w.-]+(?:/[\w.-]+)+?(?:\.git)?/?$")


class SourceError(ValueError):
    """사용자에게 그대로 보여줄 수 있는 입력 오류."""


@dataclass
class Source:
    id: str
    name: str
    kind: str  # demo | upload | git | snippet
    root: Path
    created: float
    preset_changed: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def summary(self, with_files: bool = False) -> dict:
        files = iter_repo_files(self.root)
        data = {
            "id": self.id, "name": self.name, "kind": self.kind, "created": self.created,
            "file_count": len(files), "preset_changed": self.preset_changed, "meta": self.meta,
            "deletable": self.kind != "demo",
        }
        if with_files:
            data["files"] = files
        return data


def safe_relpath(raw: str) -> str | None:
    """업로드 경로를 저장소 기준 POSIX 상대경로로 정규화. 위험하거나 비정상이면 None."""
    p = raw.replace("\\", "/").strip()
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p) or "\0" in p:
        return None
    parts = [s for s in p.split("/") if s not in ("", ".")]
    if not parts or any(s == ".." for s in parts):
        return None
    return "/".join(parts)


def _strip_common_root(paths: list[str]) -> dict[str, str]:
    """모든 파일이 같은 최상위 폴더 아래 있으면(폴더 업로드, GitHub ZIP) 그 폴더를 벗긴다."""
    firsts = {PurePosixPath(p).parts[0] for p in paths}
    if len(firsts) == 1 and all(len(PurePosixPath(p).parts) > 1 for p in paths):
        return {p: p.split("/", 1)[1] for p in paths}
    return {p: p for p in paths}


def _rmtree(path: Path) -> None:
    def onexc(func, p, _exc):  # Windows: git pack 파일 등 읽기 전용 속성 해제 후 재시도
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if path.exists():
        shutil.rmtree(path, onexc=onexc)


def _read_preset(root: Path) -> list[str]:
    preset = root / ".secscan-changed"
    if not preset.is_file():
        return []
    return [ln.strip() for ln in preset.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]


class SourceStore:
    def __init__(self, workspace: Path | None, upload_dir: Path, *, ttl_hours: float = 24, max_sources: int = 30,
                 git_hosts: Iterable[str] | None = None):
        self.workspace = workspace.resolve() if workspace else None
        self.upload_dir = upload_dir.resolve()
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_hours * 3600
        self.max_sources = max_sources
        if git_hosts is None:
            env_hosts = os.getenv("SECSCAN_GIT_HOSTS", "").strip()
            git_hosts = env_hosts.split(",") if env_hosts else DEFAULT_GIT_HOSTS
        self.git_hosts = tuple(h.strip().lower() for h in git_hosts if h.strip())
        self._sources: dict[str, Source] = {}
        self._lock = threading.Lock()
        # 이전 실행에서 남은 업로드는 메타데이터가 없으므로 정리한다.
        for child in self.upload_dir.iterdir():
            _rmtree(child) if child.is_dir() else child.unlink(missing_ok=True)

    # ---------- 조회 ----------
    def _demos(self) -> list[Source]:
        if not self.workspace or not self.workspace.is_dir():
            return []
        return [
            Source(id=f"demo-{p.name}", name=p.name, kind="demo", root=p, created=0.0, preset_changed=_read_preset(p))
            for p in sorted(self.workspace.iterdir()) if p.is_dir() and not p.name.startswith(".")
        ]

    def list(self) -> list[Source]:
        self._cleanup()
        with self._lock:
            uploaded = sorted(self._sources.values(), key=lambda s: s.created, reverse=True)
        return uploaded + self._demos()

    def get(self, source_id: str) -> Source:
        with self._lock:
            src = self._sources.get(source_id)
        if src:
            return src
        for demo in self._demos():
            if demo.id == source_id:
                return demo
        raise KeyError(source_id)

    def delete(self, source_id: str) -> None:
        with self._lock:
            src = self._sources.pop(source_id, None)
        if src is None:
            raise KeyError(source_id)
        _rmtree(self.upload_dir / src.id)

    # ---------- 추가 ----------
    def _new_dir(self) -> tuple[str, Path]:
        sid = uuid.uuid4().hex[:12]
        root = self.upload_dir / sid
        root.mkdir(parents=True)
        return sid, root

    def _register(self, src: Source) -> Source:
        with self._lock:
            self._sources[src.id] = src
        self._cleanup()
        return src

    def _write_files(self, root: Path, items: list[tuple[str, bytes]]) -> int:
        cleaned = [(rel, data) for raw, data in items if (rel := safe_relpath(raw)) and language_of(rel)]
        if not cleaned:
            raise SourceError("스캔할 수 있는 파일이 없습니다. (지원: .py .js .ts .jsx .tsx .java, 설정파일 .env .yml .json 등)")
        if len(cleaned) > MAX_FILES:
            raise SourceError(f"파일이 너무 많습니다 (최대 {MAX_FILES:,}개).")
        mapping = _strip_common_root([rel for rel, _ in cleaned])
        written = 0
        for rel, data in cleaned:
            if len(data) > MAX_FILE_BYTES:
                continue  # 스캐너도 1MB 초과 파일은 건너뛴다
            dest = root / mapping[rel]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            written += 1
        return written

    def add_files(self, name: str, items: list[tuple[str, bytes]]) -> Source:
        if sum(len(d) for _, d in items) > MAX_TOTAL_BYTES:
            raise SourceError("업로드 용량이 너무 큽니다 (최대 200MB).")
        sid, root = self._new_dir()
        try:
            self._write_files(root, items)
        except Exception:
            _rmtree(root)
            raise
        return self._register(Source(sid, name or "업로드", "upload", root, time.time(), _read_preset(root)))

    def add_zip(self, name: str, data: bytes) -> Source:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise SourceError("ZIP 파일을 열 수 없습니다.") from exc
        items: list[tuple[str, bytes]] = []
        total = 0
        with zf:
            for info in zf.infolist():
                is_symlink = (info.external_attr >> 16) & 0o170000 == 0o120000
                if info.is_dir() or is_symlink or info.file_size > MAX_FILE_BYTES:
                    continue
                if not language_of(info.filename):
                    continue
                total += info.file_size
                if total > MAX_TOTAL_BYTES or len(items) >= MAX_FILES:
                    raise SourceError("ZIP 압축 해제 용량/파일 수가 한도를 넘습니다 (200MB, 20,000개).")
                items.append((info.filename, zf.read(info)))
        return self.add_files(name.removesuffix(".zip"), items)

    def add_snippet(self, filename: str, code: str) -> Source:
        rel = safe_relpath(filename or "")
        if not rel or not language_of(rel):
            raise SourceError("파일 이름의 확장자로 언어를 알 수 없습니다. (예: app.py, index.js, Main.java, .env)")
        if len(code.encode("utf-8")) > MAX_FILE_BYTES:
            raise SourceError("코드가 너무 깁니다 (최대 1MB).")
        sid, root = self._new_dir()
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(code, encoding="utf-8")
        return self._register(Source(sid, rel, "snippet", root, time.time()))

    def validate_git_url(self, url: str) -> str:
        u = urlparse(url.strip())
        if u.scheme != "https":
            raise SourceError("https:// 로 시작하는 공개 저장소 주소만 지원합니다.")
        if u.username or u.password or u.port or u.query or u.fragment:
            raise SourceError("저장소 주소에 계정 정보·포트·쿼리를 넣을 수 없습니다. 공개 저장소만 지원합니다.")
        host = (u.hostname or "").lower()
        if host not in self.git_hosts:
            raise SourceError(f"허용된 호스트만 가져올 수 있습니다: {', '.join(self.git_hosts)}")
        if not _REPO_PATH.match(u.path):
            raise SourceError("저장소 주소 형식이 올바르지 않습니다. 예) https://github.com/owner/repo")
        return f"https://{host}{u.path.rstrip('/')}"

    def add_git(self, url: str, branch: str | None = None, base: str | None = None) -> Source:
        clean_url = self.validate_git_url(url)
        for label, ref in (("브랜치", branch), ("비교 기준 브랜치", base)):
            if ref and not _REF.match(ref):
                raise SourceError(f"{label} 이름이 올바르지 않습니다.")
        if shutil.which("git") is None:
            raise SourceError("서버에 git이 설치되어 있지 않습니다.")
        sid, root = self._new_dir()
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "GCM_INTERACTIVE": "never"}
        # https 외 프로토콜 차단, 다른 호스트로의 리다이렉트 차단, 심볼릭 링크는 일반 파일로
        base_cmd = ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                    "-c", "http.followRedirects=false", "-c", "core.symlinks=false"]

        def run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
            return subprocess.run(base_cmd + args, cwd=cwd, env=env, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=GIT_TIMEOUT)

        try:
            clone = ["clone", "--filter=blob:none", "--no-tags", "--quiet"]
            if branch:
                clone += ["--branch", branch]
            proc = run(clone + ["--", clean_url, str(root / "repo")])
            if proc.returncode != 0:
                raise SourceError(f"저장소를 가져오지 못했습니다: {proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else '알 수 없는 오류'}")
            repo = root / "repo"
            changed: list[str] = []
            if base:
                diff = run(["diff", "--name-only", "--diff-filter=ACMR", f"origin/{base}...HEAD"], cwd=repo)
                if diff.returncode != 0:
                    raise SourceError(f"'{base}' 브랜치와 비교하지 못했습니다. 브랜치 이름을 확인하세요.")
                changed = [c for c in diff.stdout.splitlines() if c.strip() and language_of(c)]
            _rmtree(repo / ".git")  # 스캔에는 작업 트리만 필요
            head_name = clean_url.rsplit("/", 1)[-1].removesuffix(".git")
        except subprocess.TimeoutExpired as exc:
            _rmtree(root)
            raise SourceError(f"저장소 가져오기가 {GIT_TIMEOUT}초를 넘어 중단했습니다.") from exc
        except Exception:
            _rmtree(root)
            raise
        name = f"{head_name}@{branch}" if branch else head_name
        meta = {"url": clean_url, "branch": branch, "base": base}
        return self._register(Source(sid, name, "git", repo, time.time(), changed, meta))

    # ---------- 정리 ----------
    def _cleanup(self) -> None:
        now = time.time()
        with self._lock:
            ordered = sorted(self._sources.values(), key=lambda s: s.created)
            expired = [s for s in ordered if now - s.created > self.ttl]
            overflow = ordered[: max(len(ordered) - self.max_sources, 0)]
            for s in {s.id: s for s in expired + overflow}.values():
                self._sources.pop(s.id, None)
        for s in expired + overflow:
            _rmtree(self.upload_dir / s.id)
