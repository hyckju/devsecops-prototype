"""검사를 통과한 파이썬 웹 앱을 이 PC에 배포(실행)한다.

배포 흐름:
1. 저장소를 배포 폴더(DEPLOY_DIR/<앱>/<파이프라인>)로 복사하고 전용 가상환경에 의존성을 설치한다.
2. FastAPI(ASGI)·Flask(WSGI) 앱 객체를 찾아 비어 있는 포트로 실행한다 (127.0.0.1 전용).
3. 응답이 오는지 확인한 뒤에만 같은 저장소의 이전 버전을 종료한다 → 새 버전이 실패하면 이전 버전이 계속 서비스된다.

배포 상태는 DEPLOY_DIR/deployments.json 에 저장한다.
"""

import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from app.core.config import settings
from app.utils.proc import run_cmd

logger = logging.getLogger(__name__)

_INSTALL_TIMEOUT = 600
_HEALTH_TIMEOUT = 40
_SKIP_DIRS = {".git", ".venv", "venv", ".ci-venv", "env", "node_modules", "site-packages",
              "__pycache__", ".pytest_cache", "tests", "test", "build", "dist"}
_APP_PATTERNS = (
    ("asgi", re.compile(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:fastapi\.)?FastAPI\(", re.M)),
    ("wsgi", re.compile(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:flask\.)?Flask\(", re.M)),
)
_lock = threading.Lock()


class DeployError(Exception):
    """배포 실패 (메시지는 웹 화면에 그대로 표시된다)."""


@dataclass
class AppEntry:
    kind: str     # "asgi" | "wsgi"
    module: str   # 예: "app.main"
    attr: str     # 예: "app"

    @property
    def target(self) -> str:
        return f"{self.module}:{self.attr}"


@dataclass
class Deployment:
    key: str
    github_url: str
    pipeline_id: str
    commit_sha: str | None
    port: int
    pid: int
    url: str
    release_dir: str
    entry: str
    started_at: str
    open_url: str = ""  # 브라우저로 열 주소: 루트(/)에 화면이 있으면 /, 없는 FastAPI 앱은 /docs


# ── 경로·레지스트리 ─────────────────────────────────────────────────────

def deploy_root() -> Path:
    root = Path(settings.DEPLOY_DIR)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _registry_path() -> Path:
    return deploy_root() / "deployments.json"


def _load() -> dict[str, dict]:
    try:
        return json.loads(_registry_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(data: dict[str, dict]) -> None:
    tmp = _registry_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, _registry_path())


def app_key(github_url: str) -> str:
    """https://github.com/owner/repo(.git) → owner__repo"""
    parts = [p for p in urlparse(github_url).path.split("/") if p]
    name = "__".join(parts[-2:]) if parts else "app"
    name = re.sub(r"\.git$", "", name)
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name) or "app"


# ── 앱 진입점 찾기 ─────────────────────────────────────────────────────

def find_app_entry(repo_path: str) -> AppEntry | None:
    """저장소에서 FastAPI/Flask 앱 객체를 찾는다. main.py·app.py, 얕은 경로를 우선한다."""
    candidates: list[tuple[int, int, AppEntry]] = []
    root = Path(repo_path)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if not fn.endswith(".py") or fn.startswith("test_"):
                continue
            path = Path(dirpath) / fn
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for kind, pattern in _APP_PATTERNS:
                m = pattern.search(text)
                if not m:
                    continue
                rel = path.relative_to(root).with_suffix("")
                parts = list(rel.parts)
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                if not parts or not all(p.isidentifier() for p in parts):
                    continue
                preferred = 0 if fn in ("main.py", "app.py", "__init__.py") else 1
                candidates.append((len(parts), preferred, AppEntry(kind, ".".join(parts), m.group(1))))
                break
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], c[1]))
    return candidates[0][2]


# ── 프로세스 관리 ──────────────────────────────────────────────────────

def _venv_python(venv_dir: Path) -> Path:
    return venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _free_port() -> int:
    start = settings.DEPLOY_PORT_START
    used = {d.get("port") for d in _load().values()}
    for port in range(start, start + 200):
        if port in used:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise DeployError(f"{start}~{start + 199} 범위에 비어 있는 포트가 없습니다.")


def is_listening(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _root_has_page(url: str) -> bool:
    """루트(/)가 200으로 응답하면 화면이 있는 앱으로 본다."""
    try:
        with urllib.request.urlopen(f"{url}/", timeout=2) as resp:  # noqa: S310 — 127.0.0.1 고정
            return resp.status == 200
    except (urllib.error.URLError, OSError):
        return False


def _http_ok(url: str) -> bool:
    """HTTP 응답이 오면(404 포함) 앱이 떠 있는 것으로 본다."""
    try:
        urllib.request.urlopen(url, timeout=2)  # noqa: S310 — 127.0.0.1 고정
        return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


def _kill(pid: int) -> None:
    if os.name == "nt":
        run_cmd(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True)
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    for _ in range(20):
        time.sleep(0.25)
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _stop(dep: dict) -> None:
    # PID 재사용으로 엉뚱한 프로세스를 죽이지 않도록, 포트가 살아 있을 때만 종료한다.
    if is_listening(int(dep["port"])):
        _kill(int(dep["pid"]))
    shutil.rmtree(dep.get("release_dir", ""), ignore_errors=True)


def _log_tail(path: Path, n: int = 1500) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-n:]
    except OSError:
        return ""


# ── 공개 API ──────────────────────────────────────────────────────────

def deploy(repo_path: str, github_url: str, pipeline_id: str, commit_sha: str | None) -> tuple[Deployment, str]:
    """저장소를 배포하고 (Deployment, 로그)를 반환한다. 실패하면 DeployError."""
    entry = find_app_entry(repo_path)
    if entry is None:
        raise DeployError("FastAPI/Flask 앱 객체(app = FastAPI(...) 또는 Flask(...))를 찾지 못해 배포할 수 없습니다.")

    key = app_key(github_url)
    release = deploy_root() / key / pipeline_id[:8]
    shutil.rmtree(release, ignore_errors=True)
    shutil.copytree(repo_path, release, ignore=shutil.ignore_patterns(".git", ".ci-venv", "__pycache__"))
    logs = [f"앱: {entry.target} ({'FastAPI' if entry.kind == 'asgi' else 'Flask'})", f"배포 폴더: {release}"]

    def _cmd(cmd: list[str], what: str) -> None:
        proc = run_cmd(cmd, cwd=str(release), capture_output=True, text=True, timeout=_INSTALL_TIMEOUT)
        if proc.returncode != 0:
            shutil.rmtree(release, ignore_errors=True)
            raise DeployError(f"{what} 실패 (exit {proc.returncode}): {(proc.stdout + proc.stderr).strip()[-800:]}")

    venv = release / ".venv"
    _cmd([sys.executable, "-m", "venv", str(venv)], "가상환경 생성")
    py = _venv_python(venv)
    if (release / "requirements.txt").is_file():
        targets = ["-r", "requirements.txt"]
    elif (release / "pyproject.toml").is_file() or (release / "setup.py").is_file():
        targets = ["."]
    else:
        targets = []
    server_pkg = "uvicorn" if entry.kind == "asgi" else "flask"
    _cmd([str(py), "-m", "pip", "install", "-q", "--disable-pip-version-check", *targets, server_pkg], "의존성 설치")
    logs.append(f"$ pip install {' '.join(targets + [server_pkg])}")

    with _lock:
        port = _free_port()
        if entry.kind == "asgi":
            cmd = [str(py), "-m", "uvicorn", entry.target, "--host", "127.0.0.1", "--port", str(port)]
        else:
            cmd = [str(py), "-m", "flask", "--app", entry.target, "run", "--host", "127.0.0.1", "--port", str(port)]
        log_path = release / "app.log"
        kwargs: dict = {"cwd": str(release), "stdin": subprocess.DEVNULL, "stderr": subprocess.STDOUT}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True  # 서버를 재시작해도 배포된 앱은 계속 실행
        with open(log_path, "ab") as log_file:
            proc = subprocess.Popen(cmd, stdout=log_file, env={**os.environ, "PYTHONUTF8": "1"}, **kwargs)
        logs.append(f"$ {' '.join(cmd[1:])}")

        url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + _HEALTH_TIMEOUT
        while True:
            if proc.poll() is not None:
                tail = _log_tail(log_path)
                shutil.rmtree(release, ignore_errors=True)
                raise DeployError(f"앱이 시작 직후 종료됐습니다 (exit {proc.returncode}). 이전 버전은 그대로 유지됩니다.\n{tail}")
            if _http_ok(url + "/"):
                break
            if time.monotonic() > deadline:
                _kill(proc.pid)
                shutil.rmtree(release, ignore_errors=True)
                raise DeployError(f"{_HEALTH_TIMEOUT}초 안에 응답이 없어 배포를 취소했습니다. 이전 버전은 그대로 유지됩니다.")
            time.sleep(0.5)
        logs.append(f"상태 확인 통과: {url}")

        dep = Deployment(
            key=key, github_url=github_url, pipeline_id=pipeline_id, commit_sha=commit_sha,
            port=port, pid=proc.pid, url=url, release_dir=str(release), entry=entry.target,
            started_at=datetime.now(tz=timezone.utc).isoformat(),
            open_url=f"{url}/" if entry.kind == "wsgi" or _root_has_page(url) else f"{url}/docs",
        )
        data = _load()
        previous = data.get(key)
        data[key] = asdict(dep)
        _save(data)

    if previous and previous.get("release_dir") != str(release):
        _stop(previous)
        logs.append(f"이전 버전 종료: {previous.get('url')} (파이프라인 {str(previous.get('pipeline_id'))[:8]})")
    return dep, "\n".join(logs)


def list_deployments() -> list[dict]:
    items = []
    for dep in _load().values():
        items.append({**dep, "running": is_listening(int(dep["port"]))})
    items.sort(key=lambda d: d.get("started_at", ""), reverse=True)
    return items


def stop_deployment(key: str) -> bool:
    with _lock:
        data = _load()
        dep = data.pop(key, None)
        if dep is None:
            return False
        _save(data)
    _stop(dep)
    return True
