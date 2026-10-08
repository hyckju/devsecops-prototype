"""웹 대시보드 (FastAPI). 기본 127.0.0.1 바인딩 — 로컬/사내망 사용을 전제로 한다.

스캔 대상은 소스 ID로만 지정한다(데모 · 업로드 · Git · 붙여넣기). 서버의 임의 경로는 스캔할 수 없다.
"""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from secscan import __version__, report
from secscan.bench import run_bench
from secscan.models import SEVERITY_ORDER, ScanResult
from secscan.scanner import scan
from secscan.sources import Source, SourceError, SourceStore
from secscan.threat_intel import ThreatIntel

STATIC = Path(__file__).parent / "static"
HISTORY_LIMIT = 50
REPORT_FORMATS = {
    "md": (report.to_markdown, "text/markdown; charset=utf-8", "md"),
    "sarif": (report.to_sarif, "application/sarif+json", "sarif"),
    "json": (report.to_json, "application/json", "json"),
}


class ScanRequest(BaseModel):
    source_id: str
    changed_files: list[str] | None = Field(default=None, description="없으면 전수 분석")
    fail_on: str = "high"
    intel: bool = True
    ai: bool = False


class BenchRequest(BaseModel):
    source_id: str
    changed_files: list[str]
    repeat: int = Field(default=3, ge=1, le=10)


class GitRequest(BaseModel):
    url: str
    branch: str | None = None
    base: str | None = None


class SnippetRequest(BaseModel):
    filename: str
    code: str


def create_app(workspace: Path | None, cache_dir: str = ".secscan-cache", offline: bool = False,
               upload_dir: Path | None = None) -> FastAPI:
    app = FastAPI(title="SecScan", version=__version__)
    intel = ThreatIntel(cache_dir, offline=offline)
    store = SourceStore(workspace, upload_dir or Path(cache_dir) / "uploads")
    history: OrderedDict[str, tuple[ScanResult, dict]] = OrderedDict()
    lock = Lock()

    def source_or_404(source_id: str) -> Source:
        try:
            return store.get(source_id)
        except KeyError:
            raise HTTPException(404, "코드를 찾을 수 없습니다. 만료되었거나 삭제되었을 수 있습니다.") from None

    def user_error(exc: SourceError) -> HTTPException:
        return HTTPException(400, str(exc))

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    # ---------------- 소스 ----------------
    @app.get("/api/sources")
    def list_sources() -> list[dict]:
        return [s.summary() for s in store.list()]

    @app.get("/api/sources/{source_id}")
    def get_source(source_id: str) -> dict:
        return source_or_404(source_id).summary(with_files=True)

    @app.delete("/api/sources/{source_id}")
    def delete_source(source_id: str) -> dict:
        src = source_or_404(source_id)
        if src.kind == "demo":
            raise HTTPException(400, "데모는 삭제할 수 없습니다.")
        store.delete(source_id)
        return {"deleted": source_id}

    @app.post("/api/sources/upload")
    async def upload(files: list[UploadFile] = File(...), paths: list[str] = Form(default=[]),
                     name: str = Form(default="")) -> dict:
        if not files:
            raise HTTPException(400, "파일이 없습니다.")
        if len(files) == 1 and (files[0].filename or "").lower().endswith(".zip"):
            data = await files[0].read()
            label = name or files[0].filename or "upload.zip"
            try:
                src = await run_in_threadpool(store.add_zip, label, data)
            except SourceError as exc:
                raise user_error(exc) from None
            return src.summary(with_files=True)
        items = []
        for i, f in enumerate(files):
            rel = paths[i] if i < len(paths) and paths[i] else (f.filename or "")
            items.append((rel, await f.read()))
        try:
            src = await run_in_threadpool(store.add_files, name or "업로드", items)
        except SourceError as exc:
            raise user_error(exc) from None
        return src.summary(with_files=True)

    @app.post("/api/sources/git")
    def add_git(req: GitRequest) -> dict:
        try:
            src = store.add_git(req.url, (req.branch or "").strip() or None, (req.base or "").strip() or None)
        except SourceError as exc:
            raise user_error(exc) from None
        return src.summary(with_files=True)

    @app.post("/api/sources/snippet")
    def add_snippet(req: SnippetRequest) -> dict:
        try:
            src = store.add_snippet(req.filename, req.code)
        except SourceError as exc:
            raise user_error(exc) from None
        return src.summary(with_files=True)

    # ---------------- 스캔 ----------------
    @app.post("/api/scan")
    def run_scan(req: ScanRequest) -> dict:
        if req.fail_on not in [*SEVERITY_ORDER, "none"]:
            raise HTTPException(422, "fail_on 값이 올바르지 않습니다.")
        src = source_or_404(req.source_id)
        advisor = None
        if req.ai:
            from secscan.ai import Advisor

            advisor = Advisor()
        changed = None if req.changed_files is None else [c for c in req.changed_files if c.strip()]
        result = scan(src.root, changed, fail_on=req.fail_on, threat_intel=intel if req.intel else None,
                      advisor=advisor, target_label=src.name)
        data = result.to_dict()
        data["source_id"] = src.id
        data["markdown"] = report.to_markdown(result)
        with lock:
            history[result.scan_id] = (result, data)
            while len(history) > HISTORY_LIMIT:
                history.popitem(last=False)
        return data

    def scan_or_404(scan_id: str) -> tuple[ScanResult, dict]:
        with lock:
            item = history.get(scan_id)
        if item is None:
            raise HTTPException(404, "스캔 기록이 없습니다.")
        return item

    @app.get("/api/scans")
    def list_scans() -> list[dict]:
        with lock:
            items = [d for _, d in history.values()]
        return [{
            "scan_id": d["scan_id"], "target": d["target"], "mode": d["mode"], "started_at": d["started_at"],
            "elapsed_ms": d["elapsed_ms"], "files_scanned": d["files_scanned"], "counts": d["counts"], "gate": d["gate"],
        } for d in reversed(items)]

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict:
        return scan_or_404(scan_id)[1]

    @app.get("/api/scans/{scan_id}/report")
    def download_report(scan_id: str, format: str = "md") -> Response:
        if format not in REPORT_FORMATS:
            raise HTTPException(422, "format은 md, sarif, json 중 하나여야 합니다.")
        result, _ = scan_or_404(scan_id)
        render, media, ext = REPORT_FORMATS[format]
        filename = f"secscan-{scan_id}.{ext}"
        return Response(render(result), media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.post("/api/bench")
    def bench(req: BenchRequest) -> dict:
        src = source_or_404(req.source_id)
        changed = [c for c in req.changed_files if c.strip()]
        if not changed:
            raise HTTPException(422, "속도 비교에는 변경 파일을 1개 이상 선택해야 합니다.")
        return run_bench(src.root, changed, repeat=req.repeat)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    return app
