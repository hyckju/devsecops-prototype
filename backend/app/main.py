import sys
from contextlib import asynccontextmanager
from pathlib import Path

# 서버 로그를 파일/파이프로 보낼 때(Windows 기본 cp949) 한글·기호 출력으로 죽지 않도록 UTF-8로 고정
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from app.api.router import api_router
from app.db.session import create_all
from app.core.exceptions import PipelineException, RepositoryCloneException, SecurityScanException

# 모든 ORM 모델을 import해야 Base.metadata가 테이블을 인식한다
import app.db.models.project  # noqa: F401
import app.db.models.pipeline  # noqa: F401
import app.db.models.vulnerability  # noqa: F401
import app.db.models.report  # noqa: F401
import app.db.models.cve_catalog  # noqa: F401

async def _fail_interrupted_pipelines() -> None:
    """서버가 꺼질 때 실행 중이던 파이프라인은 다시 이어지지 않으므로 failed로 정리한다."""
    from datetime import datetime, timezone

    from sqlalchemy import update

    from app.core.constants import PipelineStatus
    from app.db.models.pipeline import Pipeline
    from app.db.session import AsyncSessionLocal

    async with AsyncSessionLocal() as session:
        await session.execute(
            update(Pipeline)
            .where(Pipeline.status.in_([PipelineStatus.PENDING, PipelineStatus.RUNNING]))
            .values(status=PipelineStatus.FAILED, finished_at=datetime.now(tz=timezone.utc))
        )
        await session.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await create_all()
    await _fail_interrupted_pipelines()
    yield

app = FastAPI(
    title="Mirae Naeil - DevSecOps Platform",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(api_router, prefix="/api")

@app.exception_handler(PipelineException)
async def pipeline_exception_handler(request: Request, exc: PipelineException):
    return JSONResponse(status_code=500, content={"detail": str(exc)})

@app.exception_handler(RepositoryCloneException)
async def clone_exception_handler(request: Request, exc: RepositoryCloneException):
    return JSONResponse(status_code=422, content={"detail": str(exc)})

_WEB_DIR = Path(__file__).parent / "web"


@app.get("/", include_in_schema=False)
async def web_index():
    """웹 화면 (원본 API를 그대로 호출하는 단일 페이지)."""
    return FileResponse(_WEB_DIR / "index.html")


@app.get("/health")
async def health_check():
    return {"status": "ok"}
