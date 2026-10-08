from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.db.base import Base

_IS_SQLITE = settings.DATABASE_URL.startswith("sqlite")

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
    # SQLite는 커넥션 풀 크기 옵션이 없고, 백그라운드 파이프라인과 API 요청이 동시에 쓰므로 잠금 대기 시간을 준다.
    **({"connect_args": {"timeout": 30}} if _IS_SQLITE else {"pool_size": 10, "max_overflow": 20}),
)

if _IS_SQLITE:
    from sqlalchemy import event

    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")  # 읽기(상태 조회)와 쓰기(파이프라인 진행)를 동시에
        cur.execute("PRAGMA foreign_keys=ON")  # ondelete=CASCADE 동작
        cur.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI Dependency: 요청마다 DB 세션을 제공하고 종료 시 닫는다."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def create_all() -> None:
    """개발/테스트 환경에서 테이블을 일괄 생성한다. (운영은 Alembic 마이그레이션 사용)"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
