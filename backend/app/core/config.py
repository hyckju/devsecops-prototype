from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/ 디렉터리 — 어느 위치에서 실행해도 .env와 DB 파일을 같은 곳에서 찾도록 절대경로로 고정
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )

    # Database — 기본은 설치 없이 동작하는 SQLite 파일.
    # PostgreSQL을 쓰려면 .env에 DATABASE_URL=postgresql+asyncpg://user:pw@host:5432/mirae_naeil
    DATABASE_URL: str = f"sqlite+aiosqlite:///{(BACKEND_DIR / 'mirae_naeil.db').as_posix()}"

    # Security
    SECRET_KEY: str = "change-me-in-production"

    # External APIs
    NVD_API_KEY: str = ""
    ANTHROPIC_API_KEY: str = ""  # Anthropic(Claude) API 키 (없으면 AI 분석 비활성화)

    # Pipeline workspace (where cloned repos are stored)
    WORKSPACE_DIR: str = "/tmp/mirae_naeil_workspace"

    # CI 단계(의존성 설치·테스트·빌드) 실행 여부. 웹 화면 기본값은 켜짐.
    # GitHub 액션은 대상 저장소에 자체 CI가 있으므로 action.yml에서 끈다.
    CI_STEPS_ENABLED: bool = True

    # Semgrep
    SEMGREP_BINARY: str = "semgrep"
    SEMGREP_TIMEOUT: int = 300  # seconds


settings = Settings()
