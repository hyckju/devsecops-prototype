import os
import sys
import tempfile
from pathlib import Path

# app 모듈이 import되기 전에 테스트 전용 SQLite DB를 지정한다 (settings는 import 시점에 읽힌다).
_TMP_DB = Path(tempfile.mkdtemp(prefix="secscan_test_")) / "test.db"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_TMP_DB.as_posix()}"
os.environ.setdefault("ANTHROPIC_API_KEY", "")
os.environ.setdefault("NVD_API_KEY", "")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
