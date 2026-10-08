@echo off
setlocal
cd /d "%~dp0"

rem DevSecOps pipeline web launcher (ASCII only: cmd.exe misreads UTF-8 batch files)

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python not found. Install Python 3.11+ from https://www.python.org/ and check "Add to PATH".
  goto :fail
)
where git >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Git not found. Install Git from https://git-scm.com/ - it is needed to clone repositories.
  goto :fail
)

if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 goto :fail
)

".venv\Scripts\python.exe" -c "import fastapi, sqlalchemy, aiosqlite, rich" >nul 2>nul
if errorlevel 1 goto :install
if not exist ".venv\Scripts\semgrep.exe" goto :install
goto :run

:install
echo [2/3] Installing dependencies - first run only, may take a few minutes (semgrep is large)...
".venv\Scripts\python.exe" -m pip install -q -r backend\requirements.txt
if errorlevel 1 goto :fail

:run
set "PATH=%~dp0.venv\Scripts;%PATH%"
set "PYTHONUTF8=1"
echo [3/3] Starting server...
echo.
echo   Web UI : http://127.0.0.1:8000
echo   API    : http://127.0.0.1:8000/docs
echo   Close this window or press Ctrl+C to stop.
echo.
if not defined SECSCAN_NO_BROWSER start "" "http://127.0.0.1:8000"
".venv\Scripts\python.exe" -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
goto :eof

:fail
echo.
echo [ERROR] Setup failed. See the message above.
pause
exit /b 1
