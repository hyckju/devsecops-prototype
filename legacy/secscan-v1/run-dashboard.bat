@echo off
setlocal
cd /d "%~dp0"

rem SecScan web dashboard launcher (ASCII only: cmd.exe misreads UTF-8 batch files)

where python >nul 2>nul
if errorlevel 1 (
  echo [SecScan] Python not found. Install Python 3.11+ from https://www.python.org/ and check "Add to PATH".
  goto :fail
)

if not exist ".venv\Scripts\python.exe" (
  echo [SecScan] Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 goto :fail
)

".venv\Scripts\python.exe" -c "import fastapi, uvicorn, multipart" >nul 2>nul
if errorlevel 1 (
  echo [SecScan] Installing dependencies - first run only, about 1 minute...
  ".venv\Scripts\python.exe" -m pip install -q -r requirements.txt
  if errorlevel 1 goto :fail
)

if not exist "demo\large-repo" (
  echo [SecScan] Generating 2,000-file demo repository...
  ".venv\Scripts\python.exe" -m secscan gen-demo demo\large-repo --files 2000 --changed 20
)

echo.
echo [SecScan] Dashboard: http://127.0.0.1:8000   (close this window or press Ctrl+C to stop)
if not defined SECSCAN_NO_BROWSER start "" "http://127.0.0.1:8000"
".venv\Scripts\python.exe" -m secscan serve --workspace demo
goto :eof

:fail
echo.
echo [SecScan] Setup failed. See the message above.
pause
exit /b 1
