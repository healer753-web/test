@echo off
cd /d "%~dp0"

echo ============================
echo      SENTIMAIL STARTING
echo ============================

".venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

echo.
echo Server stopped or failed to start.
pause
