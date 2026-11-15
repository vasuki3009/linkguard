@echo off
rem Starts the LinkGuard ML scoring service on http://localhost:8001
cd /d "%~dp0ml_service"
python -m uvicorn app:app --host 127.0.0.1 --port 8001
