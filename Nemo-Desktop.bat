@echo off
rem Windows desktop mode: starts the server (if needed) and opens Nemo AI in its own app window (Edge/Chrome --app).
setlocal enableextensions
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" ( call run.bat & exit /b )
powershell -NoProfile -Command "try{(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8000/api/health -TimeoutSec 2).StatusCode}catch{exit 1}" >nul 2>&1
if errorlevel 1 (
  start "Nemo AI server" /min ".venv\Scripts\python.exe" run.py
  timeout /t 5 >nul
)
start "" msedge --app=http://localhost:8000 2>nul || start "" chrome --app=http://localhost:8000 2>nul || start http://localhost:8000
