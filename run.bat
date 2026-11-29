@echo off
setlocal enableextensions
cd /d "%~dp0"
title Nemo AI 3.1
echo ==============================================
echo   Nemo AI 3.1 - starting
echo ==============================================
set "PY="
for %%V in (3.13 3.12 3.11 3.10) do (
  if not defined PY (
    py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
  )
)
if not defined PY (
  python -c "import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1 && set "PY=python"
)
if not defined PY (
  echo [ERROR] Python 3.10 or newer was not found. Install Python 3.13 64-bit from python.org and tick "Add to PATH".
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  %PY% -m venv .venv
  if errorlevel 1 ( echo [ERROR] Could not create the virtual environment. & pause & exit /b 1 )
)
set "VPY=.venv\Scripts\python.exe"
if exist ".venv\.deps_ok" (
  "%VPY%" -c "import psutil" >nul 2>&1
  if not errorlevel 1 goto deps_ready
)
(
  echo Installing dependencies ^(first run only, needs internet^)...
  "%VPY%" -m pip install --upgrade pip >nul 2>&1
  "%VPY%" -m pip install -r requirements.txt
  if errorlevel 1 ( echo [ERROR] Dependency installation failed. Check your internet connection. & pause & exit /b 1 )
  echo ok> ".venv\.deps_ok"
)
:deps_ready
if not exist ".env" copy ".env.example" ".env" >nul
start "" /min cmd /c "timeout /t 4 >nul & start http://localhost:8000"
"%VPY%" run.py
echo.
pause
