@echo off
setlocal enableextensions
cd /d "%~dp0"
set "PY="
for %%V in (3.13 3.12 3.11 3.10) do ( if not defined PY ( py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V" ) )
if not defined PY ( python -c "import sys; sys.exit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1 && set "PY=python" )
if not defined PY ( echo [ERROR] Python 3.10+ not found. & exit /b 1 )
if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>&1
".venv\Scripts\python.exe" -m pip install -r requirements.txt || exit /b 1
echo ok> ".venv\.deps_ok"
if not exist ".env" copy ".env.example" ".env" >nul
