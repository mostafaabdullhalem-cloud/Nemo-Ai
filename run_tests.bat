@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" call run_setup_only.bat
set PYTHONWARNINGS=ignore
".venv\Scripts\python.exe" -W ignore -m unittest discover -s tests
echo.
echo (Browser tests are skipped unless you run: .venv\Scripts\python -m pip install -r requirements-dev.txt ^&^& .venv\Scripts\python -m playwright install chromium)
pause
