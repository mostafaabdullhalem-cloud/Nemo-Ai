@echo off
rem Script installer: copies Nemo AI to %LOCALAPPDATA%\NemoAI, installs dependencies, creates a Desktop shortcut.
setlocal enableextensions
set "DEST=%LOCALAPPDATA%\NemoAI"
echo Installing to %DEST% ...
if not exist "%DEST%" mkdir "%DEST%"
xcopy /E /I /Y /Q "%~dp0*" "%DEST%\" >nul
if exist "%DEST%\.venv" rmdir /S /Q "%DEST%\.venv"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Nemo AI.lnk');$s.TargetPath='%DEST%\Nemo-Desktop.bat';$s.WorkingDirectory='%DEST%';$s.IconLocation='%SystemRoot%\System32\shell32.dll,13';$s.Save()"
echo Preparing the environment (first run, needs internet)...
cd /d "%DEST%"
call run_setup_only.bat
echo.
echo Done. Use the "Nemo AI" shortcut on your Desktop.
pause
