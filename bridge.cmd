@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "PY_EMBED=%LOCALAPPDATA%\FF-Windows-Bridge\tools\python-3.13.9-embed\python.exe"
if exist "%PY_EMBED%" (
  "%PY_EMBED%" "%SCRIPT_DIR%tools\bridge_cli.py" %*
  exit /b %ERRORLEVEL%
)
python "%SCRIPT_DIR%tools\bridge_cli.py" %*
exit /b %ERRORLEVEL%
