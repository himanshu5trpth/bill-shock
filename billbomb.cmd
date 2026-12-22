@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%bill-shock\scripts\billbomb.py" %*
exit /b %ERRORLEVEL%
