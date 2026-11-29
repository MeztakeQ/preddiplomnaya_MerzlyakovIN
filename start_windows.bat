@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
cd /d "%~dp0"

rem Prefer the recommended interpreter, then another installed Python 3.
py -3.12 --version >nul 2>&1
if not errorlevel 1 goto python312
py -3 --version >nul 2>&1
if not errorlevel 1 goto python_launcher
python --version >nul 2>&1
if not errorlevel 1 goto python_path
echo Python not found. Install Python 3.12 x64 from python.org.
echo Then run this file again. See WINDOWS_START.md.
pause
exit /b 1

:python312
py -3.12 start_local.py %*
goto finished

:python_launcher
py -3 start_local.py %*
goto finished

:python_path
python start_local.py %*

:finished
set "ARCHIVE_EXIT_CODE=%ERRORLEVEL%"
if "%ARCHIVE_EXIT_CODE%"=="0" exit /b 0
echo.
echo Startup failed. The error is shown above. See WINDOWS_START.md.
pause
exit /b %ARCHIVE_EXIT_CODE%
