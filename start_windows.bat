@echo off
setlocal
cd /d "%~dp0" || goto failed

where py >nul 2>&1
if errorlevel 1 goto try_python
py -3.12 -c "import sys; sys.exit(sys.version_info[:2] != (3, 12))" >nul 2>&1
if errorlevel 1 goto try_python
py -3.12 launch.py %*
goto finished

:try_python
where python >nul 2>&1
if errorlevel 1 goto missing_python
python -c "import sys; sys.exit(sys.version_info[:2] != (3, 12))" >nul 2>&1
if errorlevel 1 goto missing_python
python launch.py %*
goto finished

:missing_python
echo CyberEase needs Python 3.12. Install it from python.org, then try again.
:failed
echo See TROUBLESHOOTING.md if you need help.
pause
exit /b 1

:finished
set "result=%errorlevel%"
if not "%result%"=="0" pause
exit /b %result%
