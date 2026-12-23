@echo off
setlocal
cd /d "%~dp0"
set "APP=src\tdl_web.py"
if /i "%~1"=="telethon" set "APP=src\app.py"
if not exist ".venv\Scripts\python.exe" (
  py -3.11 -m venv .venv
  if errorlevel 1 goto error
)
".venv\Scripts\python.exe" -I -c "import fastapi, uvicorn, telethon, jinja2" >nul 2>&1
if errorlevel 1 (
  ".venv\Scripts\python.exe" -I -m pip install -r requirements-lock.txt
  if errorlevel 1 goto error
)
if /i not "%~1"=="telethon" (
  ".venv\Scripts\python.exe" -E -s scripts\setup_tdl.py
  if errorlevel 1 goto error
)
".venv\Scripts\python.exe" -E -s "%APP%"
exit /b %ERRORLEVEL%
:error
echo Failed to prepare EXP-005. Check Python 3.11 and the preceding error.
exit /b 1
