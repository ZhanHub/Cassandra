@echo off
setlocal

rem Port 8000 is taken by Splunk on this machine, so Cassandra uses 8080 by default.
rem To use another port: set PHANTOM_PORT=9000 before running this script.
if "%PHANTOM_PORT%"=="" set PHANTOM_PORT=8080

where py >nul 2>nul && (set PY=py) || (set PY=python)

if not exist .venv\Scripts\python.exe (
    echo [Cassandra] creating virtual environment...
    %PY% -m venv .venv
)

set VPY=.venv\Scripts\python.exe

echo [Cassandra] installing dependencies...
%VPY% -m pip install --upgrade pip >nul
%VPY% -m pip install -r requirements.txt

echo [Cassandra] starting server on http://127.0.0.1:%PHANTOM_PORT%  (admin password: PHANTOM_ADMIN_PASSWORD in .env or see console)
echo [Cassandra] collect real data in another terminal:  .venv\Scripts\python -m agent --server http://127.0.0.1:%PHANTOM_PORT% --follow
%VPY% -m uvicorn app.main:app --port %PHANTOM_PORT%

echo.
echo [Cassandra] server stopped. Press any key to close this window.
pause >nul

endlocal
