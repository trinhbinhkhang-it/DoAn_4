@echo off
:: =============================================================================
:: start.bat - Khoi dong TOAN BO pipeline SIEM thuc te (1 lenh)
:: Redis (buffer) + PostgreSQL (hot storage) + Collector + Processor + API/Dashboard
:: UDP nhan log: 1515 (mac dinh, co doi trong .env)
:: Web simulator: http://localhost:2110 (chay rieng)
:: SIEM dashboard: http://localhost:8000
:: =============================================================================
setlocal enabledelayedexpansion

set "PROJECT_DIR=%~dp0"
set "VENV_DIR=%PROJECT_DIR%\.venv"
set "PY=%VENV_DIR%\Scripts\python.exe"

echo.
echo ============================================================================
echo   SIEM LAB - KHOI DONG TOAN BO PIPELINE
echo ============================================================================
echo.

:: 1. Python / venv
where python >nul 2>&1
if errorlevel 1 ( echo [LOI] Chua co Python & pause & exit /b 1 )
if not exist "%PY%" ( python -m venv "%VENV_DIR%" )
call "%VENV_DIR%\Scripts\activate.bat" >nul
python -m pip install -q -r "%PROJECT_DIR%requirements.txt"
if not exist "%PROJECT_DIR%.env" copy "%PROJECT_DIR%.env.example" "%PROJECT_DIR%.env" >nul

:: Doc PORT tu .env (mac dinh 1515)
set "COLLECTOR_PORT=1515"
for /f "usebackq tokens=1,2 delims==" %%a in ("%PROJECT_DIR%.env") do (
    if "%%a"=="COLLECTOR_PORT" set "COLLECTOR_PORT=%%b"
)

:: 2. Docker: Redis + PostgreSQL
echo [1] Khoi dong Redis + PostgreSQL (Docker)...
docker info >nul 2>&1
if errorlevel 1 (
    echo    Docker chua chay -> dang khoi dong Docker Desktop...
    start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    timeout /t 20 /nobreak >nul
)
docker rm -f siem-redis siem-postgres >nul 2>&1
docker run -d --name siem-redis -p 6379:6379 redis:alpine >nul
docker run -d --name siem-postgres -p 5432:5432 -e POSTGRES_DB=siem_db -e POSTGRES_USER=siem_user -e POSTGRES_PASSWORD=siem_password -v siem_pg:/var/lib/postgresql/data postgres:16-alpine >nul
timeout /t 8 /nobreak >nul

:: 3. Schema PostgreSQL
echo [2] Ap dung schema...
type "%PROJECT_DIR%schema_realtime.sql" | docker exec -i siem-postgres psql -U siem_user -d siem_db >nul 2>&1
echo    Xong.

:: 4. Collector (UDP -> Redis)
echo [3] Khoi dong Collector UDP:%COLLECTOR_PORT% ...
set "REDIS_HOST=localhost"
set "REDIS_PORT=6379"
start "SIEM-Collector" cmd /k "cd /d "%PROJECT_DIR%" && call "%VENV_DIR%\Scripts\activate.bat" && set REDIS_HOST=localhost&& set REDIS_PORT=6379&& set COLLECTOR_PORT=%COLLECTOR_PORT%&& python src\siem_collector_redis.py"

:: 5. Processor (Redis -> PostgreSQL)
echo [4] Khoi dong Stream Processor...
start "SIEM-Processor" cmd /k "cd /d "%PROJECT_DIR%" && call "%VENV_DIR%\Scripts\activate.bat" && set REDIS_HOST=localhost&& set REDIS_PORT=6379&& python src\siem_processor_redis.py"

:: 6. API + Dashboard
echo [5] Khoi dong Dashboard API...
start "SIEM-API" cmd /k "cd /d "%PROJECT_DIR%" && call "%VENV_DIR%\Scripts\activate.bat" && set DATABASE_URL=postgresql://siem_user:siem_password@localhost:5432/siem_db&& set COLLECTOR_PORT=%COLLECTOR_PORT%&& python -m uvicorn src.api.main_realtime:app --host 0.0.0.0 --port 8000"

echo.
echo ============================================================================
echo   SAN SANG:
echo     SIEM Dashboard : http://localhost:8000/
echo     API Docs       : http://localhost:8000/docs
echo     UDP Syslog     : 127.0.0.1:%COLLECTOR_PORT%
echo     Web mo phong   : http://localhost:2110 (chay rieng)
echo     Tai khoan      : admin / admin123
echo.
echo   LU U Y: Dat web mo phong gui log ve 127.0.0.1:%COLLECTOR_PORT%/UDP
echo   Dong cac cua so SIGNALED de tat he thong.
echo ============================================================================
pause
