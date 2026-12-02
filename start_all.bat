@echo off
:: =============================================================================
:: start_all.bat - Khoi dong toan bo he thong SIEM bang 1 lenh
:: Chua: start_all.bat
:: =============================================================================

@echo off
setlocal enabledelayedexpansion

set "PROJECT_DIR=%~dp0"
set "VENV_DIR=%PROJECT_DIR%\.venv"

echo.
echo ============================================================================
echo   SIEM Lab - Khoi dong toan bo he thong
echo ============================================================================
echo.

:: Kiem tra Python
echo [1] Kiem tra Python...
where python >nul 2>&1
if errorlevel 1 (
    echo [LOI] Khong tim thay Python. Vui long cai Python tu python.org
    pause
    exit /b 1
)
echo [OK] Tim thay Python.

:: Tao venv neu chua co
echo [2] Kiem tra va tao .venv...
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo   Dang tao .venv...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [LOI] Khong the tao .venv. Dong tat ca cua so Python chay.
        pause
        exit /b 1
    )
)
echo [OK] .venv san sang.

:: Cai thu vien
echo [3] Cai dat thu vien...
call "%VENV_DIR%\Scripts\activate.bat"
python -m pip install -r "%PROJECT_DIR%\requirements.txt"
if errorlevel 1 (
    echo [CANH BAO] Cai dat that bai, nhung van chay tiep neu co thu vien co san.
)
echo [OK] Thu vien da san sang.

:: Tao .env neu chua co
echo [4] Kiem tra file .env...
if not exist "%PROJECT_DIR%\.env" (
    if exist "%PROJECT_DIR%\.env.example" (
        copy "%PROJECT_DIR%\.env.example" "%PROJECT_DIR%\.env" >nul
    )
)
echo [OK] .env san sang.

:: Khoi dong API (cua so moi)
echo [5] Khoi dong FastAPI API (cong 8000)...
start "" cmd /k "cd /d "%PROJECT_DIR%" && call "%VENV_DIR%\Scripts\activate.bat" && echo ================= API SERVER ================= && uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000"
echo [OK] API da duoc khoi dong trong cua so moi.

:: Khoi dong Frontend (cua so moi)
echo [6] Khoi dong Frontend (cong 5500)...
start "" cmd /k "cd /d "%PROJECT_DIR%\frontend" && python -m http.server 5500"
echo [OK] Frontend da duoc khoi dong trong cua so moi.

echo.
echo ============================================================================
echo   DA KHOI DONG XONG TAT CA DICH VU
echo ============================================================================
echo.
echo   Frontend:  http://localhost:5500
echo   API Docs: http://localhost:8000/docs
echo   Tai khoan: admin / admin123
echo.
echo   LUU Y: Dong tat ca cua so CMD de tat dich vu.
echo.
echo   Bam phim bat ky de dong cua so nay...
pause >nul
