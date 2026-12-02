@echo off
:: =============================================================================
:: start.bat - Khoi dong TOAN BO he thong bang 1 lenh (1 cua so CMD)
:: Giao dien va API chung cong 8000 -> KHONG con loi CORS
:: Chay: start.bat
:: =============================================================================

setlocal enabledelayedexpansion

set "PROJECT_DIR=%~dp0"
set "VENV_DIR=%PROJECT_DIR%\.venv"

echo.
echo ============================================================================
echo   SIEM Lab - Khoi dong he thong (Giao dien + API chung cong 8000)
echo ============================================================================
echo.

:: 1. Kiem tra Python
where python >nul 2>&1
if errorlevel 1 (
    echo [LOI] Khong tim thay Python. Cai Python tu python.org.
    pause
    exit /b 1
)

:: 2. Tao venv neu chua co
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo [1] Dang tao .venv...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [LOI] Khong the tao .venv. Dong tat ca cua so Python roi thu lai.
        pause
        exit /b 1
    )
)

:: 3. Kich hoat venv & cai thu vien
echo [2] Kiem tra/cai dat thu vien...
call "%VENV_DIR%\Scripts\activate.bat"
python -m pip install -q -r "%PROJECT_DIR%\requirements.txt"

:: 4. Tao .env neu chua co
if not exist "%PROJECT_DIR%\.env" (
    if exist "%PROJECT_DIR%\.env.example" (
        copy "%PROJECT_DIR%\.env.example" "%PROJECT_DIR%\.env" >nul
    )
)

:: 5. Khoi dong API + Giao dien (CHUNG 1 CONG)
echo [3] Khoi dong he thong tai http://localhost:8000 ...
echo.
echo ============================================================================
echo   SAN SANG:
echo     Giao dien (Dashboard): http://localhost:8000/
echo     API Docs (Swagger):   http://localhost:8000/docs
echo     Tai khoan:            admin / admin123
echo.
echo   Nhan Ctrl+C de dung. Dong cua so nay de tat he thong.
echo ============================================================================
echo.

cd /d "%PROJECT_DIR%"
uvicorn src.api.main_demo:app --host 0.0.0.0 --port 8000

pause
