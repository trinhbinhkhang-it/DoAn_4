@echo off
:: =============================================================================
:: start_frontend.bat - Chỉ chạy Frontend (HTML/CSS/JS thuần) trên cổng 5500
:: Chạy: start_frontend.bat
:: =============================================================================

setlocal enabledelayedexpansion
set "PROJECT_DIR=%~dp0"
set "FRONTEND_DIR=%PROJECT_DIR%frontend"

echo ============================================================================
echo   SIEM Lab - Chay Frontend (HTML/CSS/JS thuần)
echo ============================================================================
echo.

if not exist "%FRONTEND_DIR%\index.html" (
    echo [LOI] Khong tim thay frontend\index.html
    pause
    exit /b 1
)

echo [OK] Tim thay frontend tai: %FRONTEND_DIR%
echo [OK] Dang khoi chay server tai http://localhost:5500
echo [OK] Mo trinh duyet va truy cap: http://localhost:5500
echo.
echo   Luu y: Can chay FastAPI API (cổng 8000) truoc de frontend goi duoc API.
echo   De dung: Dong cua so nay hoac Ctrl+C
echo ============================================================================
echo.

cd /d "%FRONTEND_DIR%"
python -m http.server 5500
