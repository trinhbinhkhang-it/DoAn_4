@echo off
:: =============================================================================
:: stop_all.bat - Dừng tất cả dịch vụ SIEM (Windows CMD)
:: Chạy: stop_all.bat
:: =============================================================================

@echo off
echo ============================================================================
echo   SIEM Lab - Dung tat ca dich vu
echo ============================================================================
echo.

:: Dung python chay cac script SIEM
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *collector_kafka*" >nul 2>&1
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *stream_processor*" >nul 2>&1
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *dashboard*" >nul 2>&1
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *src.api.main*" >nul 2>&1

:: Dung uvicorn va streamlit neu chay thang python
taskkill /F /IM uvicorn.exe >nul 2>&1
taskkill /F /IM streamlit.exe >nul 2>&1

:: Dung cmd.exe con lai chay cac lenh SIEM
taskkill /F /IM cmd.exe /FI "WINDOWTITLE eq *streamlit*" >nul 2>&1
taskkill /F /IM cmd.exe /FI "WINDOWTITLE eq *uvicorn*" >nul 2>&1
taskkill /F /IM cmd.exe /FI "WINDOWTITLE eq *collector_kafka*" >nul 2>&1
taskkill /F /IM cmd.exe /FI "WINDOWTITLE eq *stream_processor*" >nul 2>&1

echo.
echo ============================================================================
echo   DA DUNG TAT CẢ DỊCH VỤ SIEM
echo ============================================================================
pause
