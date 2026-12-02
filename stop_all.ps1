# =============================================================================
# stop_all.ps1 - Dừng tất cả dịch vụ SIEM đang chạy (Windows PowerShell)
# Chạy: .\stop_all.ps1
# =============================================================================

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🛑 SIEM Lab - Dừng tất cả dịch vụ" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$processNames = @(
    "collector_kafka.py",
    "stream_processor.py",
    "uvicorn",
    "streamlit",
    "src.api.main:app",
    "src/dashboard.py"
)

$stopped = 0

foreach ($name in $processNames) {
    $procs = Get-Process -Name "python" -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -like "*$name*" -or $_.CommandLine -like "*$name*"
    }
    foreach ($p in $procs) {
        try {
            Write-Host "   Đang dừng: $($p.ProcessName) (PID: $($p.Id))" -ForegroundColor Yellow
            Stop-Process -Id $p.Id -Force -ErrorAction Stop
            $stopped++
        } catch {
            Write-Host "   ⚠️ Không thể dừng PID $($p.Id)" -ForegroundColor Yellow
        }
    }
}

# Cũng dừng các cmd.exe đang chạy streamlit/uvicorn (từ start_all.bat)
$cmdProcs = Get-Process -Name "cmd" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -like "*streamlit*" -or $_.CommandLine -like "*uvicorn*" -or $_.CommandLine -like "*collector_kafka*" -or $_.CommandLine -like "*stream_processor*"
}
foreach ($p in $cmdProcs) {
    try {
        Write-Host "   Đang dừng: cmd.exe (PID: $($p.Id))" -ForegroundColor Yellow
        Stop-Process -Id $p.Id -Force -ErrorAction Stop
        $stopped++
    } catch {
        Write-Host "   ⚠️ Không thể dừng cmd PID $($p.Id)" -ForegroundColor Yellow
    }
}

Write-Host ""
if ($stopped -gt 0) {
    Write-Host "✅ Đã dừng $stopped tiến trình." -ForegroundColor Green
} else {
    Write-Host "ℹ️ Không tìm thấy tiến trình SIEM nào đang chạy." -ForegroundColor Yellow
}
Write-Host ""
