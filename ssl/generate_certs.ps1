# =============================================================================
# ssl/generate_certs.ps1 - Tạo chứng thư chữ ký tự cho SIEM (SSL/TLS)
# Chạy: powershell -ExecutionPolicy Bypass -File ssl/generate_certs.ps1
# =============================================================================

$ErrorActionPreference = "Stop"
$SSL_DIR = "$PSScriptRoot"
$CERT_NAME = "siem"
$DAYS = 365

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🔐 Tạo Chứng thư Chữ ký Tự cho SIEM Lab" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# Check openssl
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    Write-Host "❌ OpenSSL chưa được cài đặt. Vui lòng cài OpenSSL trước." -ForegroundColor Red
    exit 1
}

# Create private key
Write-Host "[1/4] Tạo private key..."
& openssl genrsa -out "$SSL_DIR\$CERT_NAME.key" 2048
if ($LASTEXITCODE -ne 0) { Write-Host "❌ Lỗi tạo private key" -ForegroundColor Red; exit 1 }

# Create CSR
Write-Host "[2/4] Tạo CSR (Certificate Signing Request)..."
& openssl req -new -key "$SSL_DIR\$CERT_NAME.key" -out "$SSL_DIR\$CERT_NAME.csr" -config "$SSL_DIR\openssl-siem.cnf"
if ($LASTEXITCODE -ne 0) { Write-Host "❌ Lỗi tạo CSR" -ForegroundColor Red; exit 1 }

# Create self-signed certificate
Write-Host "[3/4] Tạo chứng thư chữ ký tự (hiệu lực $DAYS ngày)..."
& openssl x509 -req -days $DAYS -in "$SSL_DIR\$CERT_NAME.csr" -signkey "$SSL_DIR\$CERT_NAME.key" -out "$SSL_DIR\$CERT_NAME.crt" -extensions v3_req -extfile "$SSL_DIR\openssl-siem.cnf"
if ($LASTEXITCODE -ne 0) { Write-Host "❌ Lỗi tạo chứng thư" -ForegroundColor Red; exit 1 }

# Create PFX bundle (for Windows)
Write-Host "[4/4] Tạo PFX bundle..."
& openssl pkcs12 -export -out "$SSL_DIR\$CERT_NAME.pfx" -inkey "$SSL_DIR\$CERT_NAME.key" -in "$SSL_DIR\$CERT_NAME.crt" -passout pass:siem123
if ($LASTEXITCODE -ne 0) { Write-Host "❌ Lỗi tạo PFX" -ForegroundColor Red; exit 1 }

# Cleanup CSR
Remove-Item "$SSL_DIR\$CERT_NAME.csr" -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ✅ Đã tạo xong chứng thư SSL/TLS" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "📁 Các tệp đã tạo:" -ForegroundColor Yellow
Write-Host "   - $SSL_DIR\$CERT_NAME.key      (Private key)"
Write-Host "   - $SSL_DIR\$CERT_NAME.crt      (Public certificate)"
Write-Host "   - $SSL_DIR\$CERT_NAME.pfx      (PFX bundle, mật khẩu: siem123)"
Write-Host ""
Write-Host "📋 Các bước tiếp theo:" -ForegroundColor Yellow
Write-Host "   1. Cập nhật docker-compose.yml để mount chứng thư vào container"
Write-Host "   2. Cấu hình uvicorn chạy HTTPS với --ssl-keyfile và --ssl-certfile"
Write-Host "   3. Cấu hình collector nhận Syslog qua TCP/TLS cổng 6514"
Write-Host "   4. Trên máy khách, thêm siem.local vào hosts file trỏ đến IP server"
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
