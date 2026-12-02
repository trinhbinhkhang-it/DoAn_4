# =============================================================================
# start_all.ps1 - Khởi động toàn bộ hệ thống SIEM bằng 1 lệnh (Windows PowerShell)
# Chạy: .\start_all.ps1
# =============================================================================

$ErrorActionPreference = "Continue"
$PROJECT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Definition
$VENV_DIR = "$PROJECT_DIR\.venv"
$ENV_FILE = "$PROJECT_DIR\.env"
$ENV_EXAMPLE = "$PROJECT_DIR\.env.example"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  🚀 SIEM Lab - Khởi động toàn bộ hệ thống (All-in-One)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# ---------------------------------------------------------
# 1. Kiểm tra Python
# ---------------------------------------------------------
Write-Host "[1/7] Kiểm tra Python..." -ForegroundColor Yellow
$pythonExe = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonExe) {
    Write-Host "❌ Python chưa được cài đặt hoặc không có trong PATH." -ForegroundColor Red
    Write-Host "   Vui lòng cài Python từ https://python.org rồi chạy lại." -ForegroundColor Red
    exit 1
}
Write-Host "   ✅ Tìm thấy Python: $($pythonExe.Source)" -ForegroundColor Green

# ---------------------------------------------------------
# 2. Tạo Virtual Environment (nếu chưa có)
# ---------------------------------------------------------
Write-Host "[2/7] Kiểm tra Virtual Environment..." -ForegroundColor Yellow
if (-not (Test-Path $VENV_DIR)) {
    Write-Host "   Tạo .venv... (có thể mất vài phút)"
    python -m venv $VENV_DIR
    if ($LASTEXITCODE -ne 0) {
        Write-Host "❌ Không thể tạo .venv" -ForegroundColor Red
        exit 1
    }
}
Write-Host "   ✅ .venv sẵn sàng" -ForegroundColor Green

# ---------------------------------------------------------
# 3. Kích hoạt venv & cài thư viện
# ---------------------------------------------------------
Write-Host "[3/7] Cài đặt thư viện Python..." -ForegroundColor Yellow
$activateScript = "$VENV_DIR\Scripts\Activate.ps1"
& $activateScript | Out-Null

$pipReq = python -m pip install -r "$PROJECT_DIR\requirements.txt"
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Cài đặt thư viện thất bại. Kiểm tra kết nối internet." -ForegroundColor Red
    exit 1
}
Write-Host "   ✅ Đã cài xong requirements.txt" -ForegroundColor Green

# ---------------------------------------------------------
# 4. Tạo .env từ .env.example (nếu chưa có)
# ---------------------------------------------------------
Write-Host "[4/7] Kiểm tra file .env..." -ForegroundColor Yellow
if (-not (Test-Path $ENV_FILE)) {
    if (Test-Path $ENV_EXAMPLE) {
        Copy-Item $ENV_EXAMPLE $ENV_FILE
        Write-Host "   ✅ Đã tạo .env từ .env.example (hãy mở .env để điền Email & App Password thật)" -ForegroundColor Green
    } else {
        Write-Host "   ⚠️ Không tìm thấy .env.example, bỏ qua tạo .env" -ForegroundColor Yellow
    }
} else {
    Write-Host "   ✅ .env đã tồn tại" -ForegroundColor Green
}

# ---------------------------------------------------------
# 5. Khởi tạo database PostgreSQL (nếu có)
# ---------------------------------------------------------
Write-Host "[5/7] Kiểm tra PostgreSQL..." -ForegroundColor Yellow
$psqlExe = Get-Command psql -ErrorAction SilentlyContinue
if ($psqlExe) {
    $schemaFile = "$PROJECT_DIR\schema_phase3.sql"
    if (Test-Path $schemaFile) {
        Write-Host "   Tải schema_phase3.sql vào PostgreSQL..."
        & psql -U siem_user -d siem_db -f $schemaFile 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "   ✅ Schema đã được áp dụng" -ForegroundColor Green
        } else {
            Write-Host "   ⚠️ Không thể áp dụng schema (có thể PostgreSQL chưa chạy hoặc chưa tạo user/db)" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host "   ⚠️ psql không tìm thấy, bỏ qua khởi tạo database (hãy khởi tạo thủ công)" -ForegroundColor Yellow
}

# ---------------------------------------------------------
# 6. Khởi động các dịch vụ nền
# ---------------------------------------------------------
Write-Host "[6/7] Khởi động các dịch vụ..." -ForegroundColor Yellow

function Start-Backend {
    param(
        [string]$Name,
        [string]$Script,
        [string]$Args = "",
        [hashtable]$Env = @{}
    )
    Write-Host "   Đang khởi động $Name..."
    $envVars = ""
    foreach ($k in $Env.Keys) {
        $envVars += " $k=$($Env[$k])"
    }
    $fullCmd = "python $Script $Args"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$PROJECT_DIR'; & $activateScript; $env $fullCmd" -WindowStyle Hidden
    Write-Host "   ✅ $Name đã khởi động (chạy nền)" -ForegroundColor Green
}

# Lấy PORT từ .env nếu có
$envApiPort = "8000"
if (Test-Path $ENV_FILE) {
    $envContent = Get-Content $ENV_FILE -Raw
    if ($envContent -match "API_PORT=(\d+)") {
        $envApiPort = $Matches[1]
    }
}

# 6a. Collector Kafka (Syslog UDP 514 → Kafka)
Start-Backend -Name "Collector Kafka" -Script "src\collector_kafka.py" -Env @{
    KAFKA_BOOTSTRAP_SERVERS = "localhost:9092"
    KAFKA_TOPIC_RAW = "syslog-raw"
    COLLECTOR_HOST = "0.0.0.0"
    COLLECTOR_PORT = "514"
}

# 6b. Stream Processor (Kafka → PostgreSQL + MinIO)
Start-Backend -Name "Stream Processor" -Script "src\stream_processor.py" -Env @{
    KAFKA_BOOTSTRAP_SERVERS = "localhost:9092"
    KAFKA_TOPIC_RAW = "syslog-raw"
    KAFKA_GROUP_ID = "siem-processor-group"
    MINIO_ENDPOINT = "localhost"
    MINIO_PORT = "9000"
    MINIO_ACCESS_KEY = "minioadmin"
    MINIO_SECRET_KEY = "minioadmin"
    MINIO_BUCKET_RAW = "siem-raw-logs"
}

# 6c. FastAPI API
Start-Backend -Name "FastAPI API" -Script "src\api\main.py" -Args "--host 0.0.0.0 --port $envApiPort" -Env @{
    DB_HOST = "localhost"
    DB_PORT = "5432"
    DB_NAME = "siem_db"
    DB_USER = "siem_user"
    DB_PASSWORD = "siem_password"
    API_SECRET_KEY = "siem-secret-key-change-in-production"
    API_PORT = $envApiPort
    API_RATE_LIMIT = "100"
    API_RATE_WINDOW = "60"
    MINIO_ENDPOINT = "localhost"
    MINIO_PORT = "9000"
    MINIO_ACCESS_KEY = "minioadmin"
    MINIO_SECRET_KEY = "minioadmin"
    MINIO_BUCKET_RAW = "siem-raw-logs"
}

# 6e. Frontend (HTML/CSS/JS thuần) - cổng 5500
Write-Host "   Đang khởi động Frontend HTTP (cổng 5500)..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$PROJECT_DIR\frontend'; python -m http.server 5500" -WindowStyle Hidden
Write-Host "   ✅ Frontend HTTP đã khởi động (chạy nền)" -ForegroundColor Green

# 6f. Streamlit Dashboard (tùy chọn, có thể bỏ nếu chỉ dùng Frontend)
Start-Backend -Name "Streamlit Dashboard" -Script "src\dashboard.py" -Env @{
    API_URL = "http://localhost:$envApiPort"
    API_SECRET_KEY = "siem-secret-key-change-in-production"
    ADMIN_USERNAME = "admin"
    ADMIN_PASSWORD = "admin123"
    SIEM_SENDER_EMAIL = "your_email@gmail.com"
    SIEM_APP_PASSWORD = "xxxx xxxx xxxx xxxx"
    SIEM_RECEIVER_EMAIL = "your_email@gmail.com"
    ENABLE_REAL_EMAIL = "False"
}

# ---------------------------------------------------------
# 7. Hoàn tất & hướng dẫn
# ---------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ✅ TẤT CẢ DỊCH VỤ ĐÃ KHỞI ĐỘNG" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "🌐 Frontend (HTML/CSS/JS): http://localhost:5500" -ForegroundColor Yellow
Write-Host "🔌 API Document (Swagger): http://localhost:$envApiPort/docs" -ForegroundColor Yellow
Write-Host "📡 API Base URL: http://localhost:$envApiPort" -ForegroundColor Yellow
Write-Host "📊 Dashboard (Streamlit): http://localhost:8501 (tùy chọn)" -ForegroundColor Yellow
Write-Host ""
Write-Host "🔑 Tài khoản mặc định:" -ForegroundColor Yellow
Write-Host "   Username: admin" -ForegroundColor Yellow
Write-Host "   Password: admin123  (có thể đổi trong file .env)" -ForegroundColor Yellow
Write-Host ""
Write-Host "📝 Lưu ý:" -ForegroundColor Yellow
Write-Host "   - Mở file .env để điền Email & App Password thật trước khi bật gửi email." -ForegroundColor Yellow
Write-Host "   - Nếu dùng Docker, hãy chạy: docker-compose up -d" -ForegroundColor Yellow
Write-Host "   - Để dừng tất cả: đóng các cửa sổ PowerShell đang chạy hoặc dùng Task Manager." -ForegroundColor Yellow
Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
