# 📘 TÀI LIỆU KỸ THUẬT HỆ THỐNG SIEM THU THẬP & PHÂN TÍCH LOG

**Phiên bản:** 3.0  
**Ngày cập nhật:** 03/12/2026  
**Đối tượng:** Kỹ sư triển khai, người review đồ án, đội ngũ vận hành  

---

## MỤC LỤC

1. [Tổng quan hệ thống](#1-tổng-quan-hệ-thống)
2. [Kiến trúc tổng thể](#2-kiến-trúc-tổng-thể)
3. [Cơ chế thu thập log](#3-cơ-chế-thu-thập-log)
4. [Chuẩn hóa dữ liệu (Unified Schema)](#4-chuẩn-hóa-dữ-liệu-unified-schema)
5. [Cơ chế phân loại & phát hiện tấn công](#5-cơ-chế-phân-loại--phát-hiện-tấn-công)
6. [Lưu trữ dữ liệu](#6-lưu-trữ-dữ-liệu)
7. [Cảnh báo email](#7-cảnh-báo-email)
8. [REST API](#8-rest-api)
9. [Giao diện người dùng](#9-giao-diện-người-dùng)
10. [Cấu hình hệ thống](#10-cấu-hình-hệ-thống)
11. [Hướng dẫn cài đặt & vận hành](#11-hướng-dẫn-cài-đặt--vận-hành)
12. [Bảo mật & phân quyền](#12-bảo-mật--phân-quyền)
13. [Giám sát & xử lý sự cố](#13-giám-sát--xử-lý-sự-cố)
14. [Phụ lục](#14-phụ-lục)

---

## 1. TỔNG QUAN HỆ THỐNG

### 1.1. Mục đích

Hệ thống SIEM (Security Information and Event Management) được xây dựng để:

- **Thu thập** log từ nhiều thiết bị khác nhau (router, firewall, Linux, Windows) qua giao thức Syslog
- **Chuẩn hóa** các định dạng log khác nhau về một schema thống nhất (Unified Schema)
- **Phân loại** sự kiện thành 3 lớp: `Normal`, `Scan/Probe`, `Real Attack`
- **Lưu trữ** log theo kiến trúc Hot/Cold (cảnh báo trong PostgreSQL, raw log trong MinIO)
- **Cảnh báo** qua email khi phát hiện tấn công
- **Hiển thị** kết quả qua dashboard web với phân quyền người dùng

### 1.2. Phạm vi

Tài liệu này mô tả **hệ thống SIEM thu thập và phân tích log** — bao gồm pipeline xử lý, lưu trữ, API và giao diện. Không bao gồm môi trường mô phỏng (GNS3) hay công cụ sinh log kiểm thử.

### 1.3. Công nghệ sử dụng

| Thành phần | Công nghệ |
|-----------|-----------|
| Ngôn ngữ | Python 3.11 |
| Thu thập log | Python socket (UDP/TCP Syslog), rsyslog |
| Xử lý stream | Apache Kafka, Python Stream Processor |
| Cơ sở dữ liệu | PostgreSQL / TimescaleDB, MinIO (S3-compatible) |
| API | FastAPI + Uvicorn |
| Giao diện | HTML/CSS/JavaScript thuần (Enterprise Flat UI) |
| Biểu đồ | Chart.js |
| Xác thực | JWT (python-jose), bcrypt (passlib) |
| Triển khai | Docker Compose, Kubernetes (k8s manifests) |
| Chart cổ điển | matplotlib, plotly, numpy, pandas |

---

## 2. KIẾN TRÚC TỔNG THỂ

### 2.1. Luồng dữ liệu

```
Thiết bị mạng/Server
        │ Syslog UDP 514 (hoặc TCP/TLS 6514)
        ▼
Collector (collector_kafka.py / collector_tls.py)
        │
        ▼
Kafka Topic: syslog-raw (buffer)
        │
        ▼
Stream Processor (stream_processor.py)
        ├── Phân loại (HybridDetector)
        ├── Hot Storage → PostgreSQL (cảnh báo)
        └── Cold Storage → MinIO (raw log đầy đủ)
        │
        ▼
FastAPI REST API (src/api/)
        │
        ▼
Dashboard (frontend/) → http://localhost:8000/
```

### 2.2. Các module chính

| Module | File | Chức năng |
|--------|------|-----------|
| Collector UDP | `collector.py`, `collector_kafka.py` | Nhận Syslog UDP 514, gửi vào Kafka |
| Collector TLS | `collector_tls.py` | Nhận Syslog TCP/TLS 6514 |
| Parser & Pipeline | `src/pipeline.py` | Chuẩn hóa, gán nhãn, phân loại |
| Stream Processor | `src/stream_processor.py` | Consume Kafka, routing Hot/Cold |
| Hot Storage | `src/alert_hot_storage.py` | Lưu cảnh báo vào PostgreSQL |
| Cold Storage | `src/minio_storage.py` | Lưu raw log vào MinIO |
| Database | `src/db.py` | Connection pool PostgreSQL |
| REST API | `src/api/routes.py` | Các endpoint API |
| Auth | `src/api/auth.py` | JWT, bcrypt |
| Quota/Rate limit | `src/api/quota.py` | Giới hạn yêu cầu & log/ngày |
| Rules | `src/api/models.py` | Schema luật chuẩn & luật người dùng |
| Demo Store | `src/api/demo_store.py` | Lưu JSON (chế độ không cần DB) |
| Frontend | `frontend/index.html`, `app.js`, `style.css` | Giao diện web |

---

## 3. CƠ CHẾ THU THẬP LOG

### 3.1. Giao thức Syslog

- **Cổng mặc định:** UDP 514 (theo RFC 3164/5424)
- **Cổng bảo mật:** TCP/TLS 6514 (khuyến nghị production)
- **Định dạng:** Mỗi dòng log gồm timestamp ISO 8601 + tag + message

### 3.2. Collector

**File:** `src/collector_kafka.py`

```python
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 514))
while True:
    data, addr = sock.recvfrom(65535)
    # Ghi file raw backup
    # Gửi lên Kafka topic syslog-raw
```

**Biến môi trường:**
| Biến | Mặc định | Mô tả |
|------|----------|-------|
| `COLLECTOR_HOST` | `0.0.0.0` | Địa chỉ lắng nghe |
| `COLLECTOR_PORT` | `514` | Cổng lắng nghe |
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka broker |
| `KAFKA_TOPIC_RAW` | `syslog-raw` | Topic nhận log thô |

### 3.3. Collector TLS

**File:** `src/collector_tls.py` — dùng `ssl.create_default_context()` + `wrap_socket()` để nhận log mã hóa qua TCP 6514. Yêu cầu chứng thư trong `ssl/`.

### 3.4. Các luồng thu thập

| Luồng | File | Mô tả |
|-------|------|-------|
| UDP → Kafka | `collector_kafka.py` | Lab/development |
| TCP/TLS → Kafka | `collector_tls.py` | Production |
| UDP → File | `scripts/simple_collector.py` | Demo đơn giản, không cần Kafka/DB |
| rsyslog | `rsyslog-siem.conf` | Cấu hình syslog daemon trên Linux |

---

## 4. CHUẨN HÓA DỮ LIỆU (UNIFIED SCHEMA)

### 4.1. Các parser

**File:** `src/pipeline.py`

| Parser | Thiết bị | Format |
|--------|---------|--------|
| `parse_router_line()` | MikroTik CHR / Cisco | `timestamp message`, regex flow `src:port->dst:port` |
| `parse_linux_line()` | Ubuntu auth.log, Apache | Regex web access, sshd failed/accepted |
| `parse_windows_line()` | Windows Sysmon/Event Log | Regex `EventID` |

### 4.2. Unified Schema

Mọi log sau khi parse có các trường:

| Trường | Kiểu | Mô tả |
|--------|------|-------|
| `timestamp_utc` | string | Thời gian UTC (ISO 8601) |
| `source_node` | string | Tên thiết bị nguồn |
| `log_type` | string | `firewall_syslog`, `web_access`, `linux_auth_sys`, `windows_event` |
| `src_ip`, `src_port` | string | IP/cổng nguồn |
| `dst_ip`, `dst_port` | string | IP/cổng đích |
| `user`, `action`, `status`, `uri` | string | Thông tin ngữ cảnh |
| `raw_message` | string | Log gốc (để điều tra) |

### 4.3. Ground Truth

Ground truth được nạp từ `data/labels/attack_timeline.csv` với các cột: `timestamp_utc, src, dst, technique, detail`. Hàm `get_ground_truth_label()` so khớp log với timeline để gán nhãn thực tế.

---

## 5. CƠ CHẾ PHÂN LOẠI & PHÁT HIỆN TẤN CÔNG

### 5.1. Ba lớp phân loại

| Lớp | Ý nghĩa | Ví dụ |
|-----|---------|-------|
| `Normal` | Trafic bình thường | Login thành công, truy cập web |
| `Scan/Probe` | Dò quét, thăm dò | Nmap, port scan, LAN scan |
| `Real Attack` | Tấn công thực sự | SQLi, LFI, XSS, SSH brute force |

### 5.2. HybridDetectorFinal

**File:** `src/pipeline.py`, lớp `HybridDetectorFinal`

Cơ chế kết hợp:

1. **Pattern tĩnh (Regex):**
   - `SQLI_PATTERN`: `union select`, `or 1=1`
   - `LFI_PATTERN`: `../`, `/etc/passwd`
   - `XSS_PATTERN`: `<script>`, `javascript:`, `onerror=`

2. **Ngưỡng động (Sliding Window):**
   - SSH Brute Force: ≥2 lần failed trong 15 giây
   - Port Scan: ≥2 cổng khác nhau trong 15 giây
   - Dùng `collections.deque` để lưu timestamp và loại bỏ bản ghi cũ

3. **Luật từ DB:**
   - `standard_rules`: quy tắc chuẩn (MITRE ATT&CK)
   - `user_detection_rules`: luật do người dùng đặt
   - `match_rule()` kiểm tra record khớp rule
   - `HybridDetectorFinal._check_db_rules()` ưu tiên user rules trước standard rules

### 5.3. MITRE ATT&CK

| Kỹ thuật | ID | Lớp |
|----------|----|----|
| SQL Injection | T1190 | Real Attack |
| SSH Brute Force | T1110 | Real Attack |
| Port Scan | T1595 | Scan/Probe |
| LAN Scan | T1046 | Scan/Probe |

### 5.4. Phân biệt Test vs Attack

Log được gắn prefix:
- `[ATTACK]` — log tấn công thật → phát cảnh báo
- `[TEST]` — log kiểm thử → không phát cảnh báo
- `[NORMAL]` — log bình thường

SIEM đọc prefix để phân biệt trong quá trình xử lý.

---

## 6. LƯU TRỮ DỮ LIỆU

### 6.1. Hot Storage (PostgreSQL)

**File:** `schema_phase3.sql`

| Bảng | Mô tả |
|------|-------|
| `security_events` | Sự kiện cảnh báo (Real Attack, Scan/Probe) |
| `standard_rules` | Quy tắc chuẩn hệ thống |
| `user_detection_rules` | Luật người dùng |
| `devices` | Thiết bị gửi log |
| `device_heartbeat` | Trạng thái thiết bị |
| `organizations`, `users` | Multi-tenant &RBAC |
| `quotas`, `daily_usage` | Giới hạn & thống kê sử dụng |
| `realtime_stats` | Thống kê theo cửa sổ thời gian |

Chỉ mục: timestamp, class, src_ip, org_id.

### 6.2. Cold Storage (MinIO)

**File:** `src/minio_storage.py`

- Bucket: `siem-raw-logs`
- Object name: `raw/YYYY/MM/DD/{IP}_{timestamp}.json`
- Lưu raw log đầy đủ để điều tra sau này

### 6.3. Chiến lược Hot/Cold

| Loại dữ liệu | Nơi lưu | Lý do |
|--------------|---------|-------|
| Cảnh báo | PostgreSQL | Truy vấn nhanh cho dashboard |
| Raw log | MinIO | Tiết kiệm chi phí, dung lượng lớn |
| Dữ liệu cũ | Retention policy | Xóa sau 30/90/365 ngày |

---

## 7. CẢNH BÁO EMAIL

**File:** `src/alerter_and_storage_pg.py`

- Gửi qua Gmail SMTP (`smtp.gmail.com:587`)
- Dùng App Password (không phải mật khẩu thường)
- Cooldown mặc định 60 giây để tránh spam
- Biến: `SIEM_SENDER_EMAIL`, `SIEM_APP_PASSWORD`, `SIEM_RECEIVER_EMAIL`, `ENABLE_REAL_EMAIL`, `ALERT_COOLDOWN_SEC`

---

## 8. REST API

**Base URL:** `http://localhost:8000`  
**Docs:** `http://localhost:8000/docs` (Swagger UI)

### 8.1. Authentication

| Endpoint | Method | Mô tả |
|----------|--------|-------|
| `/auth/token` | POST | Đăng nhập, nhận JWT |
| `/auth/me` | GET | Thông tin user hiện tại |

### 8.2. Events & Stats

| Endpoint | Method | Mô tả |
|----------|--------|-------|
| `/events` | GET/POST | Danh sách/tạo sự kiện |
| `/stats/{org_id}` | GET | Thống kê tổng quan |

### 8.3. Quản lý

| Endpoint | Method | Mô tả |
|----------|--------|-------|
| `/devices` | GET/POST | Quản lý thiết bị |
| `/standard-rules` | GET/POST | Quy tắc chuẩn |
| `/user-rules` | GET/POST/PUT/DELETE | Luật người dùng |
| `/quota/{org_id}` | GET | Hạn mức |
| `/settings/email` | POST | Cấu hình email |

---

## 9. GIAO DIỆN NGƯỜI DÙNG

**File:** `frontend/index.html`, `style.css`, `app.js`

### 9.1. Đăng nhập

- Form tập trung giữa màn hình
- Token lưu trong `localStorage` (phiên 2 giờ)

### 9.2. Các trang

| Trang | Chức năng |
|-------|-----------|
| Tổng quan | KPI, biểu đồ donut/bar, trạng thái infra |
| Sự kiện | Bảng chi tiết, lọc theo lớp/IP |
| Phân tích | Precision/Recall/F1, Confusion Matrix |
| Cài đặt | Email, đường dẫn, hoạt động |
| Thiết bị | Quản lý thiết bị gửi log |
| Luật phát hiện | Quy tắc chuẩn & luật người dùng |

### 9.3. Thiết kế

- Enterprise Flat UI / Clean Light
- Font Awesome 6 icons
- Chart.js cho biểu đồ
- Responsive

---

## 10. CẤU HÌNH HỆ THỐNG

### 10.1. Biến môi trường (`.env`)

| Biến | Mặc định | Mô tả |
|------|----------|-------|
| `DB_HOST` | localhost | PostgreSQL host |
| `DB_PORT` | 5432 | PostgreSQL port |
| `DB_NAME` | siem_db | Tên database |
| `DB_USER` | siem_user | User DB |
| `DB_PASSWORD` | siem_password | Password DB |
| `KAFKA_BOOTSTRAP_SERVERS` | localhost:9092 | Kafka |
| `MINIO_ENDPOINT` | localhost | MinIO |
| `SIEM_HOST` | 127.0.0.1 | Địa chỉ SIEM |
| `SIEM_PORT` | 1514 | Cổng nhận log |
| `ADMIN_USERNAME` | admin | Tài khoản admin |
| `ADMIN_PASSWORD` | admin123 | Password admin |
| `API_SECRET_KEY` | ... | Khóa ký JWT |
| `API_TOKEN_EXPIRE_MINUTES` | 120 | Thời hạn token (2h) |

### 10.2. Chế độ Demo

Nếu chưa có PostgreSQL, dùng `src/api/main_demo.py` — lưu dữ liệu trong `demo_store.json` (không cần DB).

---

## 11. HƯỚNG DẪN CÀI ĐẶT & VẬN HÀNH

### 11.1. Cài đặt nhanh (Windows)

```powershell
# 1. Kích hoạt venv
.\.venv\Scripts\Activate.ps1

# 2. Cài thư viện
pip install -r requirements.txt

# 3. Tạo .env
copy .env.example .env

# 4. Chạy hệ thống (1 lệnh)
start.bat
```

### 11.2. Truy cập

| Dịch vụ | URL |
|---------|-----|
| Dashboard | `http://localhost:8000/` |
| API Docs | `http://localhost:8000/docs` |
| Đăng nhập | admin / admin123 |

### 11.3. Docker Compose

```bash
docker-compose up -d
```

### 11.4. Kubernetes

```bash
kubectl apply -k k8s/
```

---

## 12. BẢO MẬT & PHÂN QUYỀN

### 12.1. RBAC

| Vai trò | Quyền |
|---------|-------|
| Admin | Toàn quyền |
| Analyst | Xem sự kiện, stats, quản lý luật |
| Viewer | Chỉ xem tổng quan |

### 12.2. Bảo mật truyền tải

- Phát triển: UDP 514 (không mã hóa)
- Production: TCP/TLS 6514
- Nginx reverse proxy + SSL (file `ssl/nginx-siem.conf`)

### 12.3. Bảo mật file

`.gitignore` chặn: `.env`, `.venv/`, `*.db`, `.idea/`, `archive/`

---

## 13. GIÁM SÁT & XỬ LÝ SỰ CỐ

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|-------------|----------|
| `ERR_CONNECTION_REFUSED` | API chưa chạy | Chạy `start.bat` |
| `WinError 10048` | Cổng bị chiếm | Đổi `SIEM_PORT=1514` |
| CORS blocked | Frontend/API khác cổng | Dùng same-origin (cùng cổng 8000) |
| Log không về | Firewall chặn UDP | Mở port 514/1514 |
| Dashboard trống | Chưa chạy pipeline | `python src/pipeline.py` |

---

## 14. PHỤ LỤC

### 14.1. Cấu trúc thư mục

```
D:\Lab\
├── frontend/           # Giao diện web
├── src/
│   ├── api/            # FastAPI REST API
│   ├── pipeline.py     # Parser & phân loại
│   ├── collector_*.py  # Các collector
│   ├── stream_processor.py
│   └── ...
├── docs/               # Tài liệu
├── k8s/                # Kubernetes manifests
├── ssl/                # Chứng thư SSL
├── schema*.sql         # Database schemas
├── docker-compose.yml
├── requirements.txt
├── start.bat
└── .env.example
```

### 14.2. Tài liệu liên quan

| File | Nội dung |
|------|----------|
| `docs/GIAI_DOAN_1_BAO_CAO.md` | Báo cáo giai đoạn 1 |
| `docs/GIAI_DOAN_2_BAO_CAO.md` | Báo cáo giai đoạn 2 |
| `docs/GIAI_DOAN_3_BAO_CAO.md` | Báo cáo giai đoạn 3 |
| `docs/HUONG_DAN_CAU_HINH_NHAN_LOG.md` | Cấu hình nhận log |

---

**HẾT TÀI LIỆU KỸ THUẬT.**
