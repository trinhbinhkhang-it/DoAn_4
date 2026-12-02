# 📋 BÁO CÁO GIAI ĐOẠN 1: ĐỔ VỨNG NỀN HỆ THỐNG SIEM

**Dự án:** SIEM Log Analysis Lab  
**Thời gian:** Giai đoạn 1 (1-2 tháng)  
**Trạng thái:** ✅ Hoàn thành giai đoạn 1  
**Ngày báo cáo:** 01/12/2026  

---

## 1. TỔNG QUAN

Giai đoạn 1 tập trung vào việc xây dựng nền tảng cốt lõi cho hệ thống SIEM (Security Information and Event Management). Hệ thống có khả năng thu thập log từ thiết bị mạng qua Syslog, chuẩn hóa dữ liệu, phân loại sự kiện bảo mật thành 3 lớp (Normal / Scan/Probe / Real Attack), lưu trữ vào cơ sở dữ liệu quan hệ (PostgreSQL), và cung cấp giao diện giám sát web với phân quyền người dùng.

---

## 2. CÁC THÀNH PHẦN ĐÃ XÂY DỰNG

### 2.1. Cơ sở dữ liệu PostgreSQL

**File:** `schema.sql`

Các bảng đã tạo:
| Bảng | Mô tả | Cột chính |
|------|-------|-----------|
| `security_events` | Lưu sự kiện bảo mật (hot storage) | id, timestamp_utc, source_node, log_type, src_ip, dst_ip, dst_port, predicted_class, confidence, reason, raw_message |
| `system_config` | Lưu cấu hình hệ thống (email, threshold, v.v.) | key, value, updated_at |
| `audit_log` | Lưu nhật ký truy cập admin | id, username, action, detail, created_at |

**Chỉ mục (Index) đã tạo:**
- `idx_events_timestamp` - truy vấn theo thời gian giảm dần
- `idx_events_class` - lọc theo lớp phân loại
- `idx_events_src_ip` - tìm kiếm theo IP nguồn
- `idx_events_node` - lọc theo thiết bị nguồn

**Lưu ý:** Nếu sử dụng TimescaleDB, có thể chuyển `security_events` sang hypertable để tối ưu lưu trữ dữ liệu thời gian.

---

### 2.2. Thu thập log Syslog (Collector)

**File:** `src/collector_pg.py`

- Lắng nghe Syslog qua **UDP cổng 514** (cổng chuẩn Syslog theo RFC 3164/5424)
- Ghi nhận log thô từ mỗi IP nguồn vào file riêng trong `data/raw/collected/{IP}.log`
- Ghi trực tiếp vào bảng `security_events` trong PostgreSQL với trạng thái `Normal` và confidence `0.0` (dữ liệu thô chưa được phân loại)
- Xử lý liên tục trong vòng lặp `while True`, bắt sự kiện `KeyboardInterrupt` để dừng an toàn

**Cấu hình qua biến môi trường:**
- `COLLECTOR_HOST` (mặc định: `0.0.0.0`)
- `COLLECTOR_PORT` (mặc định: `514`)

---

### 2.3. Lưu trữ & Cảnh báo (Alerter & Storage)

**File:** `src/alerter_and_storage_pg.py`

- Đọc file CSV đầu ra từ pipeline (`labeled_network_dataset.csv`)
- Nạp từng dòng vào bảng `security_events` trong PostgreSQL
- Gửi cảnh báo email qua Gmail SMTP cho các sự kiện `Real Attack` và `Scan/Probe`
- Áp dụng cơ chế **cooldown** (mặc định 60 giây) để tránh spam email từ cùng một IP và cùng loại tấn công
- Xuất mẫu nội dung email vào `data/processed/sample_email_alert.txt`

**Biến môi trường liên quan:**
- `SMTP_SERVER`, `SMTP_PORT`
- `SIEM_SENDER_EMAIL`, `SIEM_APP_PASSWORD`, `SIEM_RECEIVER_EMAIL`
- `ENABLE_REAL_EMAIL` (True/False)
- `ALERT_COOLDOWN_SEC`

---

### 2.4. Kết nối Database

**File:** `src/db.py`

- Sử dụng `psycopg2` với **ThreadedConnectionPool** (hỗ trợ đa luồng)
- Quản lý kết nối qua context manager (`get_conn`, `get_cursor`)
- Tự động khởi tạo pool khi lần đầu sử dụng
- Hỗ trợ `RealDictCursor` để truy vấn trả về đối tượng dict

---

### 2.5. Giao diện Dashboard (Streamlit)

**File:** `src/dashboard.py`

#### Giao diện chung (Enterprise Flat UI / Clean Light)
- Nền sáng trung tính, viền mảnh `#e2e8f0`, góc bo `8px`
- Màu điểm nhấn chính: xanh dương đậm `#1e4b75`
- Font sans-serif hiện đại, phân cấp rõ rệt
- Biểu đồ Plotly tối giản (donut, grouped bar, heatmap)
- Icon Font Awesome 6 (thay thế emoji)

#### Trang đăng nhập (RBAC)
- Yêu cầu xác thực trước khi vào dashboard
- Mặc định: `admin` / `admin123` (có thể đổi trong `.env`)
- Lưu phiên đăng nhập trong `st.session_state`

#### Phân quyền người dùng (RBAC)

| Vai trò | Tổng quan | Sự kiện | Phân tích | Cài đặt |
|---------|-----------|---------|-----------|---------|
| **Admin** | ✅ | ✅ | ✅ | ✅ |
| **Analyst** | ✅ | ✅ | ✅ | ❌ |
| **Viewer** | ✅ | ❌ | ❌ | ❌ |

#### Các trang chức năng

| Trang | Mô tả |
|-------|-------|
| **Tổng quan** | KPI cards (Tổng sự kiện, Tấn công thật, Dò quét, Bình thường), donut chart phân bố lớp, bar chart theo thiết bị, bảng sự kiện gần đây |
| **Sự kiện** | Bảng chi tiết tất cả sự kiện, lọc theo lớp phân loại / thiết bị / IP nguồn, highlight màu theo mức độ nghiêm trọng |
| **Phân tích** | Biểu đồ Precision/Recall/F1-Score, Confusion Matrix, Macro F1-Score, Throughput |
| **Cài đặt** | Cấu hình email Gmail SMTP (lưu vào `.env`), đường dẫn dữ liệu, hoạt động (chạy lại pipeline), thông tin hệ thống |

#### Tính năng email
- Cấu hình trực tiếp trên giao diện trang Cài đặt
- Lưu vào file `.env` và cập nhật `os.environ` ngay lập tức
- Nhắc khởi động lại dashboard sau khi lưu

---

## 3. CÁC FILE ĐÃ TẠO / CẬP NHẬT

### File mới tạo

| Đường dẫn | Mô tả |
|-----------|-------|
| `schema.sql` | Cấu trúc bảng PostgreSQL |
| `src/db.py` | Kết nối PostgreSQL connection pool |
| `src/collector_pg.py` | Thu thập Syslog UDP 514 → PostgreSQL |
| `src/alerter_and_storage_pg.py` | Nạp CSV vào PostgreSQL + gửi Gmail |
| `rsyslog-siem.conf` | Cấu hình rsyslog nhận log từ thiết bị mạng |
| `docker-compose.yml` | Khởi chạy PostgreSQL + Collector + Dashboard |
| `docs/GIAI_DOAN_1_BAO_CAO.md` | Báo cáo này |

### File cập nhật

| Đường径 | Thay đổi |
|---------|----------|
| `src/dashboard.py | Viết lại hoàn toàn: thêm đăng nhập, phân quyền Admin/Analyst/Viewer, giao diện Flat UI, icon Font Awesome, bỏ emoji |
| `.env.example` | Thêm biến DB, Admin, Collector, ALERT_COOLDOWN_SEC |

### File giữ nguyên (từ giai đoạn trước)

| Đường dẫn | Mô tả |
|-----------|-------|
| `collector.py` | Collector gốc (Python socket UDP 514) |
| `src/pipeline.py` | Chuẩn hóa Unified Schema & phân loại 3 lớp |
| `src/alerter_and_storage.py` | Alerter gốc (SQLite + Gmail) |
| `src/generate_charts.py` | Vẽ 3 biểu đồ đánh giá |
| `data/processed/siem_events.db` | SQLite cũ (để tham khảo) |
| `data/processed/evaluation_metrics_final.json` | Chỉ số đánh giá |

---

## 4. CÁCH CHẠY HỆ THỐNG (Giai đoạn 1)

### Cách 1: Chạy trực tiếp trên Windows

```powershell
# 1. Kích hoạt virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Cài thư viện bổ sung cho PostgreSQL
pip install psycopg2-binary

# 3. Sao chép cấu hình mẫu
copy .env.example .env
# (Mở .env để điền DB_HOST, DB_USER, DB_PASSWORD, email...)

# 4. Khởi động PostgreSQL (nếu chưa có)
# Cài PostgreSQL/TimescaleDB, chạy schema.sql để tạo bảng

# 5. Chạy collector (terminal 1)
python src/collector_pg.py

# 6. Chạy pipeline (terminal 2, khi có dữ liệu)
python src/pipeline.py

# 7. Chạy alerter lưu PostgreSQL (terminal 3)
python src/alerter_and_storage_pg.py

# 8. Chạy dashboard (terminal 4)
streamlit run src/dashboard.py
```

Truy cập: `http://localhost:8501`

### Cách 2: Sử dụng Docker Compose

```bash
# Khởi động tất cả dịch vụ
docker-compose up -d

# Xem logs
docker-compose logs -f

# Dừng dịch vụ
docker-compose down
```

---

## 5. CƠ CHẾ THU THẬP LOG (Tổng kết)

| Bước | Công cụ | Giao thức | Cổng | Mô tả |
|------|---------|-----------|------|-------|
| 1. Thiết bị gửi log | MikroTik / Ubuntu / Windows | Syslog | UDP 514 | Cấu hình remote syslog về IP máy lab |
| 2. Thu thập | `collector_pg.py` / rsyslog | UDP | 514 | Lắng nghe gói tin, ghi file raw + PostgreSQL |
| 3. Chuẩn hóa | `pipeline.py` | - | - | Parse log theo Unified Schema, gán nhãn 3 lớp |
| 4. Lưu trữ | PostgreSQL | - | 5432 | Lưu sự kiện đã phân loại, index cho truy vấn nhanh |
| 5. Cảnh báo | `alerter_and_storage_pg.py` | SMTP | 587 | Gửi email Gmail khi phát hiện tấn công |

**Port 514 không bắt buộc**, là quy ước chuẩn Syslog. Có thể đổi sang cổng khác (1514, 6514...) nếu bị chặn bởi firewall, nhưng cả bên gửi và bên nhận phải cấu hình cùng cổng.

---

## 6. HẠN CHẺ CỦA GIAI ĐOẠN 1

| Hạn chế | Giải thích | Khắc phục ở giai đoạn |
|---------|------------|----------------------|
| SQLite/Dashboard truy cập trực tiếp DB | Dashboard đọc trực tiếp file SQLite, không có API trung gian | Giai đoạn 3 (FastAPI) |
| Xử lý batch (không real-time) | Pipeline đọc toàn bộ file CSV mỗi lần chạy, không phải stream | Giai đoạn 2 (Kafka + Flink) |
| Chỉ hỗ trợ UDP 514 | Không mã hóa, dễ mất gói khi mạng nhìu | Giai đoạn 2 (TCP/TLS) |
| Lưu tất cả sự kiện vào DB | Normal cũng được lưu, làm DB phình nhanh | Giai đoạn 2 (chỉ lưu cảnh báo vào hot storage) |
| Không có log rotation | Raw log tích luỹ vĩnh viễn | Giai đoạn 2 (retention policy) |
| Đơn người dùng (admin/admin) | Chưa có quản lý người dùng đa đăng nhập | Giai đoạn 3 (multi-tenant, LDAP/OAuth2) |

---

## 7. KẾT LUẬN

Giai đoạn 1 đã xây dựng thành công nền tảng cốt lõi cho hệ thống SIEM:

✅ **Cơ sở dữ liệu quan hệ** (PostgreSQL) thay thế SQLite, hỗ trợ truy vấn nhanh và nhiều người dùng cùng lúc  
✅ **Thu thập log Syslog** qua cổng 514, ghi trực tiếp vào database  
✅ **Phân loại 3 lớp** (Normal / Scan/Probe / Real Attack) đã triển khai  
✅ **Giao diện giám sát** hiện đại, phân quyền Admin/Analyst/Viewer  
✅ **Cảnh báo email** qua Gmail SMTP với cơ chế chống spam  
✅ **Docker Compose** để triển khai nhanh trên mọi môi trường  

Hệ thống hiện có thể chạy thử nghiệm trong môi trường lab và sẵn sang tiến入 Giai đoạn 2 (xử lý real-time với Kafka + Flink/Spark).

---

## 8. PHỤ LỤC: DANH SÁCH BIẾN MÔI TRƯỜNG (`.env`)

| Biến | Mô tả | Mặc định |
|------|-------|----------|
| `DB_HOST` | Host PostgreSQL | `localhost` |
| `DB_PORT` | Port PostgreSQL | `5432` |
| `DB_NAME` | Tên database | `siem_db` |
| `DB_USER` | Username DB | `siem_user` |
| `DB_PASSWORD` | Password DB | `siem_password` |
| `SIEM_SENDER_EMAIL` | Email gửi cảnh báo | `your_email@gmail.com` |
| `SIEM_APP_PASSWORD` | App Password Gmail | `xxxx xxxx xxxx xxxx` |
| `SIEM_RECEIVER_EMAIL` | Email nhận cảnh báo | `your_email@gmail.com` |
| `ENABLE_REAL_EMAIL` | Bật/tắt email thật | `False` |
| `ALERT_COOLDOWN_SEC` | Thời gian chặn spam (giây) | `60` |
| `ADMIN_USERNAME` | Tên đăng nhập admin | `admin` |
| `ADMIN_PASSWORD` | Mật khẩu admin | `admin123` |
| `COLLECTOR_HOST` | Host lắng nghe Syslog | `0.0.0.0` |
| `COLLECTOR_PORT` | Port lắng nghe Syslog | `514` |
