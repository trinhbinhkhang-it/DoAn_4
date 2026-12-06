# 📘 TÀI LIỆU KỸ THUẬT HỆ THỐNG SIEM THU THẬP & PHÂN TÍCH LOG

**Phiên bản:** 4.1  
**Ngày cập nhật:** 06/12/2026  
**Đối tượng:** Kỹ sư triển khai, người review đồ án, đội ngũ vận hành  

---

## MỤC LỤC

1. [Tổng quan hệ thống](#1-tổng-quan-hệ-thống)
2. [Kiến trúc tổng thể](#2-kiến-trúc-tổng-thể)
3. [Cơ chế thu thập log](#3-cơ-chế-thu-thập-log)
4. [Chuẩn hóa dữ liệu (Unified Schema)](#4-chuẩn-hóa-dữ-liệu-unified-schema)
5. [Cơ chế phân loại & phát hiện tấn công](#5-cơ-chế-phân-loại--phát-hiện-tấn-công)
6. [Tự động nhận diện nguồn tấn công (Threat Intel)](#6-tự-động-nhận-diện-nguồn-tấn-công-threat-intel)
7. [Lưu trữ dữ liệu](#7-lưu-trữ-dữ-liệu)
8. [Cảnh báo Discord (thay Gmail)](#8-cảnh-báo-discord-thay-gmail)
9. [REST API](#9-rest-api)
10. [Giao diện người dùng](#10-giao-diện-người-dùng)
11. [Cấu hình hệ thống](#11-cấu-hình-hệ-thống)
12. [Hướng dẫn cài đặt & vận hành](#12-hướng-dẫn-cài-đặt--vận-hành)
13. [Bảo mật & phân quyền](#13-bảo-mật--phân-quyền)
14. [Giám sát & xử lý sự cố](#14-giám-sát--xử-lý-sự-cố)
15. [Phụ lục](#15-phụ-lục)

---

## 1. TỔNG QUAN HỆ THỐNG

### 1.1. Mục đích

Hệ thống SIEM (Security Information and Event Management) được xây dựng để:

- **Thu thập** log từ nhiều thiết bị (router, firewall, Linux, Windows) qua Syslog UDP
- **Chuẩn hóa** các định dạng log khác nhau về Unified Schema
- **Phân loại** sự kiện thành 3 lớp: `Normal`, `Scan/Probe`, `Real Attack`
- **Tự nhận diện nguồn tấn công** (IP attacker) từ nội dung log — không cần thêm thủ công
- **Lưu trữ** theo kiến trúc Hot/Cold: event đã phân tích trong PostgreSQL, raw log trong file/MinIO
- **Cảnh báo realtime qua Discord Webhook** (thay Gmail SMTP)
- **Hiển thị** dashboard web: KPI, biểu đồ, thiết bị, luật phát hiện, nguồn tấn công

### 1.2. Phạm vi

Tài liệu mô tả hệ thống SIEM thu thập & phân tích log: pipeline, buffer, lưu trữ, API, dashboard. Không bao gồm chi tiết GNS3/simulator (xem `docs/HUONG_DAN_PIPELINE_THUCTE.md`, `docs/BANG_TONG_IP.md`).

### 1.3. Công nghệ sử dụng

| Thành phần | Công nghệ |
|-----------|-----------|
| Ngôn ngữ | Python 3.11 |
| Thu thập log | Python UDP socket (Syslog RFC 3164), rsyslog |
| Buffer | **Redis** (`syslog-raw` list) — thay Kafka trong môi trường lab |
| Xử lý stream | Python Stream Processor (Redis BRPOP) |
| Cơ sở dữ liệu | PostgreSQL 16 (hot) + file raw / MinIO (cold) |
| API | FastAPI + Uvicorn |
| Giao diện | HTML/CSS/JS thuần, Chart.js, Font Awesome 6 |
| Xác thực | JWT (python-jose), bcrypt (passlib) |
| Cảnh báo | **Discord Webhook** (urllib, User-Agent Chrome) |
| Triển khai | Docker Compose (Redis, PostgreSQL, Collector, Processor, API, Dashboard) |

---

## 2. KIẾN TRÚC TỔNG THỂ

### 2.1. Luồng dữ liệu (thực tế đang chạy)

```
Web mô phỏng (:2110)  ──Syslog UDP 1515──▶  Collector (siem_collector_redis.py)
                                                    │  raw backup TRƯỚC
                                                    │  metadata JSON
                                                    ▼
                                            Redis queue: syslog-raw
                                                    │  BRPOP
                                                    ▼
                                        Stream Processor (siem_processor_redis.py)
                                            ├── parse_syslog (RFC 3164)
                                            ├── normalize_event (Unified Schema)
                                            ├── classify (3 lớp)
                                            ├── extract attacker IP → threat_intel
                                            ├── INSERT events → PostgreSQL
                                            └── Discord alert (cooldown 60s)
                                                    │
                                                    ▼
                                        FastAPI (:8000) → Dashboard web
                                        /events, /events/stats, /threat-intel,
                                        /pipeline/status, /settings/discord
```

**Kiến trúc production (Kafka):** code `siem_collector.py` + `siem_processor.py` + `docker-compose.yml` (Kafka/Zookeeper) sẵn sàng; lab dùng Redis do Docker Hub tải Kafka blob lỗi.

### 2.2. Các module chính

| Module | File | Chức năng |
|--------|------|-----------|
| Collector Redis | `src/siem_collector_redis.py` | UDP 1515 → raw backup → Redis LPUSH + stats |
| Collector Kafka | `src/siem_collector.py` | UDP → Kafka JSON (retry, graceful shutdown) |
| Collector TLS | `src/collector_tls.py` | TCP/TLS 6514 |
| Syslog Parser | `src/syslog_parser.py` | Parse `<PRI>timestamp hostname tag: message` (RFC 3164/5424) |
| Normalizer | `src/event_normalizer.py` | Unified Schema + classify + trích attacker_ip |
| Threat Intel | `src/threat_intel.py` | Bóc tách IP attacker, upsert `threat_intel` |
| Processor Redis | `src/siem_processor_redis.py` | Redis → parse → classify → DB → Discord |
| Processor Kafka | `src/siem_processor.py` | Kafka → parse → classify → DB → MinIO |
| Discord | `src/discord_notifier.py` | Webhook embed, cooldown 60s, runtime config |
| Database | `src/db_realtime.py` | `DATABASE_URL` / `DB_*`, load_dotenv |
| API | `src/api/main_realtime.py` | 20+ endpoints (events, devices, rules, threats, settings) |
| Auth | `src/api/auth.py` | JWT, bcrypt |
| Frontend | `frontend/index.html`, `app.js`, `style.css` | Dashboard realtime 10s |

---

## 3. CƠ CHẾ THU THẬP LOG

### 3.1. Giao thức & cổng

| Mục | Giá trị |
|-----|---------|
| CổngSyslog đang dùng | **UDP 1515** (1514 bị tiến trình hệ thống chiếm, không dừng được) |
| Biến cấu hình | `COLLECTOR_HOST=0.0.0.0`, `COLLECTOR_PORT=1515` |
| Cổng production | UDP 514 / TCP-TLS 6514 |
| Định dạng | RFC 3164: `<PRI>Mmm dd HH:MM:SS hostname tag: message` |

### 3.2. Collector (`siem_collector_redis.py`)

Mỗi datagram UDP:
1. **Ghi raw backup TRƯỚC** → `data/raw/collected/siem_lab.log` + `raw/YYYY/MM/DD/{IP}.log` (không mất log nếu Redis lỗi)
2. Đóng gói metadata JSON: `received_at`, `source_ip`, `source_port`, `raw_message`, `collector_port`
3. `Redis LPUSH syslog-raw` (partition tương đương theo source_ip)
4. Thống kê `collector_stats.json` mỗi 10s
5. Graceful shutdown qua SIGINT/SIGTERM

```python
write_raw(ts, src_ip, src_port, raw)   # bước 1 - không thể mất
r.lpush("syslog-raw", json.dumps(metadata))
```

### 3.3. Load cấu hình khi khởi động

Tất cả module gọi `load_dotenv(.env)` → cấu hình lưu từ UI **không mất khi restart**.

---

## 4. CHUẨN HÓA DỮ LIỆU (UNIFIED SCHEMA)

### 4.1. Parser RFC 3164 (`src/syslog_parser.py`)

Trích xuất: `facility`, `severity` (từ PRI), `timestamp`, `hostname`, `tag`, `message`, `source_ip`. Hỗ trợ cả RFC 5424.

### 4.2. Unified Schema (`src/event_normalizer.py`)

| Trường | Mô tả | Ví dụ |
|--------|-------|-------|
| `event_id` | UUID duy nhất | `3f2a...` |
| `timestamp_utc` | Thời gian sự kiện | `2026-12-04T...` |
| `source_ip` | **IP máy gửi syslog** | `127.0.0.1` |
| `source_node` / `hostname` | Thiết bị báo cáo | `Ubuntu-Web` |
| `src_ip` | **IP kẻ tấn công** (tự bóc tách) | `203.0.113.50` |
| `dst_ip` | **IP thiết bị bị tấn công** | `10.0.20.10` |
| `facility`, `severity` | Từ PRI | 16, 6 |
| `log_type`, `action`, `status`, `uri` | Ngữ cảnh | `apache2`, `GET`, `200` |
| `predicted_class` | Normal / Scan/Probe / Real Attack | `Real Attack` |
| `confidence`, `reason` | Độ tin cậy & lý do | `0.99`, `sqlmap...` |
| `attacker_ip` | IP attacker (đồng bộ metadata) | `203.0.113.50` |
| `raw_message` | Log gốc — **không bao giờ mất** | `<134>Dec 04...` |
| `metadata` | received_at, source_port, attacker_ip, technique | JSON |

### 4.3. Phân biệt 3 lớp IP (QUAN TRỌNG)

```
Kali (203.0.113.50) ──tấn công──▶ Ubuntu-Web (10.0.20.10)
                                        │ syslog
                                        ▼
                                  SIEM (source_ip=127.0.0.1)
```

| Trường | Ý nghĩa |
|--------|---------|
| `source_ip` | IP thiết bị/agent **gửi syslog** — không phải attacker |
| `src_ip` | IP **kẻ tấn công** (bóc tách từ `from IP`, Apache client IP...) |
| `dst_ip` | IP **nạn nhân** (prefix `[IP:...]` do simulator gắn) |

---

## 5. CƠ CHẾ PHÂN LOẠI & PHÁT HIỆN TẤN CÔNG

### 5.1. Ba lớp

| Lớp | Pattern ví dụ |
|-----|---------------|
| `Normal` | DHCP lease, HTTP 200 /health, Windows EventID 4624/4634 |
| `Scan/Probe` | Nmap, SYN scan, port scan, IDS_PROBE, T1595/T1046, `[SIEM-AUDIT-TEST]` |
| `Real Attack` | failed password (≥2/15s), Hydra, sqlmap, union select, OR 1=1, `../../etc/passwd`, `<script>`, PowerShell EncodedCommand, T1110/T1190 |

### 5.2. Cơ chế

`classify()` trong `event_normalizer.py`:
1. Nếu có `[SIEM-AUDIT-TEST]` → `Scan/Probe` (giữ metadata audit)
2. Soi ATTACK_PATTERNS (regex) → `Real Attack`
   - Riêng `failed password`: sliding window 15s, ≥2 lần → Real Attack, 1 lần → Scan/Probe 0.60
3. Soi SCAN_PATTERNS → `Scan/Probe`
4. Soi NORMAL_PATTERNS → `Normal`
5. Mặc định `Normal` confidence 0.85

### 5.3. Luật từ DB

- `standard_rules`: **16 quy tắc chuẩn** tự nạp khi khởi động (check `rule_name`, không nhân đôi)
- `user_detection_rules`: luật do người dùng thêm qua dashboard
- `/standard-rules`, `/user-rules` CRUD endpoints
- ⚠️ Hiện luật DB mới chỉ để tra cứu/quản lý; `classify()` chưa đọc luật từ DB (xem `BAO_CAO_PHAN_LOP_VA_LUAT.md`)

### 5.4. Ngưỡng tĩnh & ngưỡng động (cập nhật 4.1)

| Loại | Cơ chế | Ví dụ | Confidence |
|------|--------|-------|-----------|
| **Tĩnh** | Regex cố định, khớp 1 dòng là biết ngay | `union select`, `<script>`, `hydra`, `sqlmap`, `powershell -enc` | 0.95 – 0.99 |
| **Động** | Cửa sổ trượt theo IP, cần đếm số lần | `failed password` ≥2/15s hoặc ≥5/300s | 0.60 – 0.97 |

**Cửa sổ kép trong `classify()` (`src/event_normalizer.py`):**

```python
FAST_WINDOW_SEC = 15      # brute force nhanh: >=2 fail/15s
SLOW_WINDOW_SEC = 300     # brute force chậm (low-and-slow): >=5 fail/300s
invalid_user = re.search(r"(?i)invalid user", text)

if len(fast) >= 2: → Real Attack 0.96–0.97 (T1110)
if len(slow) >= 5: → Real Attack 0.94–0.95 (T1110, low-and-slow)
1 lần fail + invalid user → Scan/Probe 0.70 (nghi ngờ)
1 lần fail + user hợp lệ → Scan/Probe 0.60
```

👉 Đã kiểm chứng: 4 fail liên tiếp → 1 Scan + 3 Real Attack; 5 fail random 16–20s → lần 5 bị cửa sổ 300s bắt. Chi tiết xem `BAO_CAO_NGUONG_TINH_DONG.md`.

---

## 6. TỰ ĐỘNG NHẬN DIỆN NGUỒN TẤN CÔNG (THREAT INTEL)

### 6.1. Bóc tách (`src/threat_intel.py`)

`extract_attacker_ip()` thử các pattern theo thứ tự ưu tiên:
- `from <IP>`, `src=<IP>`, `attacker=<IP>`, `scan from <IP>`, `DROP <IP>->`, Apache `<IP> - -`
- Lọc bỏ IP nội bộ (`127.`, `10.0.10.`, `10.0.20.`, `192.168.`) và IP chính syslog sender

### 6.2. Bảng `threat_intel` (`schema_realtime.sql`)

| Cột | Ý nghĩa |
|-----|---------|
| `ip` (UNIQUE) | IP attacker |
| `first_seen`, `last_seen` | Lần đầu/cuối |
| `attack_count` | Số lượt tấn công |
| `classes`, `techniques`, `source_nodes` | JSONB — nhãn, MITRE, thiết bị báo cáo |
| `max_severity`, `last_reason`, `last_raw_message` | Bằng chứng |
| `status` | `active` / `blocked` |

### 6.3. Tự động upsert

`upsert_threat(event)` được gọi trong processor cho mọi event không phải Normal:
- IP mới → INSERT với `attack_count=1`
- IP cũ → UPDATE tăng count, cập nhật classes/techniques/nodes, severity max
- **Không cần thêm attacker vào bảng `devices` thủ công**

### 6.4. Dashboard

Trang **Nguồn tấn công**: KPI + bảng IP, số lần, nhãn, MITRE, thiết bị báo cáo, nút "Đánh dấu chặn" → `PUT /threat-intel/{id}/status`.

---

## 7. LƯU TRỮ DỮ LIỆU

### 7.1. Hot Storage (`schema_realtime.sql`)

| Bảng | Mô tả |
|------|-------|
| `events` | Sự kiện đã phân loại (view `security_events` tương thích code cũ) |
| `devices` | Thiết bị nội bộ (name, ip, source_node, syslog_port...) |
| `threat_intel` | Nguồn tấn công tự nhận diện |
| `device_heartbeats` | Heartbeat thiết bị |
| `standard_rules`, `user_detection_rules` | Luật phát hiện |
| `realtime_stats` | Thống kê cửa sổ thời gian |

Index: `timestamp_utc`, `predicted_class`, `src_ip`, `source_ip`, `source_node`, `created_at`.

### 7.2. Cold Storage

- Raw backup: `data/raw/collected/siem_lab.log` + `raw/YYYY/MM/DD/`
- MinIO bucket `siem-raw-logs` (production/Kafka pipeline) — **dashboard KHÔNG đọc trực tiếp file raw**, mọi truy vấn qua API/DB.

---

## 8. CẢNH BÁO DISCORD (THAY GMAIL)

**File:** `src/discord_notifier.py`

- Webhook URL lưu trong `.env`: `DISCORD_WEBHOOK_URL`, `ENABLE_DISCORD_ALERT`
- Đọc URL **tại runtime** → lưu xong có hiệu lực ngay
- Embed màu: đỏ `0xDC2626` (Real Attack), vàng `0xD97706` (Scan/Probe)
- Có **User-Agent Chrome** để vượt Cloudflare (lỗi 403 code 1010)
- **Cooldown 60s** theo `(src_ip, class)`: 1 cuộc tấn công = 1 thông báo, tránh spam (nmap 5 dòng → chỉ gửi 1)
- Log chi tiết: `data/processed/discord_alerts.log` (`SEND` / `SKIP-COOLDOWN` / `SKIP-NORMAL`)
- Endpoints: `GET/POST /settings/discord`, `POST /settings/discord/test`

> Gmail SMTP (`src/alerter_and_storage_pg.py`) vẫn giữ trong repo nhưng **không còn dùng**.

---

## 9. REST API

**Base:** `http://localhost:8000` | **Docs:** `/docs`

| Nhóm | Endpoint |
|------|----------|
| Auth | `POST /auth/token`, `GET /auth/me`, `GET /organizations/{id}` |
| Events | `GET /events` (lọc class/node/ip/hours), `GET /events/stats`, `GET /events/{id}` |
| Devices | `GET/POST /devices`, `PUT/DELETE /devices/{id}`, `GET /devices/stats` |
| Rules | `GET /standard-rules`, `GET/POST /user-rules`, `PUT/DELETE /user-rules/{id}` |
| Threat Intel | `GET /threat-intel`, `GET /threat-intel/stats`, `PUT /threat-intel/{id}/status` |
| Settings | `GET/POST /settings/collector`, `GET/POST /settings/discord`, `POST /settings/discord/test` |
| Health | `GET /health`, `GET /pipeline/status` (collector/kafka/redis/db/processor, received/processed/failed, last_event_at) |

---

## 10. GIAO DIỆN NGƯỜI DÙNG

**File:** `frontend/index.html`, `app.js`, `style.css` — serve same-origin từ FastAPI.

| Trang | Chức năng |
|-------|-----------|
| Tổng quan | KPI, pipeline status, biểu đồ donut/bar, cảnh báo "nhận ≠ xử lý" |
| Sự kiện | Bảng lọc theo lớp/source_node/source_ip, cột **IP Attacker** / **IP thiết bị (nạn nhân)** |
| Phân tích | Precision/Recall/F1, Confusion Matrix |
| Cài đặt | Collector (IP/port), Discord webhook + test, đường dẫn |
| Thiết bị | Thêm/sửa/xóa thiết bị, total_events/alert_events/last_seen |
| Luật phát hiện | Tab chuẩn chung (7 luật) / luật người dùng (thêm/xóa) |
| Nguồn tấn công | IP tự bóc tách, số lần, nhãn, MITRE, nút đánh dấu chặn |

- Realtime refresh mỗi 10s
- Token JWT lưu `localStorage` (2 giờ)
- Font Awesome 6, Enterprise Flat UI, Chart.js

---

## 11. CẤU HÌNH HỆ THỐNG

### 11.1. Biến môi trường (`.env`)

| Biến | Giá trị hiện tại | Mô tả |
|------|------------------|-------|
| `COLLECTOR_HOST` | `0.0.0.0` | Bind UDP |
| `COLLECTOR_PORT` | `1515` | Cổng nhận log |
| `SIEM_HOST` / `SIEM_PORT` | `0.0.0.0` / `1515` | Tương thích script cũ |
| `REDIS_HOST` / `REDIS_PORT` | `localhost` / `6379` | Buffer |
| `DB_HOST` / `DB_PORT` | `localhost` / `5432` | PostgreSQL |
| `DATABASE_URL` | `postgresql://siem_user:siem_password@localhost:5432/siem_db` | API/Processor |
| `DISCORD_WEBHOOK_URL` | (webhook thật) | Cảnh báo |
| `ENABLE_DISCORD_ALERT` | `True` | Bật/tắt Discord |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `admin123` | Đăng nhập |
| `API_TOKEN_EXPIRE_MINUTES` | `120` | Phiên 2 tiếng |

### 11.2. Cổng

| Dịch vụ | Cổng |
|---------|------|
| Web simulator | 2110 (không đổi) |
| SIEM Syslog UDP | **1515** |
| Redis | 6379 |
| PostgreSQL | 5432 |
| SIEM API/Dashboard | 8000 |

---

## 12. HƯỚNG DẪN CÀI ĐẶT & VẬN HÀNH

### 12.1. Chạy 1 lệnh (Windows)

```powershell
cd D:\Lab
start.bat
```

`start.bat` tự động: Docker Desktop → Redis + PostgreSQL → schema → Collector → Processor → API/Dashboard.

### 12.2. Truy cập

| Dịch vụ | URL |
|---------|-----|
| Dashboard SIEM | `http://localhost:8000/` (admin/admin123) |
| API Docs | `http://localhost:8000/docs` |
| Web simulator | `http://localhost:2110/` → Cài đặt → gửi về `127.0.0.1:1515/UDP` |

### 12.3. Kiểm tra nhanh

```powershell
Get-NetUDPEndpoint -LocalPort 1515
Get-Content D:\Lab\data\raw\collected\siem_lab.log -Tail 10
docker exec siem-postgres psql -U siem_user -d siem_db -c "SELECT predicted_class, COUNT(*) FROM events GROUP BY predicted_class;"
docker exec siem-postgres psql -U siem_user -d siem_db -c "SELECT ip, attack_count FROM threat_intel;"
```

---

## 13. BẢO MẬT & PHÂN QUYỀN

- RBAC: Admin / Analyst / Viewer
- JWT HS256, hết hạn 120 phút
- `.gitignore` chặn: `.env`, `.venv/`, `*.db`, `.idea/`, `data/processed/*_stats.json`, `demo_store.json`
- Production: TCP/TLS 6514 + Nginx SSL (`ssl/nginx-siem.conf`)
- Webhook Discord không lộ trong code (chỉ trong `.env`)

---

## 14. GIÁM SÁT & XỬ LÝ SỰ CỐ

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|-------------|----------|
| Dashboard trống | Processor/DB chưa chạy | Xem `/pipeline/status`, chạy `start.bat` |
| `WinError 10048` / 10013 | Cổng 514/1514 bị chiếm | Dùng 1515 |
| Webhook Discord 403 code 1010 | Cloudflare chặn User-Agent | Đã thêm UA Chrome trong `discord_notifier.py` |
| Chỉ nhận 1 thông báo cho nhiều log attack | Cooldown 60s | Đúng thiết kế; xem `discord_alerts.log` |
| IP đích là IP thiết bị | Đúng — thiết bị là nạn nhân | `src_ip`=attacker, `dst_ip`=thiết bị |
| Không thấy luật chuẩn | API chưa có endpoint | Đã thêm `/standard-rules`, tự nạp 7 luật |

---

## 15. PHỤ LỤC

### 15.1. Cấu trúc thư mục

```
D:\Lab\
├── frontend/              # Giao diện web (7 trang)
├── src/
│   ├── api/               # main_realtime.py, auth, quota, models
│   ├── siem_collector_redis.py / siem_collector.py
│   ├── siem_processor_redis.py / siem_processor.py
│   ├── syslog_parser.py / event_normalizer.py / threat_intel.py
│   ├── discord_notifier.py / db_realtime.py / minio_storage.py
│   └── pipeline.py        # Parser batch (legacy)
├── docs/                  # Tài liệu + báo cáo
├── scripts/               # sync_devices, generate_lab_logs, GNS3...
├── schema_realtime.sql    # events, devices, threat_intel, rules
├── docker-compose.yml / Dockerfile.*
├── start.bat / stop_all.*
└── .env.example
```

### 15.2. Tài liệu liên quan

| File | Nội dung |
|------|----------|
| `docs/BANG_TONG_IP.md` | Bảng tổng IP thiết bị, PC, attacker |
| `docs/HUONG_DAN_PIPELINE_THUCTE.md` | 11 test bắt buộc |
| `docs/HUONG_DAN_CAU_HINH_NHAN_LOG.md` | Cấu hình syslog thủ công |
| `docs/GIAI_DOAN_1_BAO_CAO.md` / `2` / `3` | Báo cáo 3 giai đoạn |
| `docs/SO_DO_HE_THONG_MOI.md` | Sơ đồ hệ thống |
| `docs/BAO_CAO_CHUAN_HOA_LOG.md` | Chuẩn hóa Unified Schema, 3 lớp IP, log lệch chuẩn |
| `docs/BAO_CAO_PHAN_LOAI_3_LOP.md` | Cơ chế phân loại Normal/Scan/Attack |
| `docs/BAO_CAO_PHAN_LOP_VA_LUAT.md` | Phân biệt phân lớp (code) vs luật (DB) |
| `docs/BAO_CAO_NGUONG_TINH_DONG.md` | Ngưỡng tĩnh/động, cửa sổ kép 15s + 300s |
| `docs/BAO_CAO_LUU_TRU_CHIU_TAI.md` | Lưu trữ Hot/Cold, 20.112 events = 17 MB, chiến lược mở rộng |
| `docs/BAO_CAO_KHA_NANG_TRIEN_KHAI.md` | Khả năng triển khai cho doanh nghiệp nhỏ |

---

**HẾT TÀI LIỆU KỸ THUẬT (Phiên bản 4.1).**
