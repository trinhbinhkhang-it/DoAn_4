# 📋 BÁO CÁO GIAI ĐOẠN 3: DOANH NGHIỆP / PUBLIC (SAAS)

**Dự án:** SIEM Log Analysis Lab  
**Giai đoạn:** 3 - Doanh nghiệp / Public (6+ tháng)  
**Trạng thái:** 🛠 Thiết kế & triển khai ban đầu  
**Ngày báo cáo:** 01/12/2026  

---

## 1. TỔNG QUAN

Giai đoạn 3 chuyển hệ thống từ mô hình **máy chủ đơn thuần** sang mô hình **dịch vụ đa tổ chức (Multi-tenant SaaS)**. Thay vì truy cập trực tiếp database từ Dashboard, hệ thống cung cấp **REST API (FastAPI)** làm lớp trung gian, hỗ trợ:
- **Xác thực & phân quyền** (JWT, Role-Based Access Control)
- **Multi-tenant** (mỗi tổ chức một namespace dữ liệu,隔离 hoàn toàn)
- **Rate limiting** (chống spam API)
- **Quota log/ngày** (giới hạn sử dụng theo gói dịch vụ)
---

## 2. KIẾN TRÚC HỆ THỐNG (PHASE 3)

### 2.1. Luồng dữ liệu end-to-end

```
┌─────────────┐     ┌─────────┐     ┌─────────────────┐     ┌─────────────┐     ┌─────────────┐
│ Thiết bị    │────▶│ Kafka   │────▶│ Stream Processor│────▶│ PostgreSQL  │     │    MinIO    │
│ (MikroTik,  │     │ (Buffer)│     │ (Flink/Spark)   │     │ (Hot: Alert)│     │ (Cold: Raw) │
│ Ubuntu, Win)│     │ syslog  │     │                 │     │             │     │             │
└─────────────┘     └─────────┘     └─────────────────┘     └─────────────┘     └─────────────┘
                                                    │
                                                    ▼
                                          ┌─────────────────┐
                                          │   FastAPI REST  │◀──────────┐
                                          │   (API Layer)   │           │
                                          └─────────────────┘           │
                                                    ▲                   │
                                                    │                   │
                                          ┌─────────────────┐           │
                                          │  Streamlit      │───────────┘
                                          │  Dashboard      │
                                          │  (gọi API HTTP) │
                                          └─────────────────┘
```

### 2.2. Vai trò từng thành phần

| Thành phần | Công nghệ | Vai trò trong Phase 3 |
|------------|-----------|----------------------|
| **REST API** | FastAPI + Uvicorn | Lớp trung gian, xử lý auth, quota, routing, multi-tenant |
| **Xác thực** | JWT (python-jose) | Token truy cập, hết hạn sau 30 phút |
| **Mã hóa mật khẩu** | bcrypt (passlib) | Lưu mật khẩu an toàn trong DB |
| **Multi-tenant** | PostgreSQL + org_id | Mỗi tổ chức có `org_id`, dữ liệu完全隔离 |
| **Rate limiting** | In-memory (Redis sau này) | Giới hạn 100 yêu cầu/phút/tổ chức |
| **Quota** | PostgreSQL (daily_usage) | Giới hạn log/ngày và cảnh báo/ngày |
| **Dashboard** | Streamlit | Gọi API qua HTTP (`httpx`) thay vì truy cập trực tiếp DB |

---

## 3. CÁC FILE MỚI TẠO / CẬP NHẬT

### File mới tạo (Phase 3)

| Đường dẫn | Mô tả |
|-----------|-------|
| `schema_phase3.sql` | Bảng `organizations`, `users`, `quotas`, `daily_usage`, `api_keys`; cập nhật `security_events` thêm `org_id` |
| `src/api/__init__.py` | Khai báo package API |
| `src/api/models.py` | Pydantic schemas (User, Org, Quota, Event, Stats, ApiKey) |
| `src/api/auth.py` | JWT tạo/giải mã, mã hóa bcrypt |
| `src/api/quota.py` | Rate limiter, kiểm tra quota log/ngày, cập nhật usage |
| `src/api/routes.py` | Tất cả endpoint REST API (auth, org, quota, events, stats, api-key) |
| `src/api/main.py` | Entry point FastAPI (uvicorn) |
| `src/api_client.py` | Client gọi API từ Dashboard (httpx) |
| `Dockerfile.api` | Docker image cho FastAPI |

### File cập nhật

| Đường dẫn | Thay đổi |
|-----------|----------|
| `docker-compose.yml` | Thêm service `api` (cổng 8000), đổi schema init sang `schema_phase3.sql`, dashboard gọi `API_URL` thay vì DB trực tiếp |
| `requirements.txt` | Thêm `fastapi`, `uvicorn`, `python-jose`, `passlib`, `httpx` |

---

## 4. CHI TIẾT CÁC ENDPOINT API

### 4.1. Authentication (`/auth`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/auth/token` | POST | Đăng nhập, nhận JWT token | Public |
| `/auth/register` | POST | Đăng ký người dùng mới | Public |
| `/auth/me` | GET | Thông tin người dùng hiện tại | Authenticated |

**Ví dụ yêu cầu đăng nhập:**
```bash
curl -X POST http://localhost:8000/auth/token \
  -d "username=admin&password=admin123"
```

**Phản hồi:**
```json
{"access_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "bearer"}
```

---

### 4.2. Organization (`/organizations`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/organizations` | POST | Tạo tổ chức mới | Admin |
| `/organizations/{org_id}` | GET | Xem chi tiết tổ chức | Admin / thành viên org |

---

### 4.3. Quota & Usage (`/quota`, `/usage`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/quota/{org_id}` | GET | Xem hạn mức log/ngày | Admin / thành viên org |
| `/usage/{org_id}` | GET | Xem sử dụng theo ngày | Admin / thành viên org |

---

### 4.4. Events (`/events`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/events` | POST | Ghi sự kiện bảo mật (tuân theo quota) | Authenticated |
| `/events` | GET | Danh sách sự kiện (phân trang, lọc lớp) | Authenticated |

**Ví dụ tạo sự kiện:**
```bash
curl -X POST http://localhost:8000/events \
  -H "Authorization: Bearer <TOKEN>" \
  -H "X-Organization-ID: 1" \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp_utc": "2026-12-01T08:00:00Z",
    "source_node": "MikroTik-CHR",
    "log_type": "firewall_syslog",
    "src_ip": "10.0.30.10",
    "dst_ip": "10.0.20.10",
    "predicted_class": "Real Attack",
    "confidence": 0.99,
    "reason": "SQL Injection signature in URI",
    "raw_message": "..."
  }'
```

---

### 4.6. Stats (`/stats/{org_id}`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/stats/{org_id}` | GET | Thống kê tổng quan (24h gần nhất) | Admin / thành viên org |

**Phản hồi mẫu:**
```json
{
  "total_events": 1486,
  "normal_count": 1419,
  "scan_probe_count": 36,
  "real_attack_count": 5,
  "top_source_ips": [{"ip": "10.0.30.10", "count": 42}],
  "events_by_hour": [{"hour": "2026-12-01T08:00:00", "count": 120}]
}
```

---

### 4.7. API Key (`/api-keys`)

| Endpoint | Method | Mô tả | Quyền |
|----------|--------|-------|-------|
| `/api-keys` | POST | Tạo khóa API tích hợp bên thứ 3 | Admin |
| `/api-keys` | GET | Danh sách khóa API | Admin / Analyst |

---

## 5. XÁC THỰC & PHÂN QUYỀN (RBAC)

### 5.1. JWT Token
- Tạo bởi `src/api/auth.py` sử dụng `python-jose` (HS256)
- Hết hạn sau 30 phút (cấu hình qua `API_TOKEN_EXPIRE_MINUTES`)
- Chứa: `sub` (username), `org_id`, `role`, `exp`

### 5.2. Vai trò người dùng

| Vai trò | Xem sự kiện | Xem stats | Quản lý org | Tạo API key |
|---------|-------------|-----------|-------------|-------------|
| **Admin** | ✅ | ✅ | ✅ | ✅ |
| **Analyst** | ✅ | ✅ | ❌ | ✅ |
| **Viewer** | ✅ | ❌ | ❌ | ❌ |

### 5.3. Multi-tenant isolation
- Mỗi bảng dữ liệu chính (`security_events`, `daily_usage`, `users`, ...) có cột `org_id`
- Todas truy vấn đều lọc theo `org_id` của người dùng hiện tại
- Header `X-Organization-ID` bắt buộc cho các thao tác tạo sự kiện

---

## 6. RATE LIMITING & QUOTA

### 6.1. Rate Limiting (API)
- Giới hạn **100 yêu cầu/phút** cho mỗi tổ chức trên mỗi endpoint (cấu hình qua `API_RATE_LIMIT`, `API_RATE_WINDOW`)
- Hiện tại lưu trong bộ nhớ RAM (in-memory); trong production nên dùng **Redis**
- Nếu vượt quá: trả về HTTP **429 Too Many Requests**

### 6.2. Quota Log/Ngày (Database)
- Kiểm tra trước khi ghi sự kiện vào PostgreSQL
- Nếu vượt `daily_log_limit` hoặc `daily_alert_limit`: từ chối ghi, trả về HTTP 429
- Lượt sử dụng được cập nhật trong bảng `daily_usage` theo ngày

---

## 7. CÁCH TRIỂN KHAI

### 7.1. Cài đặt dependencies
```powershell
pip install -r requirements.txt
```

### 7.2. Khởi tạo database (PostgreSQL)
```bash
psql -U siem_user -d siem_db -f schema_phase3.sql
```

### 7.3. Chạy API (FastAPI)
```powershell
# Terminal 1
uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000
```

### 7.4. Chạy Dashboard (gọi API)
```powershell
# Terminal 2 (cài biến API_URL trước)
$env:API_URL="http://localhost:8000"
streamlit run src/dashboard.py
```

### 7.5. Hoặc dùng Docker Compose (tất cả dịch vụ)
```bash
docker-compose up -d
```

**Các cổng quan trọng:**
| Dịch vụ | Cổng |
|---------|------|
| FastAPI API | 8000 |
| Streamlit Dashboard | 8501 |
| PostgreSQL | 5432 |
| MinIO API | 9000 |
| Kafka | 9092 |
| Collector (Syslog) | 514/UDP |

---

## 8. SO SÁNH 3 GIAI ĐOẠN

| Tiêu chí | Giai đoạn 1 | Giai đoạn 2 | Giai đoạn 3 |
|----------|-------------|-------------|-------------|
| **Mục tiêu** | Đổ vững nền | Xử lý real-time | Doanh nghiệp / SaaS |
| **Lưu trữ** | SQLite | PostgreSQL + MinIO | PostgreSQL (multi-tenant) + MinIO |
| **Xử lý** | Batch (file CSV) | Stream (Kafka + Processor) | Stream + API |
| **Giao diện** | Streamlit (truy cập DB trực tiếp) | Streamlit (truy cập DB trực tiếp) | Streamlit (gọi API qua HTTP) |
| **Xác thực** | Không có | Không có | JWT + RBAC |
| **Multi-tenant** | ❌ | ❌ | ✅ |
| **Rate limiting** | ❌ | ❌ | ✅ (API) |
| **Quota log/ngày** | ❌ | ❌ | ✅ |
| **API công khai** | ❌ | ❌ | ✅ (REST API) |

---

## 9. HẠN CHẺ CỦA GIAI ĐOẠN 3

| Hạn chế | Giải thích | Hướng khắc phục |
|---------|------------|-----------------|
| Rate limiter in-memory | Mất trạng thái khi khởi động lại API | Dùng Redis cho distributed rate limiting |
| Không có OAuth2 / LDAP | Chỉ hỗ trợ username/password local | Thêm OAuth2 (Google, GitHub), LDAP/AD |
| Không có audit log chi tiết API | Chỉ lưu vào bảng `audit_log` cơ bản | Mở rộng bảng audit log, ghi chi tiết IP, user-agent |
| Không có SSL/TLS | API chạy HTTP trong Dev | Thêm Nginx reverse proxy + Let's Encrypt SSL |

---

## 10. KẾT LUẬN

Giai đoạn 3 đã biến hệ thống SIEM từ công cụ lab thành **sản phẩm dịch vụ có thể commercialize**:

✅ **REST API (FastAPI)** làm lớp trung gian, thay vì truy cập trực tiếp DB  
✅ **Multi-tenant** — mỗi tổ chức có dữ liệu riêng,隔离 hoàn toàn qua `org_id`  
✅ **Xác thực JWT + RBAC** — Admin / Analyst / Viewer  
✅ **Rate limiting** — chống spam API (100 req/phút/org)  
✅ **Quota log/ngày** — theo gói dịch vụ (Starter/Pro/Enterprise)  
✅ **API Key** — cho phép tích hợp hệ thống bên thứ 3  
✅ **Dashboard** gọi API qua HTTP (`httpx`)  

Hệ thống hiện đã đủ khả năng triển khai cho **doanh nghiệp** hoặc phát triển thành **dịch vụ SIEM SaaS công khai** (cần bổ sung SSL, Redis, tích hợp cổng thanh toán theo yêu cầu khách hàng, OAuth2 cho production thực tế).
