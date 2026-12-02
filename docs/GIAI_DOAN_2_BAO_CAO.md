# 📋 BÁO CÁO GIAI ĐOẠN 2: XỬ LÝ REAL-TIME HỆ THỐNG SIEM

**Dự án:** SIEM Log Analysis Lab  
**Giai đoạn:** 2 - Xử lý Real-time (3-4 tháng)  
**Trạng thái:** 🛠 Thiết kế & triển khai ban đầu  
**Ngày báo cáo:** 01/12/2026  

---

## 1. TỔNG QUAN

Giai đoạn 2 chuyển hệ thống từ mô hình **batch xử lý** (đọc file CSV, xử lý theo lô) sang mô hình **stream processing** (xử lý từng sự kiện ngay khi đến). Hệ thống sử dụng Apache Kafka làm message buffer, Stream Processor (Flink/Spark Streaming) xử lý real-time, và phân tầng lưu trữ: **PostgreSQL (Hot)** cho cảnh báo, **MinIO (Cold)** cho raw log đầy đủ.

---

## 2. KIẾN TRÚC HỆ THỐNG (PHASE 2)

### 2.1. Luồng dữ liệu end-to-end

```
┌─────────────┐     ┌─────────┐     ┌─────────────────┐     ┌─────────────┐     ┌─────────────┐
│ Thiết bị    │────▶│ Kafka   │────▶│ Stream Processor│────▶│ PostgreSQL  │     │    MinIO    │
│ (MikroTik,  │     │ (Buffer)│     │ (Flink/Spark)   │     │ (Hot: Alert)│     │ (Cold: Raw) │
│ Ubuntu, Win)│     │ syslog  │     │                 │     │             │     │             │
└─────────────┘     └─────────┘     └─────────────────┘     └─────────────┘     └─────────────┘
    UDP 514           Topic:         Consume, classify,   Chỉ lưu Real      Raw log đầy
                      syslog-raw     route to hot/cold     Attack + Scan     đủ cho điều tra
                                                  Probe                     sau này
```

### 2.2. Vai trò từng thành phần

| Thành phần | Công nghệ | Vai trò trong Phase 2 |
|------------|-----------|----------------------|
| **Collector** | `collector_kafka.py` (Python + kafka-python) | Lắng nghe Syslog UDP 514, gửi sự kiện thô lên Kafka topic `syslog-raw` |
| **Message Buffer** | Apache Kafka | Bộ đệm tin nhắn, giữ log thô khi processor quá tải, cho phép replay dữ liệu |
| **Stream Processor** | `stream_processor.py` (Python + kafka-python, tương thích PyFlink) | Consume từ Kafka, phân loại Unified Schema, routing đến hot/cold |
| **Hot Storage** | PostgreSQL / TimescaleDB | Chỉ lưu **cảnh báo** (Real Attack, Scan/Probe), truy vấn nhanh cho dashboard |
| **Cold Storage** | MinIO (S3-compatible) | Lưu **raw log đầy đủ** vào bucket `siem-raw-logs`, dùng cho điều tra sâu sau này |
| **Dashboard** | Streamlit | Hiển thị trạng thái infra (Kafka/MinIO/PostgreSQL), KPI cảnh báo, biểu đồ real-time |

---

## 3. CÁC FILE MỚI TẠO / CẬP NHẬT

### File mới tạo (Phase 2)

| Đường dẫn | Mô tả |
|-----------|-------|
| `schema_phase2.sql` | Cấu trúc DB hot storage (chỉ cảnh báo) + bảng `realtime_stats` |
| `src/collector_kafka.py` | Collector Syslog UDP → Kafka topic `syslog-raw` |
| `src/stream_processor.py` | Consume Kafka → phân loại → lưu alert vào PostgreSQL, raw vào MinIO |
| `src/minio_storage.py` | Client MinIO cho cold storage (upload raw log, list objects) |
| `src/alert_hot_storage.py` | Lưu chỉ sự kiện cảnh báo vào PostgreSQL, tham chiếu MinIO object |
| `Dockerfile.collector` | Docker image cho collector |
| `Dockerfile.dashboard` | Docker image cho dashboard |
| `docker-compose.yml` | Cập nhật: thêm Kafka, Zookeeper, MinIO, Flink JM/TM |

### File cập nhật

| Đường dẫn | Thay đổi |
|-----------|----------|
| `src/dashboard.py` | Thêm kiểm tra trạng thái Kafka/MinIO/PostgreSQL, hiển thị thẻ infra trên trang Tổng quan, thêm kiến trúc Phase 2 trong Cài đặt |
| `docker-compose.yml | Thay toàn bộ: thêm các dịch vụ Kafka, MinIO, Flink, cập nhật environment variables |

### File giữ nguyên

| Đường dẫn | Mô tả |
|-----------|-------|
| `src/pipeline.py` | Parser Unified Schema + HybridDetector (tái chế cho stream processor) |
| `src/db.py` | Connection pool PostgreSQL (dùng chung cho hot storage) |

---

## 4. CHI TIẾT CÁC THÀNH PHẦN

### 4.1. Collector → Kafka (`src/collector_kafka.py`)

- Lắng nghe Syslog trên **UDP cổng 514**
- Mỗi gói tin nhận được được đóng gói thành JSON:
  ```json
  {
    "timestamp_utc": "2026-12-01T08:00:00Z",
    "source_ip": "10.0.30.10",
    "raw_message": "...",
    "collected_at": "2026-12-01T08:00:00Z"
  }
  ```
- Gửi lên Kafka topic `syslog-raw` với `key = source_ip`
- Còn ghi file raw cục bộ vào `data/raw/collected/{IP}.log` làm bản backup
- Biến môi trường: `KAFKA_BOOTSTRAP_SERVERS`, `KAFKA_TOPIC_RAW`, `COLLECTOR_PORT`

### 4.2. Stream Processor (`src/stream_processor.py`)

- Consume từ Kafka topic `syslog-raw` với consumer group `siem-processor-group`
- Áp dụng `HybridDetectorFinal` từ `src/pipeline.py` để phân loại 3 lớp
- **Routing logic:**
  - Nếu `predicted_class` là `Real Attack` hoặc `Scan/Probe` → lưu vào **PostgreSQL hot storage**
  - Tất cả raw event → tải lên **MinIO cold storage** (bucket `siem-raw-logs`)
- In log cảnh báo ra console khi phát hiện tấn công
- Xử lý tín hiệu `SIGINT/SIGTERM` để dừng an toàn

### 4.3. Cold Storage (`src/minio_storage.py`)

- Kết nối MinIO qua endpoint cổng 9000
- Tự động tạo bucket `siem-raw-logs` nếu chưa tồn tại
- Hàm `upload_json_event(object_name, event)` lưu sự kiện JSON
- Hàm `list_raw_logs(prefix)` liệt kê các object trong bucket
- Tên object theo cấu trúc: `raw/YYYY/MM/DD/{IP}_{timestamp}.json`

### 4.4. Hot Storage (`src/alert_hot_storage.py`)

- Chỉ lưu sự kiện khi `predicted_class ∈ {Real Attack, Scan/Probe}`
- Lưu vào bảng `security_events` PostgreSQL với cột `minio_object_name` để tham chiếu raw log trong cold storage
- Ghi raw event đầy đủ vào MinIO trước khi lưu alert vào DB (đảm bảo không mất dữ liệu điều tra)
- Hàm `save_alert_event(event)` để gọi từ processor

### 4.5. Schema Database (`schema_phase2.sql`)

Bảng chính: `security_events` (hot storage)
- Các cột như Phase 1, thêm `minio_object_name VARCHAR(500)` để tham chiếu raw log trong MinIO
- Index: timestamp, class, src_ip, node, minio_object_name

Bảng mới: `realtime_stats`
- Lưu thống kê aggregated theo cửa sổ thời gian (window_start, window_end)
- Các chỉ số: total_events, alert_events, real_attack_count, scan_probe_count, normal_count

Bảng hỗ trợ: `system_config`, `audit_log` (giữ nguyên từ Phase 1)

---

## 5. CÁCH TRIỂN KHAI (Docker Compose)

```bash
# 1. Khởi động toàn bộ stack
docker-compose up -d

# 2. Xem trạng thái các dịch vụ
docker-compose ps

# 3. Xem logs collector
docker-compose logs -f collector

# 4. Xem logs stream processor
docker-compose logs -f flink-taskmanager

# 5. Dừng toàn bộ
docker-compose down
```

### Các cổng mở ra ngoài

| Dịch vụ | Cổng | Mục đích |
|---------|------|----------|
| PostgreSQL | 5432 | Truy vấn DB hot storage |
| MinIO API | 9000 | Upload/tải raw log |
| MinIO Console | 9001 | Quản lý bucket qua web |
| Kafka | 9092 | Message buffer |
| Zookeeper | 2181 | Quản lý Kafka cluster |
| Flink JobManager | 8081 | Giao diện quản lý Flink job |
| Dashboard (Streamlit) | 8501 | Giao diện giám sát |
| Collector (Syslog) | 514/UDP | Nhận log từ thiết bị mạng |

---

## 6. BIẾN MÔI TRƯỜNG MỚI (`.env`)

Thêm vào file `.env` từ Phase 1:

| Biến | Mô tả | Mặc định |
|------|-------|----------|
| `KAFKA_BOOTSTRAP_SERVERS` | Địa chỉ Kafka broker | `localhost:9092` |
| `KAFKA_TOPIC_RAW` | Topic nhận log thô | `syslog-raw` |
| `KAFKA_GROUP_ID` | Consumer group ID | `siem-processor-group` |
| `MINIO_ENDPOINT` | Host MinIO | `localhost` |
| `MINIO_PORT` | Cổng MinIO API | `9000` |
| `MINIO_ACCESS_KEY` | Access key MinIO | `minioadmin` |
| `MINIO_SECRET_KEY` | Secret key MinIO | `minioadmin` |
| `MINIO_BUCKET_RAW` | Bucket lưu raw log | `siem-raw-logs` |

---

## 7. LỢI ÍCH CỦA KIẾN TRÚC HOT/COLD

| Tiêu chí | Không phân tầng (Phase 1) | Phân tầng Hot/Cold (Phase 2) |
|----------|--------------------------|------------------------------|
| **Kích thước DB** | Larger (lưu tất cả raw log) | Nhỏ hơn (chỉ lưu cảnh báo) |
| **Truy vấn dashboard** | Chậm khi DB lớn | Nhanh (chỉ truy vấn cảnh báo) |
| **Chi phí lưu trữ** | Cao (luôn lưu trên disk nhanh) | Tiết kiệm (raw log trên MinIO rẻ hơn) |
| **Điều tra sự cố** | Dễ (dữ liệu trong DB) | Phải tải từ MinIO nhưng vẫn có thể |
| **Xử lý real-time** | Batch (đọc file CSV) | Stream (Kafka + processor) |
| **Khả năng mở rộng** | Hạn chế (SQLite/PostgreSQL đơn) | Cao (Kafka buffer, MinIO phân tán) |

---

## 7.1. COLD STORAGE CHI TIẾT & CƠ CHẾ CHỐNG DỮ LIỆU PHÌNH TO

### 7.1.1. MinIO có thể lưu được lượng log hàng ngày không?

**CÓ, và lưu được rất lớn.** MinIO là **Object Storage tương thích S3**, được thiết kế cho lưu trữ dữ liệu khối lượng lớn (petabyte-scale). Với hệ thống SIEM lab/doanh nghiệp vừa, lượng log hàng ngày thường nằm trong khoảng vài GB đến vài TB — đây là quy mô nhỏ nhẹ với MinIO.

#### Ví dụ tính toán dung lượng log hàng ngày

Giả hệ thống thu thập từ **100 thiết bị**, mỗi thiết bị sinh **10.000 log/ngày**, mỗi log trung bình **500 bytes**:

| Thời gian | Số lượng log | Dung lượng thô (xấp xỉ) | Sau nén (~70%) |
|-----------|--------------|-------------------------|----------------|
| 1 ngày | 1.000.000 log | ~500 MB | ~150 MB |
| 1 tuần | 7.000.000 log | ~3.5 GB | ~1 GB |
| 1 tháng | 30.000.000 log | ~15 GB | ~4.5 GB |
| 1 năm | 365.000.000 log | ~182 GB | ~55 GB |

MinIO hoàn toàn không gặp vấn đề với quy mô này. Trong sản xuất, MinIO đã được triển khai với **thang trăm petabyte** trong các doanh nghiệp.

---

### 7.1.2. Lưu trữ ở đâu? (Storage Backend)

MinIO lưu dữ liệu trên **disk vật lý** của máy chủ hoặc cluster. Các lựa chọn triển khai:

| Vị trí lưu trữ | Mô tả | Phù hợp |
|---------------|-------|---------|
| **Local SSD/HDD** | Lưu trực tiếp ổ cứng máy chạy MinIO | Lab, doanh nghiệp nhỏ |
| **NAS / SAN** | Gắn mạng lưu trữ tập trung | Doanh nghiệp trung bình |
| **JBOD** | Nhiều ổ đĩa riêng lẻ, MinIO quản lý Erasure Coding | Data center, độ tin cậy cao |
| **Cloud (AWS S3, Azure Blob, GCP)** | Dùng MinIO gateway kết nối cloud | Doanh nghiệp lớn, không muốn quản lý ổ cứng |

#### Trong `docker-compose.yml` hiện tại
```yaml
volumes:
  - siem_minio_data:/data
```
Dữ liệu được lưu trong **volume Docker** trên ổ cứng máy chủ. Nếu muốn lưu ở ổ khác, bạn mount thư mục đó vào container.

#### Ví dụ cấu hình MinIO multi-disk (doanh nghiệp)
```yaml
minio:
  image: minio/minio:latest
  command: server /data --console-address ":9001"
  volumes:
    - /mnt/disk1:/data/disk1
    - /mnt/disk2:/data/disk2
    - /mnt/disk3:/data/disk3
    - /mnt/disk4:/data/disk4
  environment:
    MINIO_ROOT_USER: minioadmin
    MINIO_ROOT_PASSWORD: minioadmin
```

---

### 7.1.3. Cơ chế khi dữ liệu phình to (không bị mất dữ liệu)

MinIO có nhiều cơ chế bảo vệ dữ liệu khi khối lượng tăng:

| Cơ chế | Mô tả | Lợi ích |
|--------|-------|---------|
| **Erasure Coding** | Dữ liệu được chia mảnh và lưu phân tán trên nhiều ổ/nút. Có thể chịu mất một số ổ mà vẫn khôi phục dữ liệu. | Không mất dữ liệu khi ổ hỏng |
| **Replication** | Dữ liệu được sao chép sang nhiều vị trí (ít nhất 2 bản). | Một nút hỏng, nút khác vẫn có dữ liệu |
| **Retention Policy** | Cấu hình giữ raw log chỉ trong khoảng thời gian cần thiết (30, 90, 365 ngày), sau đó tự động xóa. | Không để ổ cứng đầy tràn |
| **Lifecycle Tiering** | Dữ liệu mới lưu trên SSD nhanh, dữ liệu cũ chuyển sang HDD rẻ hơn hoặc cloud archive. | Tiết kiệm chi phí lưu trữ |
| **Compression** | Nén dữ liệu trước khi upload (gzip/zstd), giảm 60-80% dung lượng. | Tiết kiệm dung lượng ổ cứng |

---

### 7.1.4. Cơ chế ghi để KHÔNG bị mất dữ liệu

Trong thiết kế Giai đoạn 2, luồng ghi có nhiều lớp bảo vệ:

```
Thiết bị → Collector → Kafka (Buffer) → Stream Processor → PostgreSQL + MinIO
```

| Lớp | Cơ chế | Mục đích |
|-----|--------|----------|
| **Collector** | Ghi file raw cục bộ (`data/raw/collected/{IP}.log`) ngay khi nhận | Nếu Kafka down, dữ liệu thô vẫn không mất |
| **Kafka** | `acks="all"`, `retries=3` | Đảm bảo tin nhắn được ghi vào nhiều broker trước khi xác nhận |
| **Stream Processor** | Upload MinIO **trước**, rồi mới lưu PostgreSQL | Đảm bảo raw log vẫn có trong cold storage dù DB có vấn đề |
| **MinIO** | Erasure Coding + Replication | Dữ liệu không bị mất khi ổ hỏng |

#### Nếu Stream Processor chết giữa chừng?
- Kafka giữ tin nhắn chưa xử lý (offset chưa commit).
- Khi processor khởi động lại, nó tiếp tục consume từ điểm dừng.
- Raw log trong file cục bộ của Collector vẫn còn để nhập lại nếu cần.

---

### 7.1.5. Script Retention (Tự động xóa log cũ)

Dưới đây là ví dụ script Python để tự động xóa raw log cũ hơn 90 ngày trong MinIO:

```python
# scripts/retention_cleanup.py
from src.minio_storage import get_minio_storage
from datetime import datetime, timedelta

minio = get_minio_storage()
cutoff = datetime.utcnow() - timedelta(days=90)
objects = minio.list_raw_logs(prefix="raw/")

deleted = 0
for obj in objects:
    # Trích xuất ngày từ tên object: raw/2026/11/30/10.0.30.10_1732934400000.json
    parts = obj.split("/")
    if len(parts) >= 4:
        try:
            obj_date = datetime.strptime(f"{parts[1]}/{parts[2]}/{parts[3]}", "%Y/%m/%d")
            if obj_date < cutoff:
                minio.client.remove_object("siem-raw-logs", obj)
                deleted += 1
        except ValueError:
            continue

print(f"Đã xóa {deleted} object cũ hơn 90 ngày.")
```

Bạn có thể chạy script này qua **cron job** (Linux) hoặc **Task Scheduler** (Windows) hàng ngày.

---

## 8. HẠN CHẺ CỦA GIAI ĐOẠN 2

| Hạn chế | Giải thích | Giai đoạn khắc phục |
|---------|------------|-------------------|
| Stream processor chạy đơn luồng Python | Chưa thực sự là Flink distributed | Giai đoạn 2 (nâng cấp PyFlink) |
| Chưa có xử lý cửa sổ thời gian (windowing) | Xử lý từng sự kiện riêng lẻ | Giai đoạn 2 (Flink windowing) |
| Chưa có rate limiting / quota | Mọi thiết bị đều gửi log không giới hạn | Giai đoạn 3 |
| Chưa có multi-tenant | Một hệ thống cho một tổ chức | Giai đoạn 3 |
| Dashboard chưa hiển thị real-time event rate | Chỉ hiển thị trạng thái infra | Có thể mở rộng trong Phase 2 |

---

## 9. KẾT LUẬN

Giai đoạn 2 đã thiết kế kiến trúc **stream processing** cho hệ thống SIEM:

✅ **Apache Kafka** làm buffer giữa collector và processor, chống quá tải và cho phép replay  
✅ **Stream Processor** consume Kafka, phân loại real-time, routing thông minh  
✅ **PostgreSQL Hot Storage** chỉ lưu cảnh báo, truy vấn nhanh cho dashboard  
✅ **MinIO Cold Storage** lưu raw log đầy đủ, phân tầng chi phí lưu trữ  
✅ **Docker Compose** triển khai toàn bộ stack (PostgreSQL + Kafka + MinIO + Flink + Dashboard)  
✅ **Dashboard** hiển thị trạng thái infra real-time (Kafka/MinIO/PostgreSQL)  

Hệ thống hiện sẵn sang **Giai đoạn 3** (REST API FastAPI, Docker/Kubernetes, multi-tenant, rate limiting).
