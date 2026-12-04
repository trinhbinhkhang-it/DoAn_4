# 📖 HƯỚNG DẪN TRIỂN KHAI PIPELINE SIEM THỰC TẾ

**Kiến trúc:** Web mô phỏng → Syslog UDP → Collector → Kafka → Stream Processor → PostgreSQL/MinIO → Dashboard API → Web

**Cổng:** Web simulator HTTP `2110` (không đổi) | SIEM Syslog UDP `1514` (có thể đổi 514) | SIEM API `8000` | Dashboard Nginx `8080`

---

## 1. CẤU HÌNH (.env)

```env
COLLECTOR_HOST=0.0.0.0
COLLECTOR_PORT=1514
KAFKA_BOOTSTRAP_SERVERS=localhost:9092
KAFKA_TOPIC_RAW=syslog-raw
KAFKA_GROUP_ID=siem-processor-group
DATABASE_URL=postgresql://siem_user:siem_password@localhost:5432/siem_db
MINIO_ENDPOINT=localhost
MINIO_ACCESS_KEY=minioadmin
MINIO_SECRET_KEY=minioadmin
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin123
```

---

## 2. CHẠY HỆ THỐNG

### 2.1. Docker Compose (khuyến nghị)

```powershell
cd D:\Lab
docker-compose up -d
docker-compose ps
docker-compose logs -f collector stream-processor
```

### 2.2. Chạy thủ công (Windows)

Terminal 1 — Collector:
```powershell
cd D:\Lab
.\.venv\Scripts\Activate.ps1
python src\siem_collector.py
```

Terminal 2 — Stream Processor:
```powershell
python src\siem_processor.py
```

Terminal 3 — API:
```powershell
uvicorn src.api.main_realtime:app --host 0.0.0.0 --port 8000
```

Truy cập: `http://localhost:8000/`

---

## 3. CÁC LỆNH KIỂM TRA BẮT BUỘC

### Test 1 — UDP listener

```powershell
Get-NetUDPEndpoint -LocalPort 1514
```

### Test 2 — Gửi UDP test

```powershell
python -c "import socket; m=b'<134>Dec 03 15:00:00 Test-Device app: [NORMAL] test syslog'; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(m,('127.0.0.1',1514)); s.close()"
```

### Test 3 — Raw backup

```powershell
Get-Content D:\Lab\data\raw\collected\siem_lab.log -Wait
```

### Test 4 — Kafka topic

```powershell
docker exec -it siem-kafka kafka-console-consumer --bootstrap-server localhost:9092 --topic syslog-raw --from-beginning
```

### Test 5 — PostgreSQL

```powershell
docker exec -it siem-postgres psql -U siem_user -d siem_db -c "SELECT COUNT(*) FROM events;"
docker exec -it siem-postgres psql -U siem_user -d siem_db -c "SELECT predicted_class, COUNT(*) FROM events GROUP BY predicted_class;"
```

### Test 6-8 — Phân loại

```powershell
# Normal
python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'<134>Dec 03 15:01:00 Ubuntu-Web apache: GET /health HTTP/1.1\" 200',('127.0.0.1',1514)); s.close()"

# Scan
python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'<134>Dec 03 15:02:00 Edge-Router kernel: nmap SYN scan from 10.0.30.10 T1595',('127.0.0.1',1514)); s.close()"

# Real Attack
python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'<134>Dec 03 15:03:00 Ubuntu-Web sshd: Failed password for invalid user admin from 10.0.30.10',('127.0.0.1',1514)); s.close()"
```

### Test 9 — Mat Kafka

```powershell
docker stop siem-kafka
# Gui log -> van thay trong siem_lab.log
docker start siem-kafka
```

### Test 10 — Restart

```powershell
docker restart siem-collector siem-processor
```

### Test 11 — Doi cong 1514 -> 514

```powershell
$env:COLLECTOR_PORT="514"
python src\siem_collector.py
```

---

## 4. API ENDPOINTS

| Endpoint | Mo ta |
|----------|-------|
| `GET /events` | Danh sach event (loc class/node/ip/hours) |
| `GET /events/stats` | Thong ke KPI, top nodes, top IPs |
| `GET /events/{id}` | Chi tiet event |
| `GET /devices` / `POST /devices` | Quan ly thiet bi |
| `PUT /devices/{id}` / `DELETE /devices/{id}` | Sua/xoa thiet bi |
| `GET /devices/stats` | Thong ke thiet bi |
| `GET /settings/collector` / `POST` | Cau hinh IP/port collector |
| `GET /health` | Kiem tra API + DB |
| `GET /pipeline/status` | Trang thai toan pipeline |

---

## 5. XU LY SU CO

| Loi | Nguyen nhan | Cach sua |
|-----|-------------|----------|
| Dashboard khong co event | Processor/DB chua chay | Xem `/pipeline/status` |
| `WinError 10048` | Port bi chiem | Doi `COLLECTOR_PORT=1514` |
| Kafka khong ket noi | Kafka chua san sang | Collector/Processor tu retry |
| Log khong phan loai dung | Pattern chua khop | Sua `src/event_normalizer.py` |
| Raw log co nhung DB trong | Processor loi | Xem `processor_stats.json` |

---

**HET.**
