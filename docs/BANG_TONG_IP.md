# 📇 BẢNG TỔNG IP HỆ THỐNG SIEM LAB

**Cập nhật:** 04/12/2026  
**Nguồn:** PostgreSQL (`devices`, `threat_intel`) + `D:\Lab_MoPhongLog\simulator_config.json` + `server.py`

---

## 1. THIẾT BỊ NỘI BỘ (tài sản doanh nghiệp)

Đăng ký trong bảng `devices` của SIEM và `devices` của simulator.

| STT | Tên thiết bị | Loại | IP address | source_node / hostname | Cổng Syslog | Giao thức | Vai trò |
|-----|--------------|------|------------|------------------------|-------------|-----------|---------|
| 1 | Edge-Router | `router` | `10.0.10.1` | Edge-Router | 1515 | UDP | Firewall/router cổng vào, ghi log DROP, NAT, scan |
| 2 | Ubuntu-Web | `linux_web` | `10.0.20.10` | Ubuntu-Web | 1515 | UDP | Web/SSH server — mục tiêu tấn công phổ biến |
| 3 | WinServer-WEC | `windows` | `10.0.30.5` | WinServer-WEC | 1515 | UDP | Windows Event Collector (EventID 4624/4634/4688) |
| 4 | Kali-Attacker | `attacker` | `203.0.113.50` | Kali-Attacker | 1515 | UDP | ⚠️ **Attacker** — chỉ là nhãn tham chiếu, KHÔNG phải tài sản nội bộ |

> **Lưu ý:** Kali được giữ trong bảng `devices` chỉ để tiện tra cứu trong lab. Production nên đưa vào bảng `threat_intel`, không phải `devices`.

---

## 2. MÁY TRẠM VĂN PHÒNG (simulator tự sinh)

Định nghĩa trong `server.py` (`workstations`), **không có trong bảng `devices`** (tự sinh log qua WinServer-WEC).

| STT | Tên | IP | User | Trạng thái |
|-----|-----|----|------|-----------|
| 1 | PC-01 | `10.0.30.101` | nv_phong_01 | Online |
| 2 | PC-02 | `10.0.30.102` | nv_phong_02 | Online |
| 3 | PC-03 | `10.0.30.103` | nv_phong_03 | Online |
| 4 | PC-04 | `10.0.30.104` | nv_phong_04 | Online |
| 5 | PC-05 | `10.0.30.105` | nv_phong_05 | Online |
| 6 | PC-06 | `10.0.30.106` | nv_phong_06 | Online |
| 7 | PC-07 | `10.0.30.107` | nv_phong_07 | Online |
| 8 | PC-08 | `10.0.30.108` | nv_phong_08 | Online |
| 9 | PC-09 | `10.0.30.109` | nv_phong_09 | Online |
| 10 | PC-10 | `10.0.30.110` | nv_phong_10 | Online |
| 11 | PC-11 | `10.0.30.111` | nv_phong_11 | Online |
| 12 | PC-12 | `10.0.30.112` | nv_phong_12 | Online |
| 13 | PC-13 | `10.0.30.113` | nv_phong_13 | Online |
| 14 | PC-14 | `10.0.30.114` | nv_phong_14 | Online |
| 15 | PC-15 | `10.0.30.115` | nv_phong_15 | Online |

---

## 3. NGUỒN TẤN CÔNG (tự động nhận diện — bảng `threat_intel`)

Hệ thống tự bóc tách từ nội dung log, **không cần thêm thủ công**.

| IP | Số lượt tấn công | Phân loại | MITRE | Thiết bị báo cáo | Trạng thái | Lần cuối |
|----|------------------|-----------|-------|------------------|------------|----------|
| `203.0.113.50` | 10 | `Real Attack`, `Scan/Probe` | `T1110` | Ubuntu-Web | active | 2026-12-04 07:23:58 UTC |

**Audit test (khi bấm chế độ audit trên simulator):**

| IP | Mục đích |
|----|----------|
| `10.99.99.50` | IP giả lập cho log kiểm thử `[SIEM-AUDIT-TEST]` — không phải attacker thật |

---

## 4. HẠ TẦNG HỆ THỐNG

| Thành phần | Địa chỉ | Cổng | Ghi chú |
|------------|---------|------|---------|
| Web simulator (lab mô phỏng) | `http://localhost` | **2110** | Không đổi |
| Syslog Collector (SIEM) | `0.0.0.0` / `127.0.0.1` | **1514 / 1515** (đang dùng **1515**) | UDP |
| Redis (buffer) | `localhost` | 6379 | Docker container `siem-redis` |
| PostgreSQL (hot storage) | `localhost` | 5432 | DB `siem_db`, user `siem_user` |
| MinIO (cold storage) | `localhost` | 9000 / 9001 | `siem-raw-logs` (nếu dùng) |
| SIEM API + Dashboard | `http://localhost` | **8000** | `/docs`, `/`, `/threat-intel` |
| Router IP giả lập (NAT rule) | `14.241.12.5` | — | Trong simulator config |

---

## 5. PHÂN BIỆT 3 LOẠI IP TRONG LOG

| Trường trong DB | Ví dụ | Ý nghĩa |
|-----------------|-------|---------|
| `source_ip` | `127.0.0.1` | IP máy **gửi syslog** (simulator). Production = IP router/agent |
| `src_ip` | `203.0.113.50` | **IP kẻ tấn công** (tự bóc tách từ log) |
| `dst_ip` | `10.0.20.10` | **IP thiết bị bị tấn công** (nạn nhân) |

```
Kali (203.0.113.50) ──tấn công──▶ Ubuntu-Web (10.0.20.10)
                                        │
                                        └──syslog──▶ SIEM (source_ip=127.0.0.1)
```

---

## 6. CÁCH TRA CỨU NHANH

```powershell
# Xem thiết bị
docker exec siem-postgres psql -U siem_user -d siem_db -c "SELECT name, ip_address FROM devices ORDER BY id;"

# Xem nguồn tấn công
docker exec siem-postgres psql -U siem_user -d siem_db -c "SELECT ip, attack_count, classes FROM threat_intel;"

# Xem phân bố IP trong event
docker exec siem-postgres psql -U siem_user -d siem_db -c "SELECT src_ip, dst_ip, COUNT(*) FROM events GROUP BY src_ip, dst_ip ORDER BY COUNT(*) DESC LIMIT 10;"

# Giao diện web
# http://localhost:8000/ → tab Thiết bị / Nguồn tấn công
```

---

**Hết bảng tổng IP.**
