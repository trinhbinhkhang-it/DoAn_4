# 📖 HƯỚNG DẪN CẤU HÌNH THỦ CÔNG ĐỂ HỆ THỐNG NHẬN LOG

**Mục tiêu:** Cấu hình từng thiết bị (Router, Ubuntu-Web, PC) gửi log thẳng về SIEM qua UDP 514, rồi hệ thống nhận và phân tích.

---

## 0. NGUYÊN TẮC (Nhớ kỹ)

> **Mỗi thiết bị TỰ GỬI THẲNG log của nó về SIEM. Router KHÔNG gom log của thiết bị khác.**

Bạn cần cấu hình **3 việc**:
1. **Trên SIEM (máy Windows):** mở cổng 514 + chạy collector
2. **Trên mỗi thiết bị:** cấu hình gửi syslog về IP máy Windows
3. **Trong GNS3:** bridge mạng để thiết bị "看见" được máy Windows

---

## 1. TRÊN MÁY WINDOWS (SIEM) - CẤU HÌNH NHẬN

### 1.1. Xác định IP máy Windows

```powershell
ipconfig
```
Tìm IP card mạng, ví dụ: `192.168.1.100`. **Ghi nhớ IP này.**

### 1.2. Mở Firewall UDP 514

```powershell
New-NetFirewallRule -DisplayName "SIEM Syslog UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

Kiểm tra:
```powershell
Get-NetFirewallRule -DisplayName "SIEM Syslog UDP 514" | Select-Object Name,Enabled,Direction,Action
```

### 1.3. Chạy Collector

```powershell
cd D:\Lab
.\.venv\Scripts\Activate.ps1
python scripts\simple_collector.py
```

Thấy dòng này là OK:
```
[Collector] Lắng nghe UDP 0.0.0.0:514 ...
```

### 1.4. Kiểm tra cổng đang lắng nghe

Mở cửa sổ PowerShell **khác**:
```powershell
Get-NetTCPConnection -LocalPort 514 -ErrorAction SilentlyContinue | Select-Object LocalAddress,State
```
Phải thấy `0.0.0.0 ... Listen`.

---

## 2. TRONG GNS3 - CẤU HÌNH BRIDGE

### 2.1. Cloud node bridge ra máy Windows

1. Right-click node **Cloud-SIEM** (hoặc **Internet-Cloud**) → **Configure**
2. Chọn đúng card mạng máy bạn ( ví dụ `Ethernet` hoặc `VMware Network Adapter VMnet1`)
3. Nhấn **Add** → **OK**

### 2.2. Kiểm tra kết nối

Từ một VPCS/router trong GNS3 console:
```
ping 192.168.1.100
```
Phải thấy `!!!!!` (ping thành công). Nếu không → sai card mạng ở bước 2.1.

---

## 3. CẤU HÌNH TRÊN ROUTER / FIREWALL (Cisco IOS)

### 3.1. Vào console router

Trong GNS3: Right-click **FW-Edge-Router** → **Console**

### 3.2. Các lệnh cấu hình

```bash
enable
configure terminal
hostname FW-SIEM

! IP interface (phai cung subnet voi Cloud de ra mang Windows)
interface FastEthernet0/0
 ip address 192.168.1.200 255.255.255.0
 no shutdown
 exit

! ⭐ SYSLOG - gui thang ve SIEM
logging host 192.168.1.100
logging trap informational
logging facility local0
service timestamps log datetime msec

end
write memory
```

### 3.3. Kiểm tra

```bash
show logging | include 192.168.1.100
```
Thấy: `Logging to 192.168.1.100, UDP port 514` → OK.

### 3.4. Tạo log thử

```bash
configure terminal
interface FastEthernet0/1
 shutdown
 end
```
Hành động `shutdown` sinh log → kiểm tra trong collector.

> **Lưu ý:** Nếu router là VPCS (chưa có Cisco IOS), VPCS **không có lệnh `logging host`**. Dùng script `generate_lab_logs.py` để giả lập log router.

---

## 4. CẤU HÌNH TRÊN UBUNTU-WEB (DMZ)

### 4.1. Vào console Ubuntu (Docker hoặc VM trong GNS3)

### 4.2. Cài & cấu hình rsyslog

```bash
apt update
apt install -y rsyslog

# ⭐ Gui thang ve SIEM (1 dau @ = UDP, 2 dau @@ = TCP)
echo '*.* @192.168.1.100:514' > /etc/rsyslog.d/90-siem.conf

service rsyslog restart
```

### 4.3. Kiểm tra config

```bash
cat /etc/rsyslog.d/90-siem.conf
# Phai thay: *.* @192.168.1.100:514
```

### 4.4. Tạo log thử

```bash
logger -t UbuntuTest "Test syslog tu Ubuntu ve SIEM"
```

---

## 5. CẤU HÌNH TRÊN 20 PC (LAN)

### 5.1. Nếu PC là VPCS

VPCS **không có rsyslog**, nên dùng script giả lập:
```powershell
python scripts\generate_lab_logs.py
```
Script này giả lập 20 PC + router + attacker gửi log về cổng 514.

### 5.2. Nếu PC là Linux thật (Docker/VM)

Tương tự Ubuntu:
```bash
echo '*.* @192.168.1.100:514' > /etc/rsyslog.d/90-siem.conf
service rsyslog restart
```

### 5.3. Nếu PC là Windows thật

Cài **NXLog** hoặc **Winlogbeat** → cấu hình gửi Event Log về `192.168.1.100:514`.

---

## 6. KIỂM TRA TỔNG THỂ

### 6.1. Xem log đã về chưa

```powershell
Get-Content D:\Lab\data\raw\collected\siem_lab.log -Tail 20
```

### 6.2. Chạy pipeline phân loại

```powershell
python src\pipeline.py
```

### 6.3. Xem dashboard

```
http://localhost:8000/
```
Đăng nhập `admin` / `admin123` → tab Sự kiện xem log đã phân loại.

---

## 7. BẢNG TỔNG HỢP CẤU HÌNH

| Thiết bị | Lệnh cấu hình gửi log | Giao thức |
|----------|----------------------|-----------|
| Cisco Router/Firewall | `logging host 192.168.1.100` | UDP 514 |
| Ubuntu/Linux | `*.* @192.168.1.100:514` | UDP 514 |
| Windows (NXLog/Winlogbeat) | Cấu hình output → `192.168.1.100:514` | UDP/TCP |
| VPCS (GNS3) | ❌ Không hỗ trợ → dùng script giả lập | - |
| SIEM (máy Windows) | `python scripts\simple_collector.py` | Listen UDP 514 |

---

## 8. XỬ LÝ SỰ CỐ

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|-------------|----------|
| Collector không nhận log | Firewall chặn UDP 514 | Chạy lệnh `New-NetFirewallRule` mục 1.2 |
| Ping không thấy máy Windows | Cloud bridge sai card mạng | Cloud Configuration → chọn đúng card |
| Router báo "logging host not found" | VPCS không có lệnh này | Dùng script `generate_lab_logs.py` |
| Ubuntu không gửi log | rsyslog chưa restart | `service rsyslog restart` |
| Log vào nhưng dashboard trống | Chưa chạy pipeline | `python src\pipeline.py` |

---

## TÓM TẮT 1 DÒNG

```
Thiết bị tự gửi log → UDP 514 → Collector (simple_collector.py) → file log → pipeline → dashboard
```

**Hết hướng dẫn.**
