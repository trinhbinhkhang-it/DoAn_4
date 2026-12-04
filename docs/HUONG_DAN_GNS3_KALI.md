# 📖 HƯỚNG DẪN CÀI ĐẶT & CẤU HÌNH GNS3 + KALI ĐỂ SIEM NHẬN LOG

**Mục tiêu:** Mô phỏng 20 thiết bị văn phòng + router + thiết bị kẻ tấn công (Kali Linux) trong GNS3, phát sinh log tấn công thật và gửi về hệ thống SIEM để phân tích.

**Phiên bản:** 1.0 | **Ngày:** 02/12/2026

---

## MỤC LỤC

0. [⚡ Tạo topology TỰ ĐỘNG bằng script](#0-tạo-topology-tự-động-bằng-script)
1. [Tổng quan kiến trúc](#1-tổng-quan-kiến-trúc)
2. [Cài đặt GNS3](#2-cài-đặt-gns3)
3. [Cài đặt Kali Linux vào GNS3](#3-cài-đặt-kali-linux-vào-gns3)
4. [Cấu hình Syslog trên thiết bị mạng](#4-cấu-hình-syslog-trên-thiết-bị-mạng)
5. [Cấu hình mạng để gửi log về SIEM](#5-cấu-hình-mạng-để-gửi-log-về-siem)
6. [Chạy SIEM nhận log](#6-chạy-siem-nhận-log)
7. [Thực hiện tấn công từ Kali](#7-thực-hiện-tấn-công-từ-kali)
8. [Kiểm tra kết quả trên SIEM](#8-kiểm-tra-kết-quả-trên-siem)
9. [Xử lý sự cố thường gặp](#9-xử-lý-sự-cố-thường-gặp)
10. [Phụ lục: Script tạo 20 thiết bị bằng Docker](#10-phụ-lục-script-tạo-20-thiết-bị-bằng-docker)

---

## 0. TẠO TOPOLOGY TỰ ĐỘNG BẰNG SCRIPT

Thay vì kéo thả 20 thiết bị thủ công, bạn có thể dùng script để GNS3 **tự động tạo và nối dây** qua REST API.

### 0.1. Yêu cầu

- GNS3 GUI đang mở, Local server chạy tại `localhost:3080`
- Cài `requests`:
```powershell
pip install requests
```

### 0.2. Chạy script tạo topology

```powershell
cd D:\Lab
python scripts\gns3_topology_builder.py
```

Script sẽ tự động:
- Tạo project `SIEM_Lab_20Devices`
- Tạo 1 Cloud (bridge ra mạng thật), 1 Router, 1 Ubuntu Server, 1 Kali Attacker, 20 PC
- **Tự động nối dây** tất cả lại với nhau

### 0.3. Cấu hình syslog tự động (tùy chọn)

```powershell
# Sửa SIEM_IP trong script cho đúng IP máy bạn trước khi chạy
python scripts\gns3_auto_config.py
```

> **Lưu ý:** Cổng 514 UDP phải được mở trong Windows Firewall:
> ```powershell
> New-NetFirewallRule -DisplayName "SIEM Syslog" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
> ```

### 0.4. Sau khi chạy script

Trong GNS3 GUI, bạn sẽ thấy project `SIEM_Lab_20Devices` xuất hiện — chỉ cần **double-click để mở** và nhấn **Start** (nút ▶) là toàn bộ topology chạy.

> Nếu script báo lỗi "Không tìm thấy template", hãy vào **Edit → Preferences → Node templates** kiểm tra các template VPCS/Cisco/Docker đã có chưa. Nếu chưa có, làm theo mục 2-3 bên dưới rồi chạy lại script.

---

## 1. TỔNG QUAN KIẾN TRÚC

```
┌─────────────────────────────────────────────────────────────────┐
│ GNS3 (Máy ảo/Container)                                         │
│                                                                 │
│  ┌──────────┐   ┌──────────────┐   ┌──────────────────────┐    │
│  │ Kali     │──▶│ Router       │──▶│ Cloud / NAT Node     │───┐│
│  │ Attacker │   │ (MikroTik/   │   │ (Bridge ra mạng thật)│   ││
│  │ 10.0.30.10   │  Cisco IOS)  │   │                      │   ││
│  └──────────┘   └──────┬───────┘   └──────────────────────┘   ││
│                        │ logging host <IP>                     ││
│                        ▼                                       ││
│              ┌─────────────────┐                               ││
│              │ Ubuntu Server   │  (Web/SSH - mục tiêu tấn công)││
│              │ 10.0.20.10      │                               ││
│              └─────────────────┘                               ││
└──────────────────────────────────────────────────────────────────┘
                          │ Syslog UDP 514
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│ MÁY THẬT (Windows - D:\Lab)                                     │
│  Collector: UDP 514 → Kafka → Stream Processor → PostgreSQL     │
│  Giao diện: http://localhost:8000/                              │
└─────────────────────────────────────────────────────────────────┘
```

**Nguyên tắc quan trọng:**
- Thiết bị trong GNS3 **không tự gửi log ra máy thật** nếu chưa bridge qua **Cloud Node**
- Kali **không tự gửi syslog**; Kali tạo **traffic tấn công**, thiết bị mục tiêu ghi log và gửi syslog về SIEM

---

## 2. CÀI ĐẶT GNS3

### 2.1. Yêu cầu hệ thống

| Thành phần | Tối thiểu | Khuyến nghị |
|------------|-----------|-------------|
| RAM | 8 GB | 16 GB |
| CPU | 4 cores | 6-8 cores |
| Disk | 40 GB | 80 GB |
| OS | Windows 10/11 64-bit | Windows 11 |

### 2.2. Tải GNS3

1. Truy cập: **https://www.gns3.com/software/download**
2. Chọn **Windows** → tải file `GNS3-3.0.xx-all-in-one.exe`
3. Chạy file cài đặt, nhấn **Next** theo mặc định
4. Khi cài đặt, tick chọn các thành phần:
   - ✅ GNS3 GUI
   - ✅ GNS3 Server (local)
   - ✅ QEMU (để chạy Kali VM)
   - ✅ Dynamips (để chạy Cisco IOS)
   - ✅ VPCS (PC ảo nhẹ)

> **Lưu ý:** GNS3 All-in-One đã bao gồm server chạy ngay trên máy, không cần cài riêng.

### 2.3. Khởi động GNS3 lần đầu

1. Mở **GNS3 GUI**
2. Chọn **"Local server"** → **Next**
3. GNS3 sẽ kiểm tra các dependencies → đợi hoàn tất
4. Vào **Edit → Preferences → Server → Local server** → đảm bảo host là `127.0.0.1`, port `3080`

---

## 3. CÀI ĐẶT KALI LINUX VÀO GNS3

Có 2 cách. Tôi khuyên dùng **Docker (nhẹ)**.

### Cách A: Kali Docker (KHUYÊN DÙNG - nhẹ)

#### Bước 1: Cài Docker Desktop
1. Tải: **https://www.docker.com/products/docker-desktop/**
2. Cài đặt và khởi động Docker Desktop
3. Kiểm tra Docker chạy:
```powershell
docker --version
```

#### Bước 2: Pull image Kali
```powershell
docker pull kalilinux/kali-rolling
```

#### Bước 3: Thêm Kali vào GNS3
1. Trong GNS3: **Edit → Preferences → Docker → Docker VMs**
2. Nhấn **New** → chọn image `kalilinux/kali-rolling` → **OK**
3. Kéo biểu tượng Kali từ thanh bên trái vào workspace

#### Bước 4: Cài công cụ trong Kali
1. Right-click Kali node → **Start** → **Console**
2. Trong console Kali, chạy:
```bash
apt update
apt install -y nmap hydra sqlmap nikto netcat-openbsd
```

### Cách B: Kali VM (QEMU - đầy đủ nhưng nặng)

#### Bước 1: Tải Kali ISO
```
https://www.kali.org/get-kali/#kali-platforms
```
Chọn **Kali Linux 64-bit (Installer)** file `.iso`

#### Bước 2: Tạo VM trong GNS3
1. **Edit → Preferences → QEMU → VMs → New**
2. Chọn **Kali Linux** từ danh sách có sẵn, hoặc tự tạo:
   - Name: `Kali-Attacker`
   - RAM: 2048 MB
   - HDD: 20 GB (tạo disk: `qemu-img create -f qcow2 kali.qcow2 20G`)
   - CDROM: trỏ tới file `.iso` vừa tải
3. Khởi động VM và cài Kali như cài hệ điều hành bình thường

---

## 4. CẤU HÌNH SYSLOG TRÊN THIẾT BỊ MẠNG

### 4.1. Router Cisco IOS (trong GNS3)

Kéo một **Router** (cisco IOS image) vào workspace, right-click → **Console**:

```bash
enable
configure terminal
hostname R1

! Cấu hình IP
interface GigabitEthernet0/0
 ip address 10.0.10.1 255.255.255.0
 no shutdown
 exit

! Cấu hình gửi syslog về máy thật (thay bằng IP máy bạn)
logging host 192.168.1.100
logging trap informational
logging facility local0

! Lưu cấu hình
end
write memory
```

**Thay `192.168.1.100` bằng IP thật của máy Windows chạy SIEM** (xem mục 5.1).

### 4.2. MikroTik CHR (nếu dùng MikroTik image)

```bash
/system logging action add name=siem target=remote remote=192.168.1.100 remote-port=514
/system logging add action=siem topics=info,warning,error
```

### 4.3. Ubuntu Server (mục tiêu tấn công)

Cài rsyslog và cấu hình gửi log:

```bash
sudo apt install -y rsyslog
sudo nano /etc/rsyslog.conf
```

Thêm vào cuối file:
```
*.* @192.168.1.100:514
```
(@ = UDP, @@ = TCP)

Khởi động lại:
```bash
sudo systemctl restart rsyslog
```

---

## 5. CẤU HÌNH MẠNG ĐỂ GỬI LOG VỀ SIEM

### 5.1. Xác định IP máy Windows chạy SIEM

Trên PowerShell:
```powershell
ipconfig
```
Tìm địa chỉ IP của card mạng (ví dụ `192.168.1.100`). **Ghi nhớ IP này.**

### 5.2. Cấu hình Cloud Node trong GNS3

1. Kéo một **Cloud** từ thanh bên trái vào workspace
2. Nối Cloud vào Router bằng link
3. Right-click Cloud → **Configure**
4. Trong tab tương ứng với card mạng:
   - Chọn card mạng đang dùng (ví dụ `Ethernet` hoặc `VMnet1`)
   - Nhấn **Add** → **OK**

### 5.3. Cấu hình DHCP/NAT (nếu dùng NAT node)

Nếu dùng **NAT node** thay vì Cloud:
1. Kéo NAT node vào workspace
2. Nối NAT vào Router
3. NAT sẽ tự động bridge ra mạng thật qua card mạng chính

### 5.4. Kiểm tra kết nối

Trong GNS3, từ Router ping máy thật:
```bash
ping 192.168.1.100
```
Phải thấy `!!!!!!` (thành công).

---

## 6. CHẠY SIEM NHẬN LOG

### 6.1. Khởi động hệ thống SIEM

Trên máy Windows, trong thư mục `D:\Lab`:

```powershell
# Chạy file khởi động (đã cấu hình same-origin, không cần CORS)
.\start.bat
```

Hoặc nếu muốn chạy collector riêng để ghi log thô:
```powershell
.\.venv\Scripts\Activate.ps1
python src\collector_kafka.py
```

### 6.2. Mở giao diện

Trình duyệt truy cập:
```
http://localhost:8000/
```

Đăng nhập: `admin` / `admin123`

### 6.3. Kiểm tra cổng 514 đang lắng nghe

```powershell
Get-NetTCPConnection -LocalPort 514 -ErrorAction SilentlyContinue
```
Phải thấy trạng thái `Listen` (nếu collector đang chạy).

---

## 7. THỰC HIỆN TẤN CÔNG TỪ KALI

### 7.1. Xác định IP mục tiêu

Trong GNS3, Ubuntu server có IP `10.0.20.10` (hoặc IP bạn cấu hình).

### 7.2. Các lệnh tấn công mẫu

Trong console Kali:

```bash
# 1. Quét cổng (sinh log Scan/Probe - T1595)
nmap -sV -p 22,80,443 10.0.20.10

# 2. SSH Brute Force (sinh log Real Attack - T1110)
hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://10.0.20.10

# 3. SQL Injection (sinh log Real Attack - T1190)
sqlmap -u "http://10.0.20.10/login.php?id=1" --batch

# 4. LFI (sinh log Real Attack - T1190)
curl "http://10.0.20.10/page=../../../../etc/passwd"

# 5. XSS (sinh log Real Attack - T1190)
curl "http://10.0.20.10/search?q=<script>alert(1)</script>"
```

### 7.3. Giải thích luồng log

```
Kali gửi traffic → Ubuntu/router ghi log → syslog gửi về 192.168.1.100:514
→ Collector nhận → Kafka → Stream Processor → HybridDetector phân loại
→ PostgreSQL lưu cảnh báo → Dashboard hiển thị màu đỏ
```

---

## 8. KIỂM TRA KẾT QUẢ TRÊN SIEM

### 8.1. Kiểm tra file log thô

```powershell
Get-Content D:\Lab\data\raw\collected\192.168.1.100.log -Tail 10
```

### 8.2. Kiểm tra dashboard

Truy cập `http://localhost:8000/`:
- Tab **Tổng quan**: KPI "Tấn công thật", "Dò quét" tăng lên
- Tab **Sự kiện**: Bảng hiển thị dòng màu đỏ (Real Attack) / vàng (Scan/Probe)
- Biểu đồ donut phân bố theo lớp cập nhật

### 8.3. Kiểm tra qua API

```powershell
$token = (Invoke-WebRequest -Uri "http://localhost:8000/auth/token" -Method POST -Body '{"username":"admin","password":"admin123"}' -ContentType "application/json" -UseBasicParsing).Content | ConvertFrom-Json
Invoke-WebRequest -Uri "http://localhost:8000/events?limit=10" -Headers @{"Authorization"="Bearer $($token.access_token)"} -UseBasicParsing
```

---

## 9. XỬ LÝ SỰ CỐ THƯỜNG GẶP

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|-------------|----------|
| Không ping được máy thật từ GNS3 | Cloud chưa bridge đúng card mạng | Kiểm tra Cloud Configuration, chọn đúng card đang dùng |
| Collector không nhận log | Firewall Windows chặn UDP 514 | Mở Firewall: `New-NetFirewallRule -DisplayName "Syslog" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow` |
| Dashboard không hiển thị sự kiện mới | Chưa chạy Stream Processor | Chạy `python src/stream_processor.py` |
| Log vào nhưng không phân loại đúng | Parser không nhận diện format log | Kiểm tra `src/pipeline.py`, thêm parser cho thiết bị mới |
| Kali Docker không có console | Chưa cài Docker Desktop | Cài Docker Desktop và khởi động |
| GNS3 báo "QEMU not found" | Chưa cài QEMU trong GNS3 all-in-one | Cài lại GNS3, tick chọn QEMU |

### Mở firewall UDP 514 (quan trọng)

```powershell
New-NetFirewallRule -DisplayName "SIEM Syslog UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

---

## 10. PHỤ LỤC: SCRIPT TẠO 20 THIẾT BỊ BẰNG DOCKER

Nếu GNS3 quá nặng, bạn có thể tạo 20 "thiết bị" bằng Docker + logger (nhẹ hơn):

### 10.1. Tạo script `generate_logs.ps1`

```powershell
# generate_logs.ps1 - Tạo 20 thiết bị ảo gửi log về SIEM
$SIEM_IP = "127.0.0.1"  # localhost vì chạy cùng máy

for ($i = 1; $i -le 20; $i++) {
    $name = "device-$i"
    $ip = "10.0.1.$i"
    docker run -d --name $name alpine:latest sh -c `
        "while true; do logger -n $SIEM_IP -P 514 -t $name 'SSH login from $ip succeeded'; sleep 10; done"
    Write-Host "Đã tạo $name ($ip)"
}

# Thiết bị kẻ tấn công
docker run -d --name attacker alpine:latest sh -c `
    "while true; do logger -n $SIEM_IP -P 514 -t attacker 'Nmap scan from 10.0.30.10 to 10.0.20.10'; sleep 5; done"
Write-Host "Đã tạo attacker"
```

### 10.2. Chạy script

```powershell
.\generate_logs.ps1
```

### 10.3. Dừng và xóa

```powershell
docker stop $(docker ps -q)
docker rm $(docker ps -aq)
```

---

## TÓM TẮT

| Bước | Việc cần làm |
|------|--------------|
| 1 | Cài GNS3 All-in-One |
| 2 | Thêm Kali (Docker hoặc VM) |
| 3 | Cấu hình `logging host <IP máy Windows>` trên router/switch |
| 4 | Bridge GNS3 ra mạng thật qua Cloud node |
| 5 | Chạy SIEM: `start.bat` → `http://localhost:8000/` |
| 6 | Chạy Nmap/Hydra từ Kali |
| 7 | Xem kết quả trên dashboard |

**Lưu ý quan trọng:** Cấu hình `logging host` trên thiết bị mạng là **giống hệt doanh nghiệp thực tế**. GNS3 chỉ là công cụ lab để tạo môi trường thử nghiệm.

---

**Hết tài liệu.** Nếu có lỗi trong quá trình cài đặt, hãy gửi thông báo lỗi cụ thể để được hỗ trợ.
