# 📖 HƯỚNG DẪN: THÊM CISCO IOS + KALI THẬT VÀO GNS3 ĐỂ SINH LOG TẤN CÔNG

**Mục tiêu:** Thay thế các node VPCS giả bằng **Cisco IOS thật** (chạy `logging host`) và **Kali Linux thật** (chạy Nmap/Hydra), sinh log tấn công thật gửi về SIEM qua UDP 514.

**Ngày:** 02/12/2026

---

## ⚠️ ĐỌC KỸ TRƯỚC KHI BẮT ĐẦU

| Vấn đề | Giải thích |
|--------|-----------|
| **Cisco IOS có bản quyền** | IOS của Cisco là phần mềm có bản quyền. Bạn cần có image IOS hợp pháp (từ thiết bị Cisco của mình hoặc tài khoản Cisco.com). **Không tải IOS crack từ internet.** |
| **GNS3 Local (Windows) KHÔNG chạy QEMU VM** | Bạn đã chọn "Run appliances on my local computer", nên không chạy được Kali dạng VM `.iso`. Phải dùng **Kali Docker**. |
| **Docker trên GNS3 local** | Nếu GNS3 local không nhận Docker container, bạn chạy Docker thủ công bằng lệnh `docker run` (xem mục 5 - phương án dự phòng). |

---

## MỤC LỤC

1. [Sơ đồ mục tiêu](#1-sơ-đồ-mục-tiêu)
2. [Thêm Cisco IOS image vào GNS3](#2-thêm-cisco-ios-image-vào-gns3)
3. [Cấu hình syslog trên Cisco router](#3-cấu-hình-syslog-trên-cisco-router)
4. [Thêm Kali Docker vào GNS3](#4-thêm-kali-docker-vào-gns3)
5. [Tạo Ubuntu target thật (nơi sinh log)](#5-tạo-ubuntu-target-thật-nơi-sinh-log)
6. [Chạy tấn công & kiểm tra log](#6-chạy-tấn-công--kiểm-tra-log)
7. [Phương án dự phòng (nếu Docker không chạy trong GNS3)](#7-phương-án-dự-phòng)
8. [Xử lý sự cố](#8-xử-lý-sự-cố)

---

## 1. SƠ ĐỒ MỤC TIÊU

```
[Kali Docker]  ──Nmap/Hydra──▶  [Ubuntu Docker] ──rsyslog──▶ Cloud ──▶ Máy Windows:514
10.0.30.10                      10.0.20.10                      |        (SIEM collector)
                                                               |
[Cisco Router] ──logging host──▶────────────────────────────────┘
10.0.10.1        192.168.1.100:514
```

---

## 2. THÊM CISCO IOS IMAGE VÀO GNS3

### 2.1. Chuẩn bị image IOS

- File image thường có tên như `c7200-adventerprisek9-mz.152-4.M7.bin`
- Đặt vào thư mục: `C:\Users\<Tên>\GNS3\images\`
- Dung lượng thường 100-300 MB

> Nếu bạn chưa có IOS hợp pháp, có thể dùng **alternative miễn phí**: dùng **FRR** (Docker) làm router, hoặc tiếp tục dùng VPCS với script `generate_lab_logs.py` đã có.

### 2.2. Thêm IOS vào GNS3

1. Mở GNS3 → **Edit → Preferences**
2. Chọn **Dynamips → IOS routers** ở thanh bên trái
3. Nhấn **New**
4. Màn hình "New IOS router" hiện ra:
   - Nhấn **Browse** → chọn file `.bin` IOS của bạn
   - GNS3 sẽ tự nhận dạng model (ví dụ `Cisco 7200`)
   - Nhấn **Next**
5. Đặt tên template, ví dụ: `Cisco-7200-SIEM`
6. Chọn số module/port:
   - Slot 0: `GT96100-FE` (cổng FastEthernet)
   - Nhấn **Next**
7. Cấu hình RAM (khuyến nghị 256-512 MB cho 7200)
8. Nhấn **Next → Finish**

### 2.3. Kiểm tra

Trong Preferences → **Dynamips → IOS routers**, bạn sẽ thấy template `Cisco-7200-SIEM`.

---

## 3. CẤU HÌNH SYSLOG TRÊN CISCO ROUTER

### 3.1. Tạo router trong topology

1. Kéo template `Cisco-7200-SIEM` vào workspace
2. Nối vào SW1 (thay cho node VPCS `R1-Office-Router` cũ)
3. Right-click router → **Start** → **Console**

### 3.2. Các lệnh cấu hình

```bash
enable
configure terminal
hostname R1-SIEM

! Cấu hình IP trên interface
interface FastEthernet0/0
 ip address 10.0.10.1 255.255.255.0
 no shutdown
 exit

! Route về mạng máy Windows (đi qua Cloud)
ip route 0.0.0.0 0.0.0.0 10.0.10.254

! CẤU HÌNH SYSLOG GỬI VỀ SIEM ⭐
logging host 192.168.1.100
logging trap informational
logging facility local0
service timestamps log datetime msec

end
write memory
```

**Giải thích lệnh syslog:**

| Lệnh | Ý nghĩa |
|------|---------|
| `logging host 192.168.1.100` | Gửi syslog về IP máy Windows (cổng mặc định **UDP 514**) |
| `logging trap informational` | Gửi các mức từ informational trở lên (đủ chi tiết) |
| `logging facility local0` | Nhãn facility, giúp SIEM phân loại |
| `service timestamps log datetime msec` | Thêm timestamp có mili-giây |

> **Lưu ý:** Thay `192.168.1.100` bằng IP thật của máy Windows (xem bằng `ipconfig`).

### 3.3. Kiểm tra syslog trên router

```bash
show logging
```

Bạn sẽ thấy dòng:
```
Syslog logging: enabled
    Logging to 192.168.1.100, UDP port 514
```

### 3.4. Tạo log thử

```bash
configure terminal
interface FastEthernet0/1
 shutdown
 end
```

Hành động `shutdown` interface sinh log → kiểm tra trong collector.

---

## 4. THÊM KALI DOCKER VÀO GNS3

### 4.1. Cài Docker Desktop

1. Tải: https://www.docker.com/products/docker-desktop/
2. Cài đặt → khởi động → chọn **Linux containers**
3. Kiểm tra:
```powershell
docker --version
```

### 4.2. Pull image Kali

```powershell
docker pull kalilinux/kali-rolling
```

### 4.3. Thêm vào GNS3

1. **Edit → Preferences → Docker → Docker containers** → **New**
2. Chọn image `kalilinux/kali-rolling`
3. Đặt tên: `Kali-Attacker`
4. Cấu hình:
   - **Console type:** telnet
   - **Start command:** `/bin/bash`
   - Tick **"Start container with TTY"**
5. Nhấn **OK**

### 4.4. Thêm node vào topology

1. Kéo `Kali-Attacker` vào workspace
2. Nối vào SW1
3. Right-click → **Start** → **Console**
4. Cài công cụ:
```bash
apt update
apt install -y nmap hydra sqlmap nikto
```

### 4.5. Cấu hình IP Kali

Trong console Kali:
```bash
ip addr add 10.0.30.10/24 dev eth0
ip link set eth0 up
ip route add default via 10.0.10.254
```

---

## 5. TẠO UBUNTU TARGET THẬT (NƠI SINH LOG)

> VPCS không chạy được SSH/Apache/rsyslog. Bạn cần Ubuntu thật làm mục tiêu.

### 5.1. Pull Ubuntu

```powershell
docker pull ubuntu:22.04
```

### 5.2. Thêm Ubuntu vào GNS3

Tương tự Kali: **Edit → Preferences → Docker → Docker containers → New**
- Image: `ubuntu:22.04`
- Tên: `Ubuntu-Web-Target`
- Start command: `/bin/bash`
- Tick TTY

### 5.3. Cài dịch vụ trong Ubuntu

Trong console Ubuntu:
```bash
apt update
apt install -y rsyslog openssh-server apache2

# Khởi động dịch vụ
service rsyslog start
service ssh start
service apache2 start

# Cấu hình gửi syslog về SIEM (@ = UDP)
echo '*.* @192.168.1.100:514' > /etc/rsyslog.d/90-siem.conf
service rsyslog restart

# Cấu hình IP
ip addr add 10.0.20.10/24 dev eth0
ip link set eth0 up
```

### 5.4. Tạo user và mật khẩu yếu cho brute force

```bash
useradd -m testuser
echo "testuser:password123" | chpasswd
```

---

## 6. CHẠY TẤN CÔNG & KIỂM TRA LOG

### 6.1. Mở firewall Windows cho UDP 514

```powershell
New-NetFirewallRule -DisplayName "SIEM Syslog UDP 514" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
```

### 6.2. Chạy collector SIEM

```powershell
cd D:\Lab
python scripts\simple_collector.py
```

### 6.3. Tấn công từ Kali

Trong console Kali:

```bash
# 1. Quét cổng → Ubuntu ghi log "scan"
nmap -sV -p 22,80 10.0.20.10

# 2. SSH brute force → Ubuntu ghi "Failed password" liên tiếp
hydra -l testuser -P /usr/share/wordlists/rockyou.txt ssh://10.0.20.10

# 3. SQL Injection → Apache access.log ghi payload
sqlmap -u "http://10.0.20.10/index.php?id=1" --batch

# 4. LFI
curl "http://10.0.20.10/page=../../../../etc/passwd"
```

### 6.4. Kiểm tra log tại SIEM

```powershell
Get-Content D:\Lab\data\raw\collected\siem_lab.log -Tail 20
```

Bạn sẽ thấy log thật từ Cisco, Ubuntu (SSH/Apache), Kali.

---

## 7. PHƯƠNG ÁN DỰ PHÒNG (nếu Docker không chạy trong GNS3)

Chạy Docker thủ công ngoài GNS3:

```powershell
# Ubuntu target
docker run -d --name ubuntu-target ubuntu:22.04 sleep infinity
docker exec ubuntu-target bash -c "apt update && apt install -y rsyslog openssh-server apache2"

# Kali attacker
docker run -d --name kali-attacker kalilinux/kali-rolling sleep infinity
docker exec kali-attacker bash -c "apt update && apt install -y nmap hydra"
```

Sau đó chạy lệnh tấn công bằng `docker exec kali-attacker <lenh>`.

---

## 8. XỬ LÝ SỰ CỐ

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|-------------|----------|
| Không thấy template Cisco | Chưa thêm IOS | Làm lại mục 2 |
| Router không ping được máy Windows | Cloud chưa bridge đúng card mạng | Cloud Configuration → chọn card đang dùng |
| Collector không nhận log | Firewall chặn UDP 514 | Chạy lệnh New-NetFirewallRule ở mục 6.1 |
| Docker node không start trong GNS3 | GNS3 local trên Windows không hỗ trợ Docker | Dùng phương án dự phòng mục 7 |
| `logging host` báo lỗi trên IOS | Sai cú pháp IOS version | Thử: `logging 192.168.1.100` (IOS cũ) |

---

## TÓM TẮT

| Thành phần | Công cụ | Log gửi về SIEM |
|------------|---------|-----------------|
| Router | Cisco IOS (Dynamips) | `logging host 192.168.1.100` |
| Target | Ubuntu Docker + rsyslog/SSH/Apache | `*.* @192.168.1.100:514` |
| Attacker | Kali Docker + Nmap/Hydra | Traffic → target ghi log → syslog |

**Đây là cấu hình giống hệt doanh nghiệp thực tế** — thiết bị mạng thật, syslog server tập trung, SIEM phân tích.

---

**Hết tài liệu.**
