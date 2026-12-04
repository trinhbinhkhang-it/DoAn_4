# 📖 GIẢI THÍCH SƠ ĐỒ MẠNG GNS3 - THỰC TẾ VS MÔ PHỎNG

> ⚠️ **Sơ đồ mới, đúng yêu cầu nhất:** Xem `docs/SO_DO_HE_THONG_MOI.md` — Kali ngoài Internet → doanh nghiệp (Router, Ubuntu-Web, Máy chủ quản lý + 20 máy con) → tất cả tự gửi log thẳng về SIEM. File này chỉ còn mang tính giải thích chi tiết.

**Câu hỏi 1:** Tại sao Kali, Router, Ubuntu Web đều nối vào `SW1-Office` hết?  
**Câu hỏi 2 (quan trọng):** Trong thực tế kẻ tấn công dùng Kali có cắm vào LAN doanh nghiệp đâu, phải không? Nó tấn công từ Internet đi qua router vào máy chủ chứ?

**Trả lời ngắn:**
- Câu 2: **Bạn hoàn toàn đúng.** Kẻ tấn công thường ở **ngoài Internet**, không cắm vào LAN.
- Câu 1: Lab hiện tại mô phỏng **kịch bản insider (tấn công từ trong LAN)** — dễ demo nhưng **không phải tình huống phổ biến nhất**. Cần phân biệt 2 kịch bản.

---

## 0. HAI KỊCH BẢN TẤN CÔNG THỰC TẾ

| Kịch bản | Kali ở đâu? | Đường đi | Tỷ lệ thực tế |
|----------|------------|----------|---------------|
| **A. External attacker** (phổ biến) | **Ngoài Internet** | Internet → Firewall/Router → DMZ → Server | ✅ ~90% |
| **B. Insider threat** (ít hơn) | Đã ở trong LAN (nhân viên, thiết bị nhiễm) | LAN → Switch → Server ngang hàng | ⚠️ ~10% |

👉 Lab hiện tại (Kali nối vào SW1) là **kịch bản B**. Để đúng thực tế hơn, cần chuyển sang **kịch bản A**: Kali nối qua **Cloud/Internet → Firewall (R1)**, không nối vào SW1.

---

## 1. SƠ ĐỒ THỰC TẾ (KỊCH BẢN A - KHUYÊN DÙNG)

```
┌──────────────────────────────────────────────────────────────┐
│ INTERNET (ngoài doanh nghiệp)                                │
│   🌐 Kali Attacker (203.0.113.50) - KHÔNG cắm vào LAN       │
└────────────────────────┬─────────────────────────────────────┘
                         │ qua Internet
                         ▼
┌──────────────────────────────────────────────────────────────┐
│ EDGE FIREWALL / ROUTER (R1)                                  │
│  - Public IP, NAT, chặn port                                 │
│  - logging host <IP_SIEM>  → gửi syslog về SIEM              │
└────────────────────────┬─────────────────────────────────────┘
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
   ┌─────────┐     ┌──────────┐    ┌─────────────┐
   │  DMZ    │     │  LAN     │    │  SIEM       │
   │ Ubuntu  │     │ 20 PC    │    │ Collector   │
   │ Web     │     │ 10.0.1.x │    │ :514        │
   │ 10.0.20 │     │          │    │             │
   └─────────┘     └──────────┘    └─────────────┘
```

**Điểm khác biệt với lab cũ:**
- Kali **KHÔNG nối vào SW1** — nó nối qua **Cloud/Internet → R1 (Firewall)**
- Router R1 là **ranh giới** giữa Internet và mạng nội bộ
- Ubuntu-Web nằm trong **DMZ** (vùng public)
- 20 PC nằm trong **LAN nội bộ** (được firewall bảo vệ)
- Log từ firewall + DMZ + LAN đều gửi về SIEM

---

## 1b. Sơ đồ topology ĐANG DÙNG (KỊCH BẢN A - ĐÃ CẬP NHẬT) ✅

> **Cập nhật:** Project `SIEM_Lab_20Devices` hiện đã được thay bằng topology kịch bản A. Kali KHÔNG còn nối thẳng vào SW1 — nó nối qua `Internet-Cloud` → `FW-Edge-Router`.

```
┌──────────────────────────────────────────────────────────────────┐
│ INTERNET                                                         │
│  🌐 Kali-Internet-Attacker ──▶ Internet-Cloud                    │
│     (NGOÀI doanh nghiệp, KHÔNG cắm vào LAN)                      │
└────────────────────────┬─────────────────────────────────────────┘
                         │
                         ▼
┌──────────────────────────────────────────────────────────────────┐
│ FW-Edge-Router  (ranh giới Internet / nội bộ)                    │
│  - logging host <IP_SIEM> → tự gửi log của nó về SIEM             │
└───────────┬──────────────────────────┬───────────────────────────┘
            │                          │
            ▼                          ▼
   ┌────────────────┐         ┌──────────────────┐
   │ SW-DMZ         │         │ SW-LAN           │
   │ Ubuntu-Web-DMZ │         │ PC-01..PC-20     │
   │ (mục tiêu)     │         │ (LAN nội bộ)     │
   └────────────────┘         └──────────────────┘
            │                          │
            └──────────┬───────────────┘
                       ▼
              ┌──────────────────┐
              │ Cloud-SIEM       │ → máy Windows:514
              │ (192.168.1.100)  │
              └──────────────────┘
```

**Nodes trong project `SIEM_Lab_20Devices` (27 nodes):**
- `Internet-Cloud`, `Kali-Internet-Attacker` (ngoài Internet)
- `FW-Edge-Router` (firewall/gateway)
- `SW-DMZ`, `Ubuntu-Web-DMZ` (DMZ)
- `SW-LAN`, `PC-01..PC-20` (LAN nội bộ)
- `Cloud-SIEM` (bridge ra máy Windows chạy SIEM)

👉 **Kali đã nối qua mặt ngoài Internet, không còn đấu thẳng vào LAN SW1.**

---

## 2. Giải thích theo tầng OSI

| Thiết bị | Tầng OSI | Vai trò | Ví dụ thực tế |
|----------|----------|---------|---------------|
| **SW1-Office** | Tầng 2 (Data Link) | Chuyển tiếp frame dựa trên **địa chỉ MAC**, kết nối các thiết bị trong cùng LAN | Switch HP/Cisco đặt trong tủ rack văn phòng |
| **R1-Office-Router** | Tầng 3 (Network) | Định tuyến giữa các mạng (LAN → WAN/Internet), làm **default gateway** | Router MikroTik/Cisco ở cổng vào văn phòng |
| **Kali Attacker** | Tầng 7 (Application) | Máy tính của kẻ tấn công (cùng LAN hoặc từ ngoài vào) | Laptop attacker cắm vào switch văn phòng |
| **Ubuntu-Web** | Tầng 7 | Server cung cấp HTTP/SSH — **mục tiêu tấn công** | Máy chủ web nội bộ |
| **Cloud-SIEM** | Bridge | Nối mạng GNS3 với máy Windows thật | Card mạng máy tính chạy SIEM |

---

## 3. Tại sao KHÔNG nối trực tiếp Kali → Ubuntu?

### 3.1. Switch là "trung tâm" của mạng LAN

Trong mạng thực tế:
- Mọi thiết bị (PC, server, router, attacker) đều cắm vào **switch**
- Switch có nhiều cổng (8, 16, 24, 48 port)
- Switch tự học MAC address và chuyển frame đúng cổng
- **Không ai cắm trực tiếp vào ai** (trừ khi dùng cáp crossover, rất hiếm)

### 3.2. Nếu nối trực tiếp Kali → Ubuntu thì sao?

| Vấn đề | Hậu quả |
|--------|---------|
| Mỗi cổng trên Kali chỉ nối được 1 thiết bị | Không thể đồng thời tấn công Ubuntu, Router, và 20 PC |
| Không mở rộng được | Muốn thêm thiết bị phải cắm thêm card mạng |
| Không giống thực tế | Doanh nghiệp luôn dùng switch |

### 3.3. Switch cho phép "nghe" traffic (SPAN/mirror)

Khi Kali và Ubuntu cùng vào SW1, Kali có thể:
- Quét (nmap) thấy Ubuntu vì cùng subnet
- Gửi payload SQLi/LFI tới Apache trên Ubuntu
- Switch chuyển frame đúng địa chỉ MAC → log được ghi lại

---

## 4. Tại sao Router cũng nối vào SW1?

Router là **default gateway** của toàn bộ mạng LAN:
- Các PC (`10.0.1.x`) muốn ra Internet → gửi cho Router `10.0.10.1`
- Ubuntu (`10.0.20.10`) muốn gửi syslog ra máy SIEM (`192.168.1.100`) → đi qua Router
- Router ghi log mọi kết nối đi/đến → gửi syslog về SIEM (`logging host 192.168.1.100`)

👉 Router phải nối vào SW1 để **các thiết bị trong LAN thấy được gateway**.

---

## 5. Tại sao có SW2, SW3, SW4?

Mỗi switch trong GNS3 có **8 cổng**. Với 20 PC + router + server + Kali + Cloud = 24 thiết bị, cần nhiều switch:

```
SW1 (8 cổng): Cloud(0), Router(1), Ubuntu(2), Kali(3), uplink SW2(7), PC1-3(4,5,6)
SW2 (8 cổng): uplink SW1(0), uplink SW3(7), PC4-9(1-6)
SW3 (8 cổng): uplink SW2(0), uplink SW4(7), PC10-15(1-6)
SW4 (8 cổng): uplink SW3(0), PC16-20(1-5)
```

Các switch nối chuỗi qua **uplink port** → tạo thành một mạng LAN lớn.

---

## 6. LUỒNG LOG: CÓ ĐẨY QUA ROUTER HAY ĐẨY THẲNG? ⭐

### 6.1. Câu trả lời ngắn gọn

**Mỗi thiết bị TỰ GỬI THẲNG log của mình về SIEM.** Router **không đóng vai trò trung chuyển log** của thiết bị khác.

| Thiết bị | Log của chính nó đi đâu? | Có đi qua router không? |
|----------|--------------------------|--------------------------|
| **Router/Firewall (R1)** | Tự gửi thẳng về SIEM (`logging host <IP_SIEM>`) | ❌ Không — chính nó tạo ra log |
| **Ubuntu-Web (DMZ)** | rsyslog tự gửi thẳng `@IP_SIEM:514` | ❌ Không (chỉ đi qua switch nếu khác subnet) |
| **20 PC trong LAN** | Agent/rsyslog tự gửi thẳng về SIEM | ⚠️ Chỉ đi qua router **nếu khác subnet** với SIEM |
| **Kali (ngoài Internet)** | Không gửi log — nó tạo **traffic tấn công** | Traffic đi qua firewall, nhưng log do **nạn nhân** tạo |

👉 **Khái niệm quan trọng:** Syslog là giao thức **client → server trực tiếp**. Mỗi thiết bị là một **syslog client**, tự gửi log về **syslog server** (SIEM). Không có bước "gom log ở router rồi chuyển tiếp".

### 6.2. Giải thích chi tiết

```
┌──────────────────────────────────────────────────────────────────┐
│ MỖI THIẾT BỊ LÀ MỘT SYSLOG CLIENT                                │
│                                                                  │
│  Router R1        ──logging host 192.168.1.100────────────┐      │
│  Ubuntu-Web       ──rsyslog *.* @192.168.1.100:514───────┤      │
│  PC-01..PC-20     ──agent gửi thẳng───────────────────────┤      │
│                                                           ▼      │
│                                              ┌──────────────────┐│
│                                              │  SIEM Collector  ││
│                                              │  192.168.1.100:514│
│                                              └──────────────────┘│
└──────────────────────────────────────────────────────────────────┘
```

**Router chỉ có 2 vai trò:**
1. **Định tuyến traffic** (layer 3) — chuyển gói tin đi đúng mạng
2. **Tạo log của chính nó** — rồi tự gửi về SIEM

**Router KHÔNG làm relay log cho thiết bị khác.** Nếu bạn muốn có relay, phải cấu hình thêm syslog relay (syslog-ng/Fluentd) — nhưng đó là tùy chọn, không mặc định.

### 6.3. Luồng khi có tấn công (kịch bản A - thực tế)

```
1. Kali (203.0.113.50, ngoài Internet) gửi nmap → qua Internet → Firewall R1
2. R1 chuyển traffic → DMZ → Ubuntu-Web (10.0.20.10)
3. Ubuntu ghi log: /var/log/auth.log, /var/log/apache2/access.log
4. Ubuntu rsyslog TỰ GỬI THẲNG → 192.168.1.100:514 (không qua R1 để "gom")
5. R1 cũng TỰ GỬI log của nó (DROP, scan detected) → 192.168.1.100:514
6. Collector nhận log → ghi file → Pipeline phân loại → Dashboard cảnh báo
```

### 6.4. Khi nào log ĐI QUA router?

Chỉ khi **khác subnet** và cần định tuyến:
- PC `10.0.1.x` (LAN) gửi log tới SIEM `192.168.1.100` → nếu SIEM ở mạng khác, gói tin đi qua **default gateway** (R1) → rồi tới SIEM
- Đây là **định tuyến gói tin bình thường**, không phải "router gom log rồi chuyển tiếp"

👉 Phân biệt:
| | Định tuyến gói tin | Gom/chuyển log |
|---|---|---|
| Router làm gì? | Chuyển gói IP qua các mạng | ❌ Không gom log |
| Ai gửi log? | Chính thiết bị tạo log | Chính thiết bị tạo log |

### 6.5. Trường hợp có syslog relay (tùy chọn, doanh nghiệp lớn)

```
Thiết bị → Syslog Relay (syslog-ng/Fluentd) → SIEM
```
Relay dùng để: buffer, nén, lọc, phân tán tải — **không phải router**. Đây là tùy chọn nâng cao, lab của bạn chưa cần.

---

## 7. So sánh với doanh nghiệp thực tế

| GNS3 Lab | Doanh nghiệp thực tế |
|----------|---------------------|
| SW1-Office | Switch access layer (Cisco Catalyst, HP Aruba) |
| SW2-4 | Switch tầng distribution/access bổ sung |
| R1-Office-Router | Router/Firewall gateway (MikroTik, FortiGate) |
| Kali attacker | Laptop Red Team hoặc máy bị nhiễm trong LAN |
| Ubuntu-Web | Server nội bộ (web/SSH) |
| Cloud-SIEM | Syslog server / SIEM collector |
| Log qua UDP 514 | Doanh nghiệp dùng TCP 6514 + TLS (bảo mật hơn) |

👉 **Cấu hình này giống hệt doanh nghiệp**, chỉ là mô phỏng bằng GNS3.

---

## 8. Tóm tắt

| Câu hỏi | Trả lời |
|---------|---------|
| Tại sao Kali nối vào SW1? | Vì Kali là một host trong LAN, cần cùng subnet để tấn công các host khác |
| Tại sao Router nối vào SW1? | Vì Router là default gateway, mọi thiết bị trong LAN phải thấy nó |
| Tại sao Ubuntu nối vào SW1? | Vì Ubuntu là server trong LAN, cung cấp dịch vụ cho các host khác |
| Tại sao không nối trực tiếp? | Vì switch là trung tâm mạng LAN — giống hệt thực tế |
| Tại sao có 4 switch? | Vì mỗi switch 8 cổng, cần 4 cái để nối 24 thiết bị |

---

**Hết giải thích.**
