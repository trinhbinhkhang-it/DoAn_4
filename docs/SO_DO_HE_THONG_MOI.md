# 📊 SƠ ĐỒ HỆ THỐNG SIEM - PHIÊN BẢN MỚI (ĐÚNG THEO YÊU CẦU)

**Mô tả:** Kali Linux (kẻ tấn công) ở **ngoài Internet** → tấn công vào **hệ thống doanh nghiệp** (Router, Ubuntu-Web, Máy chủ quản lý + 20 máy con) → **tất cả thiết bị trong doanh nghiệp đều đẩy log thẳng về hệ thống SIEM** để phân tích.

**Ngày cập nhật:** 02/12/2026

---

## 1. SƠ ĐỒ TỔNG QUÁT (Mermaid)

```mermaid
flowchart TB
    subgraph INTERNET["🌐 INTERNET - NGOÀI DOANH NGHIỆP"]
        KALI["👤 KALI LINUX<br/>Kẻ tấn công<br/>(203.0.113.50)"]
    end

    subgraph ENTERPRISE["🏢 HỆ THỐNG DOANH NGHIỆP"]
        ROUTER["🛡️ ROUTER / FIREWALL<br/>10.0.10.1<br/>Cổng vào, NAT, chặn port"]
        UBUNTU["🐧 UBUNTU-WEB<br/>10.0.20.10<br/>Web server - mục tiêu tấn công"]
        MGMT["🖥️ MÁY CHỦ QUẢN LÝ<br/>10.0.30.1<br/>Điều khiển 20 máy con"]
        PCS["💻 20 MÁY CON<br/>PC-01 .. PC-20<br/>10.0.1.1 - 10.0.1.20"]
    end

    subgraph SIEMZONE["🔐 HỆ THỐNG SIEM CỦA BẠN - QUẢN LÝ LOG"]
        COLLECTOR["📥 SIEM COLLECTOR<br/>192.168.1.100:514 / 1514<br/>Nhận log từ mọi thiết bị"]
        DASHBOARD["📈 DASHBOARD PHÂN TÍCH<br/>http://localhost:8000"]
    end

    %% === ĐƯỜNG TẤN CÔNG (đỏ, đứt nét) ===
    KALI -.->|"🔥 Tấn công qua Internet"| ROUTER
    ROUTER -.->|"🔥 Traffic độc hại"| UBUNTU
    ROUTER -.->|"🔥 Traffic độc hại"| MGMT

    %% === QUẢN LÝ ===
    MGMT ---|"Quản lý"| PCS

    %% === ĐƯỜNG LOG (xanh/liền nét) - TẤT CẢ ĐẨY THẲNG VỀ SIEM ===
    ROUTER -->|"📄 log Router/Firewall"| COLLECTOR
    UBUNTU -->|"📄 log Apache/SSH"| COLLECTOR
    MGMT -->|"📄 log quản lý"| COLLECTOR
    PCS -->|"📄 log 20 máy con"| COLLECTOR

    COLLECTOR --> DASHBOARD

    classDef attacker fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#900;
    classDef enterprise fill:#e8eef6,stroke:#1e4b75,color:#1e4b75;
    classDef siem fill:#dcfce7,stroke:#059669,stroke-width:2px,color:#065f46;
    class KALI attacker;
    class ROUTER,UBUNTU,MGMT,PCS enterprise;
    class COLLECTOR,DASHBOARD siem;
```

---

## 2. SƠ ĐỒ DẠNG TEXT (nếu không render được Mermaid)

```
                          🌐 INTERNET (NGOÀI DOANH NGHIỆP)
                          ┌─────────────────────────────────┐
                          │  👤 KALI LINUX - KẺ TẤN CÔNG   │
                          │     (203.0.113.50)              │
                          └──────────────┬──────────────────┘
                                         │ 🔥 Tấn công qua Internet
                                         ▼
        ┌────────────────────────────────────────────────────────────────┐
        │                 🏢 HỆ THỐNG DOANH NGHIỆP                      │
        │                                                              │
        │   ┌──────────────────┐    ┌──────────────────┐               │
        │   │ 🛡️ ROUTER / FW   │───▶│ 🐧 UBUNTU-WEB    │               │
        │   │ 10.0.10.1        │    │ 10.0.20.10       │               │
        │   │ (cổng vào)       │    │ (mục tiêu)      │               │
        │   └────────┬─────────┘    └────────┬─────────┘               │
        │            │                       │                         │
        │            │              ┌────────▼─────────┐               │
        │            │              │ 🖥️ MÁY CHỦ QL    │               │
        │            │              │ 10.0.30.1        │               │
        │            │              └────────┬─────────┘               │
        │            │                       │ Quản lý                  │
        │            │              ┌────────▼─────────┐               │
        │            │              │ 💻 20 MÁY CON    │               │
        │            │              │ PC-01..PC-20     │               │
        │            │              └────────┬─────────┘               │
        │            │                       │                         │
        │            └───────────────┬───────┴─────────────────────────│
        │                            │ TẤT CẢ ĐẨY LOG THẲNG VỀ SIEM    │
        └────────────────────────────┼─────────────────────────────────┘
                                     │
                                     ▼
        ┌────────────────────────────────────────────────────────────────┐
        │        🔐 HỆ THỐNG SIEM CỦA BẠN - QUẢN LÝ LOG                │
        │  📥 Collector:192.168.1.100:514/1514 → 📈 Dashboard:8000      │
        └────────────────────────────────────────────────────────────────┘
```

---

## 3. GIẢI THÍCH CÁC ĐƯỜNG ĐI

### 3.1. Đường TẤN CÔNG (màu đỏ, đứt nét)

| Bước | Diễn giải |
|------|-----------|
| 1 | Kali Linux **không cắm vào LAN** doanh nghiệp — nó ở **ngoài Internet** |
| 2 | Kali gửi traffic tấn công (Nmap, SQLi, SSH brute...) vào **Router/Firewall** |
| 3 | Router cho phép/một phần traffic đi vào **Ubuntu-Web** và **Máy chủ quản lý** |
| 4 | **Ubuntu-Web** và **Máy chủ quản lý** ghi log lại sự kiện tấn công |

### 3.2. Đường LOG (màu xanh, liền nét) — ⭐ QUAN TRỌNG

**Tất cả thiết bị trong doanh nghiệp TỰ GỬI THẲNG log về SIEM, KHÔNG qua Router trung chuyển.**

| Thiết bị | Log gửi về SIEM | Có qua Router không? |
|----------|-----------------|---------------------|
| **Router/Firewall** | `logging host 192.168.1.100` (log của chính nó) | ❌ Chính nó tạo log |
| **Ubuntu-Web** | `*.* @192.168.1.100:514` (rsyslog) | ❌ Gửi thẳng |
| **Máy chủ quản lý** | agent/syslog gửi thẳng | ❌ Gửi thẳng |
| **20 máy con** | agent/syslog gửi thẳng | ❌ Gửi thẳng (nếu khác subnet thì chỉ đi qua router để định tuyến gói tin, không phải router gom log) |

> **Phân biệt:** Router làm 2 việc độc lập: (1) định tuyến traffic tấn công, (2) tạo log của **chính nó**. Router **KHÔNG gom log** của Ubuntu/máy chủ/máy con rồi chuyển tiếp.

### 3.3. Đường quản lý

**Máy chủ quản lý** điều khiển **20 máy con** (cấp lệnh, giám sát, thu thập trạng thái) — đây là luồng quản lý nội bộ, **không phải luồng log**.

---

## 4. HIỆN TRẠNG LAB vs SƠ ĐỒ (cần lưu ý)

| Thành phần trong sơ đồ | Hiện trạng trong GNS3 | Ghi chú |
|------------------------|----------------------|---------|
| Kali Linux | `Kali-Internet-Attacker` (VPCS) | Chưa có Kali Docker thật → dùng Attack Console `http://localhost:5000/` để bấm nút tấn công |
| Router/Firewall | `FW-Edge-Router` (VPCS) | VPCS không có `logging host` → log do script giả lập |
| Ubuntu-Web | `Ubuntu-Web-DMZ` (VPCS) | VPCS không có rsyslog → log do script giả lập |
| Máy chủ quản lý + 20 máy con | `PC-01..PC-20` (VPCS) | Log do `generate_lab_logs.py` sinh ra |
| SIEM Collector | `scripts/simple_collector.py` | Đang chạy **UDP 1514** (do 514 bị chiếm) |

👉 **Sơ đồ là thiết kế đúng. Hiện trạng lab dùng script giả lập log** vì các node đang là VPCS. Để đúng hoàn toàn, cần thay bằng Cisco IOS/FRR + Ubuntu Docker thật (xem file `HUONG_DAN_CAU_HINH_NHAN_LOG.md`).

---

## 5. CÁCH ĐỌC SƠ ĐỒ NHANH

| Màu | Ý nghĩa |
|-----|---------|
| 🔴 Đỏ đứt nét | **Tấn công** — Kali → Internet → Router → nạn nhân |
| 🔵 Xanh liền nét | **Log** — mỗi thiết bị tự gửi thẳng về SIEM |
| 🟢 Xanh lá | **SIEM** — nơi nhận và phân tích log |

**1 câu tóm tắt:** *Kali tấn công từ ngoài Internet vào doanh nghiệp; Router, Ubuntu-Web, Máy chủ quản lý và 20 máy con đều tự gửi log của mình thẳng về SIEM để phân tích.*

---

## 6. FILE LIÊN QUAN

| File | Nội dung |
|------|----------|
| `docs/SO_DO_HE_THONG_MOI.md` | **File này** — sơ đồ mới đúng yêu cầu |
| `docs/GIAI_THICH_SO_DO_MANG.md` | Giải thích chi tiết kịch bản A/B, luồng log |
| `docs/HUONG_DAN_CAU_HINH_NHAN_LOG.md` | Hướng dẫn cấu hình thực tế để nhận log |
| `docs/HUONG_DAN_CISCO_KALI_THUCTE.md` | Thêm Cisco IOS + Kali Docker thật |

---

**Hết sơ đồ mới.**
