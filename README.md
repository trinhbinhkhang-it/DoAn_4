# 🛡️ SIEM Log Analysis Lab

Dự án thu thập, chuẩn hóa, phân loại log bảo mật và gửi cảnh báo qua email (Gmail SMTP).
Xây dựng trên Python, sử dụng Unified Schema và phân loại 3 lớp: **Normal**, **Scan/Probe**, **Real Attack**.

---

## 📂 Cấu trúc thư mục

```
D:\Lab\
├── .env                        # [BỊ CHẶN BỞI GIT] Chứa Email & App Password thật (tự tạo từ .env.example)
├── .env.example                # [ĐẨY LÊN GIT] File mẫu cấu hình
├── .gitignore                  # [ĐẨY LÊN GIT] Chặn .env, .venv, *.db, .idea/
├── README.md                   # [ĐẨY LÊN GIT] Hướng dẫn dự án
├── requirements.txt            # [ĐẨY LÊN GIT] Danh sách thư viện
├── collector.py                # [ĐẨY LÊN GIT] Bộ thu thập Syslog UDP/514
├── src/
│   ├── pipeline.py             # Chuẩn hóa Unified Schema & Phân loại 3 lớp
│   ├── alerter_and_storage.py  # Đọc .env, lưu SQLite & gửi Gmail
│   └── generate_charts.py      # Vẽ 3 biểu đồ đánh giá
├── data/
│   ├── labels/
│   │   └── attack_timeline.csv # Ground truth nhãn tấn công
│   ├── raw/                    # Log mẫu đã thu thập (theo loại thiết bị)
│   ├── parsed/                 # (đang réserve)
│   └── processed/
│       ├── labeled_network_dataset.csv
│       ├── evaluation_metrics_final.json
│       ├── sample_email_alert.txt
│       └── siem_events.db      # [BỊ CHẶN BỞI GIT] Database SQLite
├── docs/
│   └── charts/                 # 3 file ảnh biểu đồ PNG
└── archive/                    # File cài đặt & log lưu trữ (không đưa lên Git)
```

---

## 🚀 Cách chạy dự án

### 1. Chuẩn bị môi trường

```powershell
# Tạo và kích hoạt virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Cài đặt thư viện
pip install -r requirements.txt
```

### 2. Cấu hình Email

Sao chép `.env.example` thành `.env` và điền thông tin:

```powershell
copy .env.example .env
```

Mở file `.env`, điền:
- `SIEM_SENDER_EMAIL`: Email Gmail của bạn
- `SIEM_APP_PASSWORD`: **App Password** (tạo tại Google Account > Security > 2-Step Verification > App passwords)
- `SIEM_RECEIVER_EMAIL`: Email nhận cảnh báo
- `ENABLE_REAL_EMAIL=True` nếu muốn gửi email thật (mặc định là `False` để chỉ mô phỏng)

> ⚠️ Không sử dụng mật khẩu đăng nhập Gmail thường. Hãy dùng App Password.
> File `.env` **không được đẩy lên Git** (đã có trong `.gitignore`).

### 3. Chạy pipeline chuẩn hóa & phân loại

```powershell
python src/pipeline.py
```

Kết quả:
- `data/processed/labeled_network_dataset.csv` — Dataset đã gán nhãn
- `data/processed/evaluation_metrics_final.json` — Chỉ số đánh giá (Precision, Recall, F1, Confusion Matrix)

### 4. Lưu SQLite & gửi cảnh báo email

```powershell
python src/alerter_and_storage.py
```

Kết quả:
- `data/processed/siem_events.db` — Cơ sở dữ liệu SQLite lưu sự kiện bảo mật
- `data/processed/sample_email_alert.txt` — Mẫu nội dung email cảnh báo

### 5. Vẽ biểu đồ đánh giá

```powershell
python src/generate_charts.py
```

Kết quả: 3 file PNG trong `docs/charts/`.

### 6. Thu thập Syslog UDP/514 (tùy chọn)

```powershell
python collector.py
```

Bộ thu thập sẽ lắng nghe trên cổng UDP 514 và lưu log vào `data/raw/collected/`.

---

## 🔐 Bảo mật

| File | Trạng thái | Ghi chú |
|------|-----------|---------|
| `.env` | ❌ Không đẩy lên Git | Chứa App Password thật |
| `.env.example` | ✅ Đẩy lên Git | File mẫu, không chứa thông tin thật |
| `.gitignore` | ✅ Đẩy lên Git | Chặn các file nhạy cảm |
| `*.db` | ❌ Không đẩy lên Git | SQLite database cục bộ |
| `.venv/`, `.idea/` | ❌ Không đẩy lên Git | Môi trường & IDE |

---

## 📊 Phân loại 3 lớp

| Lớp | Mô tả | Kỹ thuật típ |
|-----|-------|--------------|
| **Normal** | Trafic bình thường | Login/logout thông thường |
| **Scan/Probe** | Dò quét mạng | Nmap, port scan, LAN scan |
| **Real Attack** | Tấn công thực sự | SQL Injection, LFI, XSS, SSH Brute Force |

---

## 📄 Giấy phép

Dự án dùng cho mục đích giáo dục và thí nghiệm bảo mật (Lab SOC).
