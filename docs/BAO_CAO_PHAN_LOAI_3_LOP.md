# 📘 BÁO CÁO CHI TIẾT: CƠ CHẾ PHÂN LOẠI 3 LỚP

**Slide tương ứng:** Slide 15 · Phân loại log (Normal / Scan/Probe / Real Attack)  
**Ngày:** 06/12/2026  
**File code:** `src/event_normalizer.py` — các dòng 11–80  

---

## MỤC LỤC

1. [Tổng quan 3 lớp phân loại](#1-tổng-quan-3-lớp-phân-loại)
2. [Bộ pattern — từ điển nhận diện](#2-bộ-pattern--từ-điển-nhận-diện)
3. [Hàm classify() — bộ máy phân loại](#3-hàm-classify--bộ-máy-phân-loại)
4. [Sliding window — phân biệt quét và tấn công thật](#4-sliding-window--phân-biệt-quét-và-tấn-công-thật)
5. [Ví dụ thực tế từ hệ thống](#5-ví-dụ-thực-tế-từ-hệ-thống)
6. [Luồng dữ liệu hoàn chỉnh](#6-luồng-dữ-liệu-hoàn-chỉnh)
7. [Kịch bản trình bày Slide 15](#7-kịch-bản-trình-bày-slide-15)
8. [Tóm tắt](#8-tóm-tắt)

---

## 1. TỔNG QUAN 3 LỚP PHÂN LOẠI

| Lớp | Ý nghĩa | Ví dụ thực tế |
|-----|---------|---------------|
| **Normal** | Hoạt động bình thường, không đe dọa | DHCP lease, HTTP 200 /health, Windows login 4624 |
| **Scan/Probe** | Dò quét, thăm dò — **chưa khai thác** | Nmap, SYN scan, IDS_PROBE, 1 lần failed password |
| **Real Attack** | Tấn công thực sự, đang khai thác | SQLi, LFI, XSS, brute force ≥2 lần, Hydra, sqlmap |

### Thứ tự ưu tiên (QUAN TRỌNG)

```
Real Attack  >  Scan/Probe  >  Normal  >  mặc định Normal
```

Code kiểm tra **tấn công trước**, rồi **dò quét**, rồi **bình thường**. Nếu một dòng log vừa có `nmap` vừa có `sqlmap`, nó sẽ được gắn **Real Attack** (ưu tiên cao nhất).

---

## 2. BỘ PATTERN — TỪ ĐIỂN NHẬN DIỆN

Code (`src/event_normalizer.py`, dòng 14–40) định nghĩa **3 danh sách regex**:

### 2.1. `NORMAL_PATTERNS` — 4 mẫu bình thường

```python
NORMAL_PATTERNS = [
    (re.compile(r"(?i)dhcp.*lease"), "DHCP lease", 0.95),
    (re.compile(r'(?i)HTTP/1\.[01]"\s+200.*health'), "HTTP 200 /health", 0.95),
    (re.compile(r"(?i)windows.*event.?id[:\s]+4624"), "Windows EventID 4624", 0.95),
    (re.compile(r"(?i)windows.*event.?id[:\s]+4634"), "Windows EventID 4634", 0.95),
]
```

| Pattern | Bắt gì | Confidence |
|---------|--------|-----------|
| `dhcp.*lease` | DHCP gia hạn IP | 0.95 |
| `HTTP/1.1" 200 ... health` | Health-check web | 0.95 |
| `EventID 4624` | Windows đăng nhập thành công | 0.95 |
| `EventID 4634` | Windows đăng xuất | 0.95 |

### 2.2. `SCAN_PATTERNS` — 6 mẫu dò quét

```python
SCAN_PATTERNS = [
    (re.compile(r"(?i)nmap"), "Nmap scan detected", 0.95),
    (re.compile(r"(?i)syn\s*scan|SYN flood"), "SYN scan detected", 0.94),
    (re.compile(r"(?i)port\s*scan"), "Port scan detected", 0.94),
    (re.compile(r"(?i)IDS_PROBE"), "IDS probe detected", 0.93),
    (re.compile(r"(?i)T1595|T1046"), "MITRE T1595/T1046", 0.95),
    (re.compile(r"\[SIEM-AUDIT-TEST\]"), "Audit validation log", 0.90),
]
```

| Pattern | Bắt gì | MITRE | Confidence |
|---------|--------|-------|-----------|
| `nmap` | Quét cổng bằng Nmap | T1595 | 0.95 |
| `syn scan`, `SYN flood` | Quét SYN / half-open | T1595 | 0.94 |
| `port scan` | Dò cổng | T1595 | 0.94 |
| `IDS_PROBE` | IDS phát hiện thăm dò | T1046 | 0.93 |
| `T1595`, `T1046` | Kỹ thuật ghi rõ trong log | — | 0.95 |
| `[SIEM-AUDIT-TEST]` | Log kiểm thử có chủ đích | — | 0.90 |

### 2.3. `ATTACK_PATTERNS` — 9 mẫu tấn công

```python
ATTACK_PATTERNS = [
    (re.compile(r"(?i)failed password"), "Failed password (brute force)", 0.92),
    (re.compile(r"(?i)hydra"), "Hydra brute force tool", 0.98),
    (re.compile(r"(?i)sqlmap"), "sqlmap automated injection", 0.99),
    (re.compile(r"(?i)union\s+select"), "SQL Injection UNION SELECT (T1190)", 0.99),
    (re.compile(r"(?i)or\s+1\s*=\s*1"), "SQL Injection OR 1=1 (T1190)", 0.98),
    (re.compile(r"\.\./\.\./\.\./\.\./etc/passwd|/etc/passwd"), "LFI (T1190)", 0.97),
    (re.compile(r"<script|%3cscript%3e|javascript:|onerror="), "XSS (T1190)", 0.96),
    (re.compile(r"(?i)powershell.*encodedcommand|powershell.*-enc"), "PowerShell EncodedCommand", 0.97),
    (re.compile(r"(?i)T1110|T1190"), "MITRE T1110/T1190", 0.95),
]
```

| Pattern | Bắt gì | MITRE | Confidence |
|---------|--------|-------|-----------|
| `failed password` | SSH login sai (xử lý đặc biệt — xem mục 4) | T1110 | 0.92 |
| `hydra` | Tool Hydra | T1110 | 0.98 |
| `sqlmap` | Tool sqlmap | T1190 | 0.99 |
| `union select` | SQL Injection | T1190 | 0.99 |
| `or 1=1` | SQL Injection | T1190 | 0.98 |
| `../etc/passwd` | Local File Inclusion | T1190 | 0.97 |
| `<script>`, `onerror=` | Cross-Site Scripting | T1190 | 0.96 |
| `PowerShell -enc` | Thực thi lệnh ẩn | T1059 | 0.97 |
| `T1110`, `T1190` | Kỹ thuật ghi rõ trong log | — | 0.95 |

---

## 3. HÀM `classify()` — BỘ MÁY PHÂN LOẠI

**Code thật (dòng 46–80):**

```python
def classify(message, raw_message="", src_ip=""):
    """
    Tra ve (predicted_class, confidence, reason).
    Uu tien: Real Attack > Scan/Probe > Normal.
    """
    text = f"{message} {raw_message}"          # (1) gop de soi pattern

    if "[SIEM-AUDIT-TEST]" in raw_message:     # (2) log kiem thu co chu dich
        return "Scan/Probe", 0.90, "Audit validation log"

    for p, reason, conf in ATTACK_PATTERNS:    # (3) soi ATTACK truoc
        if p.search(text):
            if "failed password" in reason.lower():   # (4) rieng SSH: sliding window
                import time
                now = time.time()
                q = SSH_FAIL_HISTORY.setdefault(src_ip, [])
                q.append(now)
                q2 = [t for t in q if now - t <= 15]
                SSH_FAIL_HISTORY[src_ip] = q2
                if len(q2) >= 2:
                    return "Real Attack", 0.96, f"SSH Brute Force ({len(q2)} fails/15s, T1110)"
                return "Scan/Probe", 0.60, "Single failed password"
            return "Real Attack", conf, reason

    for p, reason, conf in SCAN_PATTERNS:      # (5) roi den SCAN
        if p.search(text):
            return "Scan/Probe", conf, reason

    for p, reason, conf in NORMAL_PATTERNS:    # (6) roi den NORMAL
        if p.search(text):
            return "Normal", conf, reason

    return "Normal", 0.85, "Baseline normal traffic"  # (7) mac dinh
```

### Giải thích từng bước

| Bước | Code | Mục đích | Ví dụ |
|------|------|----------|-------|
| **(1)** | `text = message + " " + raw` | Ghép 2 chuỗi — nếu parser không trích được `message`, vẫn còn `raw` để soi | Log lệch RFC 3164 vẫn bắt được tấn công |
| **(2)** | `[SIEM-AUDIT-TEST]` | Nhận diện log kiểm thử → `Scan/Probe`, **không báo động thật** | Nút "Kiểm thử" trên simulator |
| **(3)** | `for ... ATTACK_PATTERNS` | Soi 9 pattern — **ưu tiên cao nhất** | `union select` → `Real Attack 0.99` |
| **(4)** | Sliding window `failed password` | Phân biệt **1 lần fail** (Scan) vs **≥2 lần/15s** (Attack) | Xem mục 4 |
| **(5)** | `for ... SCAN_PATTERNS` | Không phải attack → soi dò quét | `nmap` → `Scan/Probe 0.95` |
| **(6)** | `for ... NORMAL_PATTERNS` | Không phải 2 lớp trên → soi bình thường | `DHCP lease` → `Normal 0.95` |
| **(7)** | `return "Normal", 0.85` | Không khớp gì → mặc định bình thường | Log lạ vẫn có nhãn để lưu DB |

**Output:** hàm trả về **bộ 3**: `(nhãn, độ tin cậy, lý do)` → được ghi vào `predicted_class`, `confidence`, `reason` trong bảng `events`.

---

## 4. SLIDING WINDOW — PHÂN BIỆT QUÉT VÀ TẤN CÔNG THẬT

Đây là **điểm tinh vi nhất** của cơ chế. Cùng một dòng `Failed password`, phân loại **khác nhau tùy số lần trong 15 giây**.

```python
SSH_FAIL_HISTORY = {}   # dict: IP attacker -> danh sách timestamp các lần fail

q = SSH_FAIL_HISTORY.setdefault(src_ip, [])  # lấy lịch sử của IP này
q.append(now)                                  # thêm lần fail hiện tại
q2 = [t for t in q if now - t <= 15]           # ⭐ chỉ giữ 15s gần nhất
SSH_FAIL_HISTORY[src_ip] = q2                  # cập nhật lại lịch sử

if len(q2) >= 2:
    return "Real Attack", 0.96, "SSH Brute Force (2 fails/15s)"
return "Scan/Probe", 0.60, "Single failed password"
```

### Ví dụ thực tế với IP `203.0.113.50`

| Thời điểm | Hành động | Số fail trong cửa sổ 15s | Kết quả |
|-----------|-----------|--------------------------|---------|
| 10:00:00 | Failed password lần 1 | 1 | **Scan/Probe** (0.60) — có vẻ chỉ thử một lần |
| 10:00:05 | Failed password lần 2 | 2 | **Real Attack** (0.96) — brute force! |
| 10:00:30 | Failed password lần 3 (lần 1 đã cũ >15s) | 1 | **Scan/Probe** lại — cửa sổ đã trượt qua |

### Ngưỡng tĩnh vs ngưỡng động

| Loại | Ví dụ | Cách hoạt động |
|------|-------|----------------|
| **Ngưỡng tĩnh** | `union select`, `<script>`, EventID 4625 | Pattern cố định — khớp là biết ngay |
| **Ngưỡng động** | `failed password` ≥2 lần/15s | Phụ thuộc số lượng + thời gian — cần theo dõi lịch sử |

👉 **Ý nghĩa:** Tránh báo nhầm một nhân viên gõ sai mật khẩu 1 lần thành "tấn công", nhưng vẫn bắt được kẻ đang đập mật khẩu liên tục.

---

## 5. VÍ DỤ THỰC TẾ TỪ HỆ THỐNG

### 5.1. Dữ liệu trong PostgreSQL

```sql
SELECT source_ip, src_ip, dst_ip, predicted_class, reason
FROM events WHERE predicted_class != 'Normal' ORDER BY timestamp_utc DESC LIMIT 3;
```

Kết quả thật:

| source_ip | src_ip (attacker) | dst_ip (nạn nhân) | predicted_class | reason |
|-----------|-------------------|-------------------|-----------------|--------|
| 127.0.0.1 | 203.0.113.50 | 10.0.20.10 | Real Attack | sqlmap automated injection |
| 127.0.0.1 | 203.0.113.50 | 10.0.20.10 | Real Attack | SSH Brute Force (2 fails/15s) |
| 127.0.0.1 | 203.0.113.50 | 10.0.10.1 | Scan/Probe | Nmap scan detected |

### 5.2. Chạy tay để kiểm chứng

```powershell
python -c "
import sys; sys.path.insert(0,'D:/Lab')
from src.event_normalizer import classify

print(classify('[NAT] DHCP lease renewed', '', ''))
# → ('Normal', 0.95, 'DHCP lease')

print(classify('[IDS_PROBE] Nmap SYN Scan from 203.0.113.50', '', '203.0.113.50'))
# → ('Scan/Probe', 0.95, 'Nmap scan detected')

print(classify('GET /login?id=1 UNION SELECT user,password FROM users', '', ''))
# → ('Real Attack', 0.99, 'SQL Injection UNION SELECT (T1190)')

print(classify('nmap scan with sqlmap payload', '', ''))
# → ('Real Attack', 0.99, 'sqlmap ...')   ← ATTACK thắng SCAN
"
```

---

## 6. LUỒNG DỮ LIỆU HOÀN CHỈNH

```
Log thô từ thiết bị (simulator)
        │
        ▼
   parse_syslog()        → tách hostname / tag / message
        │
        ▼
   normalize_event()
        │
        ├─ text = message + raw_message
        │
        ├─ soi ATTACK_PATTERNS (9) ── khớp → Real Attack
        ├─ soi SCAN_PATTERNS (6) ──── khớp → Scan/Probe
        ├─ soi NORMAL_PATTERNS (4) ── khớp → Normal
        └─ không khớp ───────────────→ Normal (0.85)
        │
        ▼
   event['predicted_class'] + confidence + reason
        │
        ├──▶ PostgreSQL (bảng events)
        ├──▶ Dashboard (lọc theo lớp)
        ├──▶ Threat intel (tự bóc IP attacker)
        └──▶ Discord webhook (chỉ alert nếu != Normal)
```

---

## 7. KỊCH BẢN TRÌNH BÀY SLIDE 15 (1,5 PHÚT)

> "Bộ phân loại của chúng tôi hoạt động theo **ba lớp**: Normal, Scan/Probe và Real Attack. Nguyên tắc ưu tiên là **tấn công thật trước, dò quét sau, bình thường cuối cùng**.
>
> Cụ thể, hệ thống có **ba danh sách pattern**: bốn mẫu bình thường như DHCP lease hay EventID 4624; sáu mẫu dò quét như Nmap, SYN scan, IDS probe — tương ứng MITRE T1595 và T1046; và chín mẫu tấn công như SQL Injection, LFI, XSS, Hydra, sqlmap, PowerShell EncodedCommand — tương ứng T1190 và T1110.
>
> Điểm đặc biệt là **ngưỡng động**: với dòng `Failed password`, nếu chỉ xuất hiện một lần trong 15 giây, hệ thống xếp vào **Scan/Probe** vì có thể chỉ là nhân viên gõ sai. Nhưng nếu từ hai lần trở lên trong cùng cửa sổ 15 giây, nó được nâng lên **Real Attack — SSH Brute Force**. Cửa sổ trượt này được lưu bằng `deque`, tự động bỏ các lần cũ hơn 15 giây.
>
> Kết quả phân loại gồm ba giá trị — nhãn, độ tin cậy và lý do kèm mã MITRE — được lưu vào database, dùng để lọc trên dashboard và quyết định có gửi cảnh báo Discord hay không."

---

## 8. TÓM TẮT

| Câu hỏi | Trả lời |
|---------|---------|
| Phân loại mấy lớp? | 3: Normal / Scan/Probe / Real Attack |
| Code nào xử lý? | `classify()` trong `src/event_normalizer.py` (dòng 46–80) |
| Ưu tiên thế nào? | Real Attack > Scan/Probe > Normal > mặc định Normal |
| Có mấy pattern? | 4 Normal + 6 Scan + 9 Attack = 19 pattern regex |
| Phân biệt scan vs attack thật? | Sliding window 15s: 1 fail → Scan, ≥2 fail → Real Attack |
| Output của classify? | `(nhãn, confidence, reason)` → lưu DB + lọc dashboard + quyết định alert |
| Log lệch chuẩn có phân loại được? | ✅ Có — hàm soi trên cả `message` lẫn `raw_message` |

---

**HẾT BÁO CÁO PHÂN LOẠI 3 LỚP.**
