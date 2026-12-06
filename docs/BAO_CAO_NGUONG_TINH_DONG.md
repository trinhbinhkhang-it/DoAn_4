# 📘 BÁO CÁO CHI TIẾT: NGƯỠNG TĨNH & NGƯỠNG ĐỘNG TRONG PHÁT HIỆN TẤN CÔNG

**Ngày:** 06/12/2026  
**Code liên quan:** `src/event_normalizer.py` — hàm `classify()` (dòng 46–80), `SSH_FAIL_HISTORY` (dòng 43)  
**File liên quan:** `docs/BAO_CAO_PHAN_LOAI_3_LOP.md`, `docs/BAO_CAO_PHAN_LOP_VA_LUAT.md`

---

## MỤC LỤC

1. [Định nghĩa & cơ chế](#1-định-nghĩa--cơ-chế)
2. [Cách phân biệt (bảng so sánh)](#2-cách-phân-biệt-bảng-so-sánh)
3. [Trường hợp sử dụng](#3-trường-hợp-sử-dụng-trong-hệ-thống) *(3.1: 10 ca tĩnh · 3.2: 8 ca động · 3.3: bảng quyết định)*
4. [Code thật: ngưỡng tĩnh & ngưỡng động](#4-code-thật-ngưỡng-tĩnh--ngưỡng-động)
5. [Ví dụ thực tế đã kiểm chứng](#5-ví-dụ-thực-tế-đã-kiểm-chứng)
6. [Hạn chế & đề xuất mở rộng](#6-hạn-chế--đề-xuất-mở-rộng)
7. [Kịch bản thuyết trình (1 phút)](#7-kịch-bản-thuyết-trình-1-phút)
8. [Tóm tắt](#8-tóm-tắt)

---

## 1. ĐỊNH NGHĨA & CƠ CHẾ

### 1.1. Ngưỡng tĩnh (Static Threshold)

| Tiêu chí | Nội dung |
|----------|----------|
| **Định nghĩa** | Giá trị/path cố định, **không đổi theo thời gian hay tần suất** — khớp là biết ngay |
| **Cơ chế** | So sánh nội dung log với regex/EventID có sẵn |
| **Ví dụ** | `union select` → SQL Injection; `<script>` → XSS; EventID 4625 → login failed; cổng 514 → Syslog |
| **Đặc điểm** | Nhanh (microgiây), không cần lưu lịch sử, nhưng chỉ bắt được mẫu rõ ràng |

### 1.2. Ngưỡng động (Dynamic Threshold)

| Tiêu chí | Nội dung |
|----------|----------|
| **Định nghĩa** | Giá trị **thay đổi theo thời gian/tần suất** — cần đếm sự kiện trong một cửa sổ |
| **Cơ chế** | Duy trì lịch sử (deque) các timestamp theo khóa (IP attacker), đếm số sự kiện trong cửa sổ trượt |
| **Ví dụ** | `failed password` ≥2 lần trong 15 giây → SSH Brute Force |
| **Đặc điểm** | Bắt được hành vi lặp đi lặp lại, nhưng cần bộ nhớ lịch sử và có thể bỏ sót nếu attacker "chậm" |

---

## 2. CÁCH PHÂN BIỆT (BẢNG SO SÁNH)

| Tiêu chí | Ngưỡng tĩnh | Ngưỡng động |
|----------|-------------|-------------|
| Giá trị | Cố định (regex, EventID) | Thay đổi theo số lần + thời gian |
| Hỏi gì? | "Có chứa mẫu này không?" | "Có bao nhiêu lần trong khoảng này?" |
| Cần lịch sử? | ❌ Không | ✅ Có (`SSH_FAIL_HISTORY`) |
| Tốc độ | Rất nhanh | Chậm hơn (đếm, lọc deque) |
| Bắt được | SQLi, XSS, LFI, tool name | Brute force, port scan, flood |
| Bỏ sót | Hành vi lặp không có mẫu rõ | Low-and-slow (attack chậm) |
| Ví dụ code | `p.search(text)` | `len([t for t in q if now-t<=15]) >= 2` |

**Cách nhớ nhanh:**
- Ngưỡng tĩnh = **"nhìn một dòng là biết"**
- Ngưỡng động = **"phải nhìn nhiều dòng trong một khoảng thời gian mới biết"**

---

## 3. TRƯỜNG HỢP SỬ DỤNG TRONG HỆ THỐNG

### 3.1. NGƯỠNG TĨNH — 10 trường hợp điển hình

| # | Dạng tấn công / sự kiện | Dấu hiệu cố định trong log | Ngưỡng cụ thể | Lý do dùng tĩnh |
|---|------------------------|---------------------------|---------------|-----------------|
| 1 | SQL Injection (UNION) | `union select`, `union all select` | Regex → Real Attack 0.99 | Payload có cú pháp SQL rõ ràng trong URI |
| 2 | SQL Injection (OR 1=1) | `or 1=1`, `or '1'='1` | Regex → Real Attack 0.98 | Dấu hiệu bất thường ngay trong 1 dòng |
| 3 | LFI | `../../etc/passwd`, `boot.ini` | Regex → Real Attack 0.97 | Đường dẫn hệ thống đặc trưng |
| 4 | XSS | `<script>`, `%3cscript%3e`, `onerror=` | Regex → Real Attack 0.96 | Thẻ/script lạ không thể có trong traffic thường |
| 5 | Hydra | `hydra`, `Hydra v9` | Regex → Real Attack 0.98 | Tên công cụ xuất hiện rõ |
| 6 | sqlmap | `sqlmap/1.7`, `sqlmap -u` | Regex → Real Attack 0.99 | User-Agent chứa tên tool |
| 7 | PowerShell EncodedCommand | `powershell -enc`, `EncodedCommand` | Regex → Real Attack 0.97 | Cú pháp thực thi lệnh ẩn đặc trưng |
| 8 | MITRE ghi rõ trong log | `T1110`, `T1190`, `T1595` | Regex → lớp tương ứng 0.95 | Hệ thống/tool đã gắn mã sẵn |
| 9 | Windows login success | EventID `4624`, `4634` | Regex → Normal 0.95 | Mã EventID cố định của Windows |
| 10 | DHCP lease / health-check | `DHCP lease renewed`, `GET /health 200` | Regex → Normal 0.95 | Hoạt động baseline không cần đếm |

**Đặc điểm chung:** tất cả đều là **"thấy một lần là kết luận được"** → không cần lưu lịch sử, không cần cửa sổ thời gian.

### 3.2. NGƯỠNG ĐỘNG — 8 trường hợp điển hình

| # | Hành vi | Cách đếm | Ngưỡng hiện tại | Lý do dùng động |
|---|---------|----------|-----------------|-----------------|
| 1 | SSH Brute Force | Số lần `failed password` theo IP trong 15s | ≥2 → Real Attack 0.96 | 1 lần sai có thể là nhân viên; ≥2 lần mới là đập mật khẩu |
| 2 | SSH Brute Force (chậm) | Số lần fail trong 300s (đề xuất) | ≥5 → Real Attack 0.94 | Bắt kiểu low-and-slow (random 16–25s) |
| 3 | Port Scan | Số **cổng khác nhau** từ cùng IP trong 15s | ≥2 → Scan/Probe 0.94 | Một cổng là bình thường; nhiều cổng liên tiếp là dò quét |
| 4 | SYN Scan / SYN flood | Số gói SYN trong cửa sổ ngắn | ≥N → Scan/Probe | Không có payload rõ, chỉ nhận diện qua tần suất |
| 5 | Brute force RDP | EventID 4625 lặp lại theo IP/nguồn | ≥2 → Real Attack | Giống SSH, cần đếm số lần thất bại |
| 6 | Flood / DoS | Số request trong 1 giây từ cùng IP | >100 → Scan/Probe/Alert | Chỉ bất thường khi vượt tần suất |
| 7 | Insider lặp truy cập trái phép | Số lần truy cập file nhạy cảm trong phiên | ≥3 → Real Attack | Mỗi lần riêng lẻ trông như bình thường |
| 8 | Credential stuffing | Số user khác nhau thử từ cùng IP | ≥5 → Real Attack | Mỗi user chỉ thử 1 lần → tĩnh không bắt được |

**Đặc điểm chung:** mỗi sự kiện riêng lẻ **trông bình thường**, chỉ khi **gom nhiều cái trong thời gian ngắn** mới lộ ra ý đồ tấn công.

### 3.3. Bảng quyết định nhanh

| Câu hỏi | Chọn ngưỡng |
|---------|-------------|
| Log có chứa payload đặc trưng (SQL, script, tên tool)? | **Tĩnh** |
| Sự kiện có EventID cố định báo trạng thái? | **Tĩnh** |
| Mỗi lần riêng lẻ bình thường, cần đếm mới biết? | **Động** |
| Cần phân biệt "gõ nhầm" vs "đập mật khẩu"? | **Động** |
| Cần phát hiện quét nhiều cổng/request? | **Động** |
| Attacker có thể dùng random để lừa thời gian? | **Động + cửa sổ kép** |

👉 **Nguyên tắc:** Dùng **tĩnh** cho mẫu có dấu vết rõ trong 1 dòng; dùng **động** cho hành vi cần **tần suất** để phân biệt bình thường và tấn công. Trong thực tế, **hai loại luôn dùng phối hợp** — tĩnh bắt payload, động bắt hành vi.

---

## 4. CODE THẬT: NGƯỠNG TĨNH & NGƯỠNG ĐỘNG

### 4.1. Ngưỡng tĩnh — các danh sách regex

```python
# src/event_normalizer.py
ATTACK_PATTERNS = [
    (re.compile(r"(?i)union\s+select"), "SQL Injection UNION SELECT (T1190)", 0.99),
    (re.compile(r"<script|%3cscript%3e|javascript:|onerror="), "XSS (T1190)", 0.96),
    (re.compile(r"(?i)hydra"), "Hydra brute force tool", 0.98),
    (re.compile(r"(?i)sqlmap"), "sqlmap automated injection", 0.99),
    ...
]

for p, reason, conf in ATTACK_PATTERNS:
    if p.search(text):              # ⭐ khớp là trả ngay, không cần lịch sử
        return "Real Attack", conf, reason
```

### 4.2. Ngưỡng động — sliding window 15s

```python
# src/event_normalizer.py (dòng 43 & 60–69)
SSH_FAIL_HISTORY = {}   # khóa: IP attacker → danh sách timestamp

if "failed password" in reason.lower():
    now = time.time()
    q = SSH_FAIL_HISTORY.setdefault(src_ip, [])
    q.append(now)                                   # thêm lần fail hiện tại
    q2 = [t for t in q if now - t <= 15]            # ⭐ giữ 15s gần nhất
    SSH_FAIL_HISTORY[src_ip] = q2

    if len(q2) >= 2:
        return "Real Attack", 0.96, \
               f"SSH Brute Force ({len(q2)} fails/15s, MITRE T1110)"
    return "Scan/Probe", 0.60, "Single SSH failed password"
```

**Giải thích dòng `q2 = [t for t in q if now - t <= 15]`:** Đây là **cửa sổ trượt** — bỏ các lần fail cũ hơn 15 giây. Nhờ vậy, 1 lần gõ sai hôm qua không ảnh hưởng đến lần gõ sai hôm nay.

---

## 5. VÍ DỤ THỰC TẾ ĐÃ KIỂM CHỨNG

### 5.1. 4 lần fail liên tiếp (1s/lần) — ✅ Bắt được

```
Lần 1 : Scan/Probe | 0.60 | Single failed password
Lần 2 : Real Attack | 0.96 | SSH Brute Force (2 fails/15s)
Lần 3 : Real Attack | 0.96 | SSH Brute Force (3 fails/15s)
Lần 4 : Real Attack | 0.96 | SSH Brute Force (4 fails/15s)
```

### 5.2. 4 lần fail random 16–25s — ❌ Bỏ sót (low-and-slow)

```
Lần 1 : Scan/Probe | 0.60
Lần 2 : Scan/Probe | 0.60
Lần 3 : Scan/Probe | 0.60
Lần 4 : Scan/Probe | 0.60
```

👉 Vì mỗi lần rơi vào cửa sổ 15s riêng, trong cửa sổ luôn chỉ có 1 fail → không đạt ngưỡng `>= 2`.

---

## 6. HẠN CHẾ & ĐỀ XUẤT MỞ RỘNG

| Hạn chế | Đề xuất |
|---------|---------|
| Cửa sổ 15s bị attacker lừa bằng random 16–25s | Thêm **cửa sổ chậm 300s, ngưỡng 5 lần** |
| Nhân viên gõ sai 2 lần → báo nhầm Real Attack | Phân biệt `invalid user` (attacker) vs user hợp lệ |
| Ngưỡng cố định trong code | Cho phép chỉnh qua luật người dùng trên dashboard |
| Chỉ đếm fail, không xét IP whitelist | Thêm whitelist IP nhân viên |

**Code đề xuất (cửa sổ kép):**

```python
fast = [t for t in q if now - t <= 15]     # brute nhanh
slow = [t for t in q if now - t <= 300]    # brute chậm (low-and-slow)

if len(fast) >= 2:
    return "Real Attack", 0.96, "Fast Brute Force (2/15s, T1110)"
if len(slow) >= 5:
    return "Real Attack", 0.94, "Slow Brute Force (5/5min, T1110)"
return "Scan/Probe", 0.60, "Single failed password"
```

---

## 7. KỊCH BẢN THUYẾT TRÌNH (1 PHÚT)

"Hệ thống dùng **hai loại ngưỡng**. Ngưỡng **tĩnh** cho các mẫu có dấu vết rõ như `union select`, `<script>`, Hydra, sqlmap — chỉ cần soi một dòng là kết luận ngay. Ngưỡng **động** dùng cho hành vi cần tần suất, điển hình là SSH Brute Force: một lần đăng nhập sai trong 15 giây chỉ là Scan/Probe, nhưng từ hai lần trở lên mới nâng thành Real Attack, kèm MITRE T1110.

Cơ chế động được cài bằng **cửa sổ trượt** — danh sách timestamp theo từng IP, tự động bỏ các lần cũ hơn 15 giây. Em đã kiểm chứng: bốn lần sai liên tiếp cho đúng một dòng Scan và ba dòng Real Attack.

Tuy nhiên, em cũng phát hiện điểm yếu: nếu kẻ tấn công cố tình cách nhau 16 đến 25 giây — kiểu **low-and-slow** — thì cửa sổ 15 giây không bắt được. Do đó em đề xuất bổ sung cửa sổ chậm năm phút với ngưỡng năm lần, kết hợp phân biệt `invalid user` để giảm báo nhầm cho nhân viên quên mật khẩu."

---

## 8. TÓM TẮT

| Câu hỏi | Trả lời |
|---------|---------|
| Ngưỡng tĩnh là gì? | Pattern cố định, khớp là biết ngay (SQLi, XSS, tool) |
| Ngưỡng động là gì? | Đếm số lần trong cửa sổ thời gian (brute force, scan) |
| Khi nào dùng tĩnh? | Khi có dấu vết rõ trong 1 dòng log |
| Khi nào dùng động? | Khi cần tần suất để phân biệt bình thường vs tấn công |
| Code ở đâu? | `ATTACK_PATTERNS` (tĩnh) + `SSH_FAIL_HISTORY` (động) trong `event_normalizer.py` |
| Hạn chế hiện tại? | Low-and-slow lừa cửa sổ 15s |
| Đề xuất? | Cửa sổ kép 15s + 300s, ngưỡng 2 và 5 |

---

**HẾT BÁO CÁO NGƯỠNG TĨNH & ĐỘNG.**
