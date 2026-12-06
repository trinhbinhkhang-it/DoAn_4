# 📘 BÁO CÁO: PHÂN LỚP VÀ LUẬT PHÁT HIỆN — HAI CƠ CHẾ RIÊNG BIỆT

**Ngày:** 06/12/2026  
**File code:** `src/event_normalizer.py`, `src/api/main_realtime.py`, `schema_realtime.sql`  

---

## 1. CÂU TRẢ LỜI NGẮN

**Phân lớp và luật là HAI cơ chế KHÁC NHAU, không phải một.** Chúng chồng lên nhau nhưng hiện tại **chỉ có phân lớp đang quyết định nhãn**; luật trong database mới chỉ để lưu trữ/hiển thị.

| | Phân lớp (`classify()`) | Luật (`standard_rules`, `user_detection_rules`) |
|---|---|---|
| Ở đâu | `src/event_normalizer.py` — **trong code** | PostgreSQL — **trong DB** |
| Hình thức | 19 regex + sliding window | 16 luật chuẩn + luật người dùng |
| Ai sửa | Lập trình viên | Admin qua dashboard |
| Đang áp dụng? | ✅ Có | ❌ Chưa (chỉ lưu/hiển thị) |

---

## 2. PHÂN LỚP — BỘ MÁY PHÁN ĐOÁN (ĐANG DÙNG)

Code (`src/event_normalizer.py`, dòng 46–80):

```python
def classify(message, raw_message="", src_ip=""):
    text = f"{message} {raw_message}"

    if "[SIEM-AUDIT-TEST]" in raw_message:
        return "Scan/Probe", 0.90, "Audit validation log"

    for p, reason, conf in ATTACK_PATTERNS:   # 9 pattern
        if p.search(text):
            if "failed password" in reason.lower():
                # sliding window 15s
                if len(q2) >= 2: return "Real Attack", 0.96, "SSH Brute Force"
                return "Scan/Probe", 0.60, "Single failed password"
            return "Real Attack", conf, reason

    for p, reason, conf in SCAN_PATTERNS:     # 6 pattern
        if p.search(text): return "Scan/Probe", conf, reason

    for p, reason, conf in NORMAL_PATTERNS:   # 4 pattern
        if p.search(text): return "Normal", conf, reason

    return "Normal", 0.85, "Baseline normal traffic"
```

**Đặc điểm:**
- Chạy cho **mọi event** trong processor
- Trả về `(nhãn, confidence, reason)` → lưu vào `predicted_class`
- Thứ tự ưu tiên: `Real Attack > Scan/Probe > Normal`
- Muốn đổi → phải sửa code + restart

---

## 3. LUẬT — SỔ TRA CỨU & TÙY BIẾN (CHƯA ÁP)

Bảng trong PostgreSQL (`schema_realtime.sql`):

| Bảng | Số lượng | Quản lý qua |
|------|---------|-------------|
| `standard_rules` | 16 luật chuẩn | API `/standard-rules`, tự nạp khi khởi động |
| `user_detection_rules` | do người dùng thêm | API `/user-rules` (GET/POST/PUT/DELETE) |

**API đang có:**
```
GET  /standard-rules          → trả 16 luật
GET  /user-rules              → trả luật người dùng
POST /user-rules              → thêm luật
PUT  /user-rules/{id}         → sửa luật
DELETE /user-rules/{id}       → xóa luật
```

**Thực tế kiểm tra code:**
```bash
grep "standard_rules" src/event_normalizer.py
# → Không có kết quả
```

👉 Luật **chưa được `classify()` đọc**, nên thêm luật mới trên dashboard **chưa đổi được nhãn** phân loại.

---

## 4. TẠI SAO TÁCH RIÊNG? (Ý NGHĨA THIẾT KẾ)

| Lý do | Giải thích |
|-------|-----------|
| **Tốc độ** | Regex trong code chạy nhanh (microgiây), không phải query DB mỗi event |
| **Ổn định** | Luật code là "nền tảng" — luôn có sẵn dù DB lỗi |
| **Tùy biến** | Luật DB cho phép doanh nghiệp tự thêm không cần sửa code |
| **Bảo trì** | Tách biệt giữa "cơ chế lõi" và "cấu hình nghiệp vụ" |

👉 Đây là kiến trúc đúng của SIEM: **code = engine**, **DB = rule store**.

---

## 5. TÍCH HỢP CẦN LÀM (để luật có hiệu lực)

Thêm vào đầu `classify()`:

```python
def load_rules_from_db():
    from src.db_realtime import get_cursor
    with get_cursor() as cur:
        cur.execute("SELECT rule_name, pattern, predicted_class, confidence "
                    "FROM user_detection_rules WHERE is_active=TRUE "
                    "UNION ALL SELECT ... FROM standard_rules WHERE is_active=TRUE")
        return cur.fetchall()

def classify(message, raw_message="", src_ip=""):
    text = f"{message} {raw_message}"

    # ⭐ Ưu tiên luật người dùng trước
    for r in load_rules_from_db():
        if re.search(r["pattern"], text, re.I):
            return r["predicted_class"], r["confidence"], r["rule_name"]

    # Fallback về code pattern như hiện tại
    ...
```

**Thứ tự ưu tiên sau tích hợp:**
```
1. Luật người dùng (DB)     ← cao nhất
2. Luật chuẩn (DB)
3. Phân lớp code (19 regex + sliding window)
4. Mặc định Normal
```

---

## 6. BẢNG SO SÁNH TỔNG HỢP

| Tiêu chí | Phân lớp | Luật |
|----------|----------|------|
| Bản chất | Engine (code) | Configuration (DB) |
| Vị trí | `event_normalizer.py` | PostgreSQL |
| Số lượng | 19 pattern | 16 + N luật user |
| Sửa bởi | Dev | Admin |
| Cần restart | Có | Không (sau tích hợp) |
| Đang áp dụng | ✅ | ❌ (chưa) |
| Vai trò | Quyết định nhãn | Bổ trợ / tùy biến |

---

## 7. KẾT LUẬN

- **Không nhầm lẫn:** phân lớp ≠ luật — một là **bộ máy**, một là **sổ luật**.
- Hiện tại hệ thống dùng **phân lớp (code)** để gán nhãn; luật trong DB mới chỉ phục vụ tra cứu.
- Để doanh nghiệp tự đổi luật mà không cần dev, cần tích hợp `load_rules_from_db()` vào `classify()`.
- Đây là hướng phát triển tiếp theo của đồ án (đã có sẵn API + bảng, chỉ thiếu 1 bước nối).

---

**HẾT BÁO CÁO.**
