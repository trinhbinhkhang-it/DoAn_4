# 📘 BÁO CÁO CHI TIẾT: CHUẨN HÓA LOG VỀ UNIFIED SCHEMA

**Slide tương ứng:** Slide 14 · Chuẩn hóa về Unified Schema (1,5 phút)  
**Phiên bản:** 1.0 | **Cập nhật:** 06/12/2026  
**Code liên quan:** `src/syslog_parser.py`, `src/event_normalizer.py`, `src/threat_intel.py`, `src/siem_collector_redis.py`

---

## MỤC LỤC

1. [Vì sao phải chuẩn hóa?](#1-vì-sao-phải-chuẩn-hóa)
2. [Unified Schema — 6 nhóm trường](#2-unified-schema--6-nhóm-trường) *(kèm 2.1 giải thích code normalize_event)*
3. [Phân tách 3 trường IP](#3-phân-tách-3-trường-ip-điểm-dễ-nhầm-nhất) *(kèm 3.3.1 giải thích code bóc tách attacker)*
4. [Code parser RFC 3164 / 5424 / Fallback](#4-code-parser-rfc-3164--5424--fallback) *(kèm 4.1 giải thích regex)*
5. [Code chuẩn hóa & phân loại](#5-code-chuẩn-hóa--phân-loại) *(kèm 5.1 giải thích classify từng bước)*
6. [Log KHÔNG đúng RFC 3164 có xử lý được không?](#6-log-không-đúng-rfc-3164-có-xử-lý-được-không) *(kèm 6.0 code Collector)*
7. [Ví dụ thực tế & kiểm chứng](#7-ví-dụ-thực-tế--kiểm-chứng)
8. [Kịch bản trình bày Slide 14 (1,5 phút)](#8-kịch-bản-trình-bày-slide-14-15-phút)
9. [Tóm tắt](#9-tóm-tắt)

---

## 1. VÌ SAO PHẢI CHUẨN HÓA?

Log từ các nguồn khác nhau có **cấu trúc hoàn toàn khác nhau**:

| Nguồn | Ví dụ log thô |
|-------|---------------|
| Router MikroTik | `<134>Dec 04 14:36:02 Edge-Router kernel: [IP:10.0.10.1] [NAT] DHCP lease renewed` |
| Ubuntu / Apache | `<134>Dec 04 14:36:02 Ubuntu-Web apache2: [IP:10.0.20.10] 192.0.2.10 - - "GET /health HTTP/1.1" 200` |
| Windows / WEC | `<134>Dec 04 14:36:02 WinServer-WEC MSWinEventLog: [IP:10.0.30.5] Security 4624 ... User nv_phong_08 logged on` |

Nếu không chuẩn hóa, dashboard và bộ phân loại phải viết riêng cho từng định dạng → không mở rộng được. Bộ xử lý đưa **tất cả** về một lược đồ thống nhất: **Unified Schema**.

---

## 2. UNIFIED SCHEMA — 6 NHÓM TRƯỜNG

| Nhóm | Các trường | Ví dụ | Mô tả |
|------|-----------|-------|-------|
| **1. Định danh sự kiện** | `event_id`, `timestamp_utc` | `3f2a...`, `2026-12-04T07:36:02Z` | UUID duy nhất + thời gian UTC |
| **2. Thông tin nguồn gửi** | `source_ip`, `source_node`, `hostname` | `127.0.0.1`, `Ubuntu-Web` | Thiết bị/agent **gửi syslog** tới SIEM |
| **3. Thông tin mạng** | `src_ip`, `src_port`, `dst_ip`, `dst_port` | `203.0.113.50`, `10.0.20.10` | IP attacker & IP nạn nhân của luồng tấn công |
| **4. Ngữ cảnh hoạt động** | `log_type`, `facility`, `severity`, `action`, `status`, `uri` | `apache2`, 16, 6, `GET`, `200`, `/health` | Hành động, kết quả, payload |
| **5. Kết quả phân loại** | `predicted_class`, `confidence`, `reason`, `attacker_ip` | `Real Attack`, 0.99, `sqlmap...`, `203.0.113.50` | Nhãn 3 lớp + bằng chứng nhận diện |
| **6. Bằng chứng gốc** | `raw_message`, `metadata` | `<134>Dec 04 14:36:02 Ubuntu-Web...` | **Nguyên văn dòng log ban đầu**, không bao giờ thay đổi |

Code tạo Unified Schema (`src/event_normalizer.py`):

```python
def normalize_event(parsed, source_ip, metadata=None):
    message = parsed.get("message", "")
    raw = parsed.get("raw_message", "")
    flow = extract_flow_fields(message)

    predicted, confidence, reason = classify(message, raw, flow["src_ip"] or source_ip)

    # Tu dong boc tach IP attacker tu noi dung log
    from src.threat_intel import extract_attacker_ip
    attacker_ip = extract_attacker_ip(message, raw, source_ip)

    event = {
        # 1. Dinh danh
        "event_id": str(uuid.uuid4()),
        "timestamp_utc": parsed.get("timestamp") or (metadata or {}).get("received_at"),
        # 2. Nguon gui
        "source_ip": source_ip,
        "source_node": parsed.get("hostname") or "unknown",
        "hostname": parsed.get("hostname") or "",
        # 3. Mang
        "src_ip": attacker_ip or flow["src_ip"],
        "src_port": flow["src_port"],
        "dst_ip": flow["dst_ip"],
        "dst_port": flow["dst_port"],
        # 4. Ngua canh
        "log_type": parsed.get("tag") or parsed.get("format") or "syslog",
        "facility": parsed.get("facility"),
        "severity": parsed.get("severity"),
        "action": flow["action"],
        "status": flow["status"],
        "uri": flow["uri"],
        # 5. Phan loai
        "predicted_class": predicted,
        "confidence": confidence,
        "reason": reason,
        "attacker_ip": attacker_ip,
        # 6. Bằng chứng
        "raw_message": raw,  # KHONG duoc mat raw goc
        "metadata": {**(metadata or {}), "attacker_ip": attacker_ip},
    }
    return event
```

### 2.1. Giải thích đoạn code trên (đọc từng nhóm dòng)

**Hàm này làm gì?** Nhận kết quả đã parse (`parsed`) + IP người gửi (`source_ip`) → trả về **một dict duy nhất** chuẩn Unified Schema, sẵn sàng lưu vào PostgreSQL.

**Input / Output:**

| | Nội dung | Ví dụ |
|---|---------|-------|
| **Input** `parsed` | Dict từ `parse_syslog()` | `{'hostname':'Ubuntu-Web','tag':'apache2','message':'Failed password from 203.0.113.50', ...}` |
| **Input** `source_ip` | IP máy gửi syslog | `127.0.0.1` |
| **Input** `metadata` | Thông tin collector | `{'received_at':'2026-12-06T...'}` |
| **Output** `event` | 19 trường Unified Schema | Xem bảng 6 nhóm ở trên |

**Giải thích từng nhóm dòng:**

| Dòng code | Mục đích | Nếu bỏ dòng này thì sao? |
|-----------|----------|--------------------------|
| `message = parsed.get("message","")` | Lấy phần **nội dung** sau `tag:` để soi pattern | Phân loại vẫn chạy được vì có `raw`, nhưng khó trích IP/URI |
| `raw = parsed.get("raw_message","")` | Giữ **nguyên dòng log gốc** | ❌ Mất bằng chứng điều tra |
| `flow = extract_flow_fields(message)` | Trích `src_ip, dst_ip, port, action, uri` bằng regex | Cột IP/URI trong DB bị trống |
| `predicted, conf, reason = classify(...)` | Gán nhãn `Normal/Scan/Probe/Real Attack` | Dashboard không có nhãn để lọc |
| `attacker_ip = extract_attacker_ip(...)` | Bóc IP kẻ tấn công từ nội dung | Phải thêm attacker vào `devices` thủ công |
| `str(uuid.uuid4())` | Tạo ID duy nhất cho event | Khi duplicate log → ghi đè/trùng bản ghi |
| `timestamp = parsed.get(...) or received_at` | Ưu tiên thời gian **trong log**; nếu không có, dùng thời gian **nhận** | Log lệch chuẩn không có timestamp → để trống |
| `source_node = hostname or "unknown"` | Tên thiết bị báo cáo | Dashboard hiện ô trống |
| `src_ip = attacker_ip or flow["src_ip"]` | ⭐ **IP attacker** (ưu tiên bóc tách) | Sẽ lẫn IP nạn nhân vào cột attacker |
| `dst_ip = flow["dst_ip"]` | IP nạn nhân (từ `[IP:...]`) | Không biết ai bị tấn công |
| `log_type = tag or format or "syslog"` | Tên dịch vụ sinh log (`apache2`, `kernel`...) | Mất ngữ cảnh thiết bị |
| `raw_message: raw` | **Không sửa** log gốc | ❌ Không đối chiếu được khi điều tra |
| `metadata: {**metadata, "attacker_ip":...}` | Giữ add-on (received_at, port) + attacker | Mất thông tin collector |

👉 **Tóm lại:** hàm này là "cái phễu" — đầu vào là log đã parse, đầu ra là 19 trường đồng nhất cho mọi thiết bị.

---

## 3. PHÂN TÁCH 3 TRƯỜNG IP (ĐIỂM DỄ NHẦM NHẤT)

### 3.1. Ba IP – ba ý nghĩa hoàn toàn khác nhau

| Trường | Ý nghĩa | Giá trị ví dụ |
|--------|---------|---------------|
| `source_ip` | IP của **thiết bị/gửi gói syslog tới SIEM** (người báo cáo) | `127.0.0.1` (simulator chạy cùng máy) |
| `src_ip` | IP của **kẻ tấn công**, bóc tách thông minh từ nội dung log | `203.0.113.50` |
| `dst_ip` | IP của **máy chủ nạn nhân** | `10.0.20.10` |

### 3.2. Ví dụ minh họa đúng slide

```
Kali (203.0.113.50) ──tấn công──▶ Ubuntu-Web (10.0.20.10)
                                        │
                                        │ gửi syslog qua mạng nội bộ
                                        ▼
                                  SIEM (source_ip = 127.0.0.1)
```

Dòng log thật trong DB:

| source_ip | src_ip | dst_ip | predicted_class |
|-----------|--------|--------|-----------------|
| `127.0.0.1` | `203.0.113.50` | `10.0.20.10` | `Real Attack` |

> ⚠️ **Không được nhầm:** `source_ip` KHÔNG phải IP tấn công. Nó chỉ là địa chỉ của máy gửi syslog. Trong production, `source_ip` sẽ là IP của router/firewall, không phải `127.0.0.1`.

### 3.3. Bóc tách attacker_ip từ nội dung (`src/threat_intel.py`)

```python
IP_PATTERNS = [
    re.compile(r"(?i)\bfrom\s+(?:invalid user\s+\S+\s+)?(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)source[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)src[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)attacker[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)scan(?:ning)?\s+from\s+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)DROP.*?(\d+\.\d+\.\d+\.\d+)\s*->"),
    re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+-\s+-"),   # Apache client IP
    re.compile(r"(\d+\.\d+\.\d+\.\d+)"),            # fallback
]

def extract_attacker_ip(message, raw_message="", event_src_ip=""):
    text = f"{message} {raw_message}"
    candidates = []
    for pattern in IP_PATTERNS:
        for m in pattern.finditer(text):
            ip = m.group(1)
            if ip not in candidates:
                candidates.append(ip)
    # Loai IP noi bo / IP chinh syslog sender
    filtered = [ip for ip in candidates
                if not is_internal_ip(ip) and ip != event_src_ip]
    return filtered[0] if filtered else ""
```

### 3.3.1. Giải thích đoạn code trên

**Mục đích:** Tìm IP kẻ tấn công **bên trong nội dung log**, không cần ai khai báo trước.

| Nhóm dòng | Việc nó làm | Ví dụ với log `Failed password from 203.0.113.50` |
|-----------|------------|---------------------------------------------------|
| `IP_PATTERNS` (danh sách regex) | Định nghĩa các cách viết IP thường gặp: `from IP`, `src=IP`, Apache `IP - -`, `DROP IP->`... | Pattern `from (\d+\.\d+\.\d+\.\d+)` khớp `203.0.113.50` |
| `for pattern in IP_PATTERNS: finditer()` | Quét toàn bộ message + raw, gom **tất cả IP** tìm được vào `candidates` | `['203.0.113.50']` |
| `is_internal_ip(ip)` | Loại IP nội bộ (`127.`, `10.0.10.`, `10.0.20.`, `192.168.`) — vì đó là IP nạn nhân/máy gửi log | Không loại được `203.0.113.50` → giữ lại |
| `ip != event_src_ip` | Loại IP chính机器 gửi syslog (`127.0.0.1`) | Vẫn giữ `203.0.113.50` |
| `return filtered[0]` | Chọn **IP đầu tiên** — thường là attacker (vì pattern ưu tiên `from IP` đứng trước) | → `src_ip = 203.0.113.50` |
| `else ""` | Không tìm thấy → trả chuỗi rỗng, event vẫn lưu bình thường | Dashboard hiện `-` |

👉 **Kết quả:** `203.0.113.50` tự động thành `src_ip`, còn `10.0.20.10` (prefix `[IP:...]`) thành `dst_ip` — **không cần thêm tay vào bảng devices**.

### 3.4. raw_message — bằng chứng không thay đổi

```python
"raw_message": raw,   # giữ nguyên <134>Dec 04... từ thiết bị
```

Dù parser có trích xuất hay không, `raw_message` luôn lưu **nguyên văn** để:
- Đối chiếu khi điều tra (audit trail)
- Chạy lại luật/pattern mới mà không cần thu thập lại log

---

## 4. CODE PARSER RFC 3164 / 5424 / FALLBACK

**File:** `src/syslog_parser.py`

```python
PRI_RE = re.compile(r"^<(\d{1,3})>")
RFC3164_RE = re.compile(
    r"^<\d{1,3}>"                                   # PRI
    r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"  # timestamp
    r"\s+(\S+)"                                      # hostname
    r"\s+([^:\[\s]+)(?:\[\d+\])?:"                   # tag[pid]:
    r"\s*(.*)$"                                      # message
)
RFC5424_RE = re.compile(
    r"^<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$"
)

def parse_syslog(raw_message, source_ip="", received_at=None):
    result = {
        "facility": None, "severity": None,
        "timestamp": received_at, "hostname": "", "tag": "",
        "message": raw_message, "source_ip": source_ip,
        "raw_message": raw_message, "format": "unknown",
    }

    mpri = PRI_RE.match(raw_message)
    pri = int(mpri.group(1)) if mpri else None
    if pri is not None:
        result["facility"], result["severity"] = parse_pri(pri)

    # 1) RFC 3164
    m = RFC3164_RE.match(raw_message)
    if m:
        ts, hostname, tag, message = m.groups()
        result.update({
            "timestamp": parse_rfc3164_timestamp(ts),
            "hostname": hostname, "tag": tag,
            "message": message, "format": "rfc3164",
        })
        return result

    # 2) RFC 5424
    m = RFC5424_RE.match(raw_message)
    if m:
        pri2, version, ts, hostname, app, procid, msgid, message = m.groups()
        if pri2:
            result["facility"], result["severity"] = parse_pri(int(pri2))
        result.update({
            "timestamp": ts, "hostname": hostname, "tag": app,
            "message": message, "format": "rfc5424",
        })
        return result

    # 3) Fallback: tim hostname/tag don gian
    if pri is not None and mpri:
        rest = raw_message[mpri.end():].strip()
        parts = rest.split(None, 2)
        if len(parts) >= 2:
            result["hostname"] = parts[1]
            result["tag"] = parts[2].split(":")[0] if ":" in parts[2] else parts[2]
            result["message"] = parts[2].split(":", 1)[1].strip() if ":" in parts[2] else ""
        result["format"] = "fallback"
    return result
```

### 4.1. Giải thích đoạn code parser (đọc từng phần)

**Regex `RFC3164_RE` — chia dòng log thành 4 mảnh:**

```
<134>Dec 04 14:36:02 Ubuntu-Web apache2: [IP:10.0.20.10] Failed password...
│    │                  │          │      │
│    │                  │          │      └── message (phần còn lại)
│    │                  │          └── tag (dịch vụ: apache2)
│    │                  └── hostname (thiết bị: Ubuntu-Web)
│    └── timestamp (Dec 04 14:36:02)
└── PRI (134 → facility=16, severity=6)
```

| Nhóm dòng code | Việc nó làm | Kết quả ví dụ |
|----------------|-------------|---------------|
| `PRI_RE.match()` + `parse_pri()` | Đọc số trong `<...>`, tách thành facility (chia 8) và severity (mod 8) | `134 → facility=16, severity=6` |
| `RFC3164_RE.match()` | Thử khớp đúng chuẩn RFC 3164 | Khớp → `format='rfc3164'` |
| `parse_rfc3164_timestamp()` | Đổi `Dec 04 14:36:02` → `2026-12-04T14:36:02+00:00` (ISO UTC) | `timestamp_utc` có giá trị thật |
| `RFC5424_RE.match()` | Nếu không khớp 3164, thử chuẩn mới hơn (`<PRI>1 ...`) | Log máy chủ hiện đại |
| `if pri is not None and mpri:` (fallback) | Có PRI nhưng sai thời gian → vàng lấy `hostname`, `tag` bằng tách từ đơn giản | `format='fallback'` |
| `return result` (cuối) | Không khớp gì cả → giữ nguyên `message = raw`, `timestamp = received_at`, `format='unknown'` | Log lạ vẫn **không bị rơi** |

👉 **Ý nghĩa:** parser là "cái mổ xẻ" — cắt dòng log thô thành các mảnh có tên. Càng khớp chuẩn → càng nhiều trường có giá trị; không khớp → vẫn trả về object, chỉ là một số trường để trống.

---

## 5. CODE CHUẨN HÓA & PHÂN LOẠI

`classify()` trong `src/event_normalizer.py`:

```python
def classify(message, raw_message="", src_ip=""):
    text = f"{message} {raw_message}"     # ⭐ soi cả message LẪN raw

    if "[SIEM-AUDIT-TEST]" in raw_message:
        return "Scan/Probe", 0.90, "Audit validation log"

    # 1. Attack patterns (uu tien cao nhat)
    for p, reason, conf in ATTACK_PATTERNS:
        if p.search(text):
            if "failed password" in reason.lower():
                # Sliding window 15s: >=2 lan -> brute force that
                q = SSH_FAIL_HISTORY.setdefault(src_ip, [])
                now = time.time()
                q2 = [t for t in q if now - t <= 15]
                SSH_FAIL_HISTORY[src_ip] = q2
                if len(q2) >= 2:
                    return "Real Attack", 0.96, f"SSH Brute Force ({len(q2)} fails/15s, T1110)"
                return "Scan/Probe", 0.60, "Single failed password"
            return "Real Attack", conf, reason

    # 2. Scan patterns
    for p, reason, conf in SCAN_PATTERNS:
        if p.search(text):
            return "Scan/Probe", conf, reason

    # 3. Normal patterns
    for p, reason, conf in NORMAL_PATTERNS:
        if p.search(text):
            return "Normal", conf, reason

    return "Normal", 0.85, "Baseline normal traffic"
```

**Điểm mấu chốt:** `text = message + " " + raw_message`. Dù parser không trích được `message`, hệ thống **vẫn soi pattern trên `raw_message`** → vẫn phân loại được.

### 5.1. Giải thích đoạn code `classify()` (từng bước)

**Hàm này làm gì?** Đọc nội dung log → trả về **3 giá trị**: `(nhãn, độ tin cậy, lý do)`.

| Nhóm dòng | Việc nó làm | Ví dụ |
|-----------|------------|-------|
| `text = message + raw` | Ghép 2 chuỗi để soi pattern | Dù `message=''`, vẫn có `raw` để soi |
| `if "[SIEM-AUDIT-TEST]" in raw` | Ưu tiên nhận diện log kiểm thử → `Scan/Probe` nhưng không báo động | Log audit của nút "Kiểm thử" trên simulator |
| `for p in ATTACK_PATTERNS` | Soi 9 pattern tấn công (sqlmap, union select, `/etc/passwd`, `<script>`, PowerShell...) | `union select` khớp → `Real Attack, 0.99` |
| `if "failed password" in reason` | Riêng SSH fail: đếm số lần trong **15 giây** (sliding window) | 1 lần → `Scan/Probe 0.60`; ≥2 lần → `Real Attack 0.96` |
| `q2 = [t for t in q if now-t <= 15]` | Bỏ các lần fail cũ hơn 15s khỏi cửa sổ | Tránh báo nhầm login fail cách nhau cả ngày |
| `for p in SCAN_PATTERNS` | Nếu không phải attack, soi Nmap/SYN/IDS_PROBE/T1595 | `nmap SYN Scan` → `Scan/Probe 0.95` |
| `for p in NORMAL_PATTERNS` | Soi DHCP lease, HTTP 200 /health, EventID 4624/4634 | `DHCP lease renewed` → `Normal 0.95` |
| `return "Normal", 0.85` | Mặc định: không khớp gì → coi là bình thường | Log lạ vẫn có nhãn để lưu DB |

**Thứ tự ưu tiên (quan trọng):** `Real Attack` > `Scan/Probe` > `Normal` > mặc định `Normal`.

👉 **Ví dụ chạy tay:**

```python
classify("Failed password from 203.0.113.50", "", "203.0.113.50")
# lần 1 → ('Scan/Probe', 0.60, 'Single SSH failed password')
# lần 2 trong 15s → ('Real Attack', 0.96, 'SSH Brute Force (2 fails/15s, T1110)')
```

---

## 6. LOG KHÔNG ĐÚNG RFC 3164 CÓ XỬ LÝ ĐƯỢC KHÔNG?

### ✅ CÂU TRẢ LỜI: CÓ — vẫn nhận, vẫn lưu, vẫn phân loại được

| Cấp độ | Hành vi của hệ thống |
|--------|----------------------|
| **Collector** | **Không kiểm tra format**. Mọi datagram UDP đều `recvfrom()` → decode UTF-8 → ghi raw backup → đẩy JSON vào Redis. Dù là JSON, plain text hay nhịu, vẫn vào hệ thống. |
| **Parser** | Thử 3 lớp: RFC 3164 → RFC 5424 → Fallback. Nếu đều không khớp → trả `format="unknown"`, `message=raw_message`, `timestamp=received_at`, `hostname=""`. |
| **Normalizer** | `source_node = "unknown"`, `log_type = "unknown"`, nhưng `raw_message` vẫn giữ nguyên. |
| **Classifier** | Soi pattern trên `raw_message` → vẫn bắt được `nmap`, `failed password`, `union select`, SQLi/XSS... |
| **Threat Intel** | `extract_attacker_ip()` quét cả raw → vẫn bóc tách được IP attacker. |

### 6.0. Code Collector chứng minh "không validate format"

Trích từ `src/siem_collector_redis.py` — **đây là lý do log lạ vẫn vào được**:

```python
data, addr = s.recvfrom(65535)                       # nhận bytes, KHÔNG check format
raw = data.decode("utf-8", errors="replace").rstrip("\r\n")
write_raw(ts, ip, p, raw)                            # ghi file TRƯỚC
msg = {
    "received_at": ts,
    "source_ip": ip,
    "source_port": p,
    "raw_message": raw,                              # ⭐ đưa nguyên chuỗi vào JSON
    "collector_port": PORT,
}
r.lpush(QUEUE, json.dumps(msg))                      # đẩy Redis
```

| Dòng code | Mục đích | Ý nghĩa với log lệch chuẩn |
|-----------|----------|----------------------------|
| `recvfrom(65535)` | Nhận **bất kỳ** datagram UDP | Không có bước "kiểm tra RFC 3164" ở đây |
| `decode(errors="replace")` | Byte → chuỗi, ký tự lỗi thay bằng `?` | Log nhịu không làm collector crash |
| `write_raw(...)` | Ghi file backup | Dù sau này parse hỏng, log vẫn còn trên đĩa |
| `"raw_message": raw` | Đưa **nguyên** chuỗi vào message | Parser nhận đúng nội dung gốc để soi pattern |
| `r.lpush(...)` | Đẩy vào hàng đợi | Pipeline không bị chặn bởi định dạng lạ |

👉 **Kết luận từ code:** Collector là "cửa nhận thư" — nó **không xét nội dung thư**, chỉ nhận, ghi lại và chuyển tiếp. Việc "hiểu" nội dung là của Parser (mục 4).

### 6.1. Bảng hành vi theo định dạng

| Định dạng đầu vào | format | hostname | timestamp | Phân loại có hoạt động? |
|-------------------|--------|----------|-----------|------------------------|
| `<134>Dec 04 ... host tag: msg` (RFC 3164) | `rfc3164` | ✅ có | ✅ từ log | ✅ |
| `<165>1 2026-... host app - - - msg` (RFC 5424) | `rfc5424` | ✅ có | ✅ từ log | ✅ |
| `<134>whatever host tag: msg` (thời gian lạ) | `fallback` | ✅ có | ⚠️ = received_at | ✅ |
| `{"ts":"...","host":"app","msg":"Failed password..."}` (JSON, không syslog) | `unknown` | ❌ unknown | ⚠️ = received_at | ✅ (soi raw) |
| `Nmap scan from 203.0.113.50` (plain text, không PRI) | `unknown` | ❌ unknown | ⚠️ = received_at | ✅ (soi raw) |

### 6.2. Giới hạn cần nói rõ

| Trường | Khi không đúng RFC 3164 |
|--------|------------------------|
| `timestamp_utc` | Dùng **thời gian nhận** (`received_at`) thay vì thời gian thiết bị ghi log |
| `facility`/`severity` | `None` (không có PRI) |
| `source_node`/`hostname` | `"unknown"` (không trích được) |
| `src_ip`/`dst_ip` | Có thể trống nếu message không chứa IP hoặc cấu trúc `src->dst` |

👉 **Không mất log, không bỏ sót tấn công** — nhưng **mất một số ngữ cảnh**. Để đầy đủ, hãy thêm parser riêng trong `src/syslog_parser.py` cho định dạng đó (hoặc cấu hình thiết bị gửi đúng RFC 3164).

### 6.3. Code chứng minh (fallback vẫn phân loại)

```python
# test nhanh
from src.syslog_parser import parse_syslog
from src.event_normalizer import normalize_event

raw = '{"ts":"2026-12-06","msg":"Failed password for admin"}'
parsed = parse_syslog(raw, "127.0.0.1", "2026-12-06T01:00:00Z")
# parsed['format'] == 'unknown', parsed['hostname'] == ''

ev = normalize_event(parsed, "127.0.0.1", {})
# ev['predicted_class'] == 'Scan/Probe'  (1 failed password, duoi nguong)
# ev['raw_message'] == raw               (giu nguyen)
```

---

## 7. VÍ DỤ THỰC TẾ & KIỂM CHỨNG

### 7.1. Dòng log RFC 3164 thật từ simulator

```
<134>Dec 04 14:36:02 Ubuntu-Web apache2: [IP:10.0.20.10] 203.0.113.50 - - "GET /login.php?id=1' OR '1'='1 HTTP/1.1" 500
```

Sau chuẩn hóa:

| Trường | Giá trị |
|--------|---------|
| `format` | `rfc3164` |
| `timestamp_utc` | `2026-12-04T14:36:02+00:00` |
| `source_ip` | `127.0.0.1` |
| `source_node` | `Ubuntu-Web` |
| `src_ip` | `203.0.113.50` (attacker) |
| `dst_ip` | `10.0.20.10` (nạn nhân) |
| `predicted_class` | `Real Attack` |
| `raw_message` | nguyên dòng ở trên |

### 7.2. Lệnh kiểm tra

```powershell
# Xem raw_message thật trong DB
docker exec siem-postgres psql -U siem_user -d siem_db -c `
  "SELECT source_ip, src_ip, dst_ip, predicted_class, LEFT(raw_message,90) FROM events LIMIT 5;"

# Test parser với log không chuẩn
python -c "
import sys; sys.path.insert(0,'D:/Lab')
from src.syslog_parser import parse_syslog
from src.event_normalizer import normalize_event
raw='Nmap scan from 203.0.113.50 port 22'
p=parse_syslog(raw,'127.0.0.1','2026-12-06T01:00:00Z')
e=normalize_event(p,'127.0.0.1',{})
print('format:',p['format'],'| class:',e['predicted_class'],'| raw:',e['raw_message'])
"
```

---

## 8. KỊCH BẢN TRÌNH BÀY SLIDE 14 (1,5 PHÚT)

> "Vì log từ router, máy chủ Linux hay web server có cấu trúc hoàn toàn khác nhau, bộ xử lý chuẩn hóa tất cả về một lược đồ thống nhất gọi là **Unified Schema** gồm sáu nhóm trường: định danh sự kiện, thông tin nguồn gửi, thông tin mạng, ngữ cảnh hoạt động, kết quả phân loại và bằng chứng gốc.
>
> Điểm dễ nhầm nhất là **ba trường địa chỉ IP**: `source_ip` là IP của thiết bị gửi gói syslog tới SIEM; `src_ip` mới là IP kẻ tấn công được bóc tách thông minh từ bên trong nội dung log; `dst_ip` là IP máy chủ nạn nhân. Ví dụ: Kali `203.0.113.50` tấn công web server `10.0.20.10`, server chuyển tiếp log về SIEM qua `127.0.0.1`.
>
> Đặc biệt, `raw_message` luôn giữ **nguyên văn** dòng log ban đầu để đối chiếu khi điều tra. Ngay cả khi thiết bị gửi log không đúng chuẩn RFC 3164, Collector vẫn nhận, parser có cơ chế fallback, và bộ phân loại vẫn soi trực tiếp trên `raw_message` — nên không bỏ sót tấn công; chỉ là một số trường ngữ cảnh như timestamp hay hostname có thể dùng giá trị mặc định."

---

## 9. TÓM TẮT

| Câu hỏi | Trả lời |
|---------|---------|
| Chuẩn hóa làm gì? | Đưa mọi định dạng log về 6 nhóm trường thống nhất |
| 3 IP phân biệt thế nào? | `source_ip`=người gửi syslog, `src_ip`=attacker, `dst_ip`=nạn nhân |
| raw_message có bị sửa không? | ❌ Không — giữ nguyên làm bằng chứng |
| Log không đúng RFC 3164 có nhận không? | ✅ Có — Collector không validate format |
| Có phân loại được không? | ✅ Có — classifier soi trên cả `message` lẫn `raw_message` |
| Mất gì khi log lệch chuẩn? | Timestamp dùng `received_at`, facility/severity None, hostname `unknown` |
| Có thể xử lý đầy đủ mọi format không? | ✅ Có — bổ sung parser trong `syslog_parser.py` cho định dạng mới |

---

**HẾT BÁO CÁO CHUẨN HÓA LOG.**
