# =============================================================================
# src/event_normalizer.py - Chuan hoa Unified Schema + Phan loai su kien
# =============================================================================

import os
import re
import json
import uuid
from datetime import datetime, timezone

# -----------------------------------------------------------------------------
# Patterns phan loai
# -----------------------------------------------------------------------------
NORMAL_PATTERNS = [
    (re.compile(r"(?i)dhcp.*lease"), "DHCP lease", 0.95),
    (re.compile(r'(?i)HTTP/1\.[01]"\s+200.*health'), "HTTP 200 /health", 0.95),
    (re.compile(r"(?i)windows.*event.?id[:\s]+4624"), "Windows EventID 4624 logon success", 0.95),
    (re.compile(r"(?i)windows.*event.?id[:\s]+4634"), "Windows EventID 4634 logoff", 0.95),
]

SCAN_PATTERNS = [
    (re.compile(r"(?i)nmap"), "Nmap scan detected", 0.95),
    (re.compile(r"(?i)syn\s*scan|SYN flood"), "SYN scan detected", 0.94),
    (re.compile(r"(?i)port\s*scan"), "Port scan detected", 0.94),
    (re.compile(r"(?i)IDS_PROBE"), "IDS probe detected", 0.93),
    (re.compile(r"(?i)T1595|T1046"), "MITRE T1595/T1046 reconnaissance", 0.95),
    (re.compile(r"\[SIEM-AUDIT-TEST\]"), "Audit validation log (SIEM-AUDIT-TEST)", 0.90),
]

ATTACK_PATTERNS = [
    (re.compile(r"(?i)failed password"), "Failed password (brute force)", 0.92),
    (re.compile(r"(?i)hydra"), "Hydra brute force tool", 0.98),
    (re.compile(r"(?i)sqlmap"), "sqlmap automated injection", 0.99),
    (re.compile(r"(?i)union\s+select"), "SQL Injection UNION SELECT (T1190)", 0.99),
    (re.compile(r"(?i)or\s+1\s*=\s*1"), "SQL Injection OR 1=1 (T1190)", 0.98),
    (re.compile(r"\.\./\.\./\.\./\.\./etc/passwd|/etc/passwd"), "LFI /etc/passwd (T1190)", 0.97),
    (re.compile(r"<script|%3cscript%3e|javascript:|onerror="), "XSS payload (T1190)", 0.96),
    (re.compile(r"(?i)powershell.*encodedcommand|powershell.*-enc"), "PowerShell EncodedCommand", 0.97),
    (re.compile(r"(?i)T1110|T1190"), "MITRE T1110/T1190 attack technique", 0.95),
]

# Sliding window cho SSH brute force
SSH_FAIL_HISTORY = {}


def classify(message, raw_message="", src_ip=""):
    """
    Tra ve (predicted_class, confidence, reason).
    Uu tien: Real Attack > Scan/Probe > Normal.
    """
    text = f"{message} {raw_message}"

    # Audit test truoc
    if "[SIEM-AUDIT-TEST]" in raw_message:
        return "Scan/Probe", 0.90, "Audit validation log [SIEM-AUDIT-TEST]"

    for p, reason, conf in ATTACK_PATTERNS:
        if p.search(text):
            # Failed password can duoc can bang sliding window
            if "failed password" in reason.lower():
                import time
                now = time.time()
                q = SSH_FAIL_HISTORY.setdefault(src_ip, [])
                q.append(now)
                q2 = [t for t in q if now - t <= 15]
                SSH_FAIL_HISTORY[src_ip] = q2
                if len(q2) >= 2:
                    return "Real Attack", 0.96, f"SSH Brute Force ({len(q2)} fails/15s, T1110)"
                return "Scan/Probe", 0.60, "Single SSH failed password (below threshold)"
            return "Real Attack", conf, reason

    for p, reason, conf in SCAN_PATTERNS:
        if p.search(text):
            return "Scan/Probe", conf, reason

    for p, reason, conf in NORMAL_PATTERNS:
        if p.search(text):
            return "Normal", conf, reason

    return "Normal", 0.85, "Baseline normal traffic"


def extract_flow_fields(message):
    """Trich xuat src/dst ip, port, action, status, uri tu message."""
    out = {"src_ip": "", "src_port": "", "dst_ip": "", "dst_port": "",
           "action": "", "status": "", "uri": ""}

    # ⭐ IP thiet bi (NAN NHAN) do simulator gan: [IP:10.0.10.1]
    # Day la DICH cua luong tan cong -> luu vao dst_ip, KHONG phai src_ip
    m = re.search(r"\[IP:(\d+\.\d+\.\d+\.\d+)\]", message)
    if m:
        out["dst_ip"] = m.group(1)

    # src:port -> dst:port
    m = re.search(r"(\d+\.\d+\.\d+\.\d+):(\d+)\s*->\s*(\d+\.\d+\.\d+\.\d+):(\d+)", message)
    if m:
        out.update({"src_ip": m.group(1), "src_port": m.group(2),
                    "dst_ip": m.group(3), "dst_port": m.group(4)})

    # IP don le
    if not out["src_ip"]:
        m = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+)", message)
        if m:
            out["src_ip"] = m.group(1)

    # HTTP request
    m = re.search(r'"(\S+)\s+(\S+)\s+HTTP/1\.[01]"\s+(\d{3})', message)
    if m:
        out.update({"action": m.group(1), "uri": m.group(2), "status": m.group(3)})
        out["src_ip"] = out["src_ip"] or ""

    # EventID
    m = re.search(r"(?i)event.?id[:\s]+(\d+)", message)
    if m:
        out["status"] = f"EventID_{m.group(1)}"

    return out


def normalize_event(parsed, source_ip, metadata=None):
    """Chuan hoa ve Unified Schema va gan nhan."""
    message = parsed.get("message", "")
    raw = parsed.get("raw_message", "")
    flow = extract_flow_fields(message)

    predicted, confidence, reason = classify(message, raw, flow["src_ip"] or source_ip)

    # ⭐ Tu dong boc tach IP nguon tan cong tu noi dung log
    from src.threat_intel import extract_attacker_ip
    attacker_ip = extract_attacker_ip(message, raw, source_ip)

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp_utc": parsed.get("timestamp") or (metadata or {}).get("received_at"),
        "source_ip": source_ip,
        "source_node": parsed.get("hostname") or "unknown",
        "hostname": parsed.get("hostname") or "",
        "log_type": parsed.get("tag") or parsed.get("format") or "syslog",
        "facility": parsed.get("facility"),
        "severity": parsed.get("severity"),
        # src_ip = IP nguon tan cong (attacker), dst_ip = IP thiet bi/nan nhan
        "src_ip": attacker_ip or flow["src_ip"],
        "src_port": flow["src_port"],
        "dst_ip": flow["dst_ip"],
        "dst_port": flow["dst_port"],
        "action": flow["action"],
        "status": flow["status"],
        "uri": flow["uri"],
        "predicted_class": predicted,
        "confidence": confidence,
        "reason": reason,
        "attacker_ip": attacker_ip,
        "raw_message": raw,  # KHONG duoc mat raw goc
        "metadata": {**(metadata or {}), "attacker_ip": attacker_ip},
    }
    return event
