# =============================================================================
# src/threat_intel.py - Tu dong boc tach nguon tan cong tu log & gan nhan
# Khong can them thu cong vao bang devices
# =============================================================================

import re
import json
from datetime import datetime, timezone

# IP private / loopback / documentation - khong phai attacker (tru 10.0.30.x co the la insider)
PRIVATE_PREFIXES = ("127.", "10.0.10.", "10.0.20.", "10.0.30.5", "192.168.", "172.16.")

# Cac pattern tim IP attacker trong message
IP_PATTERNS = [
    re.compile(r"(?i)\bfrom\s+(?:invalid user\s+\S+\s+)?(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)source[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)src[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)attacker[=:\s]+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)scan(?:ning)?\s+from\s+(\d+\.\d+\.\d+\.\d+)"),
    re.compile(r"(?i)DROP.*?(\d+\.\d+\.\d+\.\d+)\s*->"),
    # Apache log: "IP - - [timestamp]"
    re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+-\s+-"),
    # Bat ky IP nao trong message (fallback cuoi)
    re.compile(r"(\d+\.\d+\.\d+\.\d+)"),
]


def is_internal_ip(ip):
    return any(ip.startswith(p) for p in PRIVATE_PREFIXES)


def extract_attacker_ip(message, raw_message="", event_src_ip=""):
    """
    Tra ve IP kẻ tan cong trich tu NOI DUNG log.
    Uu tien IP public / khong phai设备 nội bộ.
    """
    text = f"{message} {raw_message}"
    candidates = []

    for pattern in IP_PATTERNS:
        for m in pattern.finditer(text):
            ip = m.group(1)
            if ip not in candidates:
                candidates.append(ip)

    # Loai bo IP thiet bi noi bo (nan nhan) va IP cua chinh syslog sender
    filtered = [ip for ip in candidates if not is_internal_ip(ip) and ip != event_src_ip]

    if filtered:
        # Ip dau tien thong thuong la attacker (from IP, Apache client IP)
        return filtered[0]

    # Fallback: neu trong message co IP noi bo ma khong phai IP thiet bi hien tai
    # (vd insider attack tu 10.0.30.101)
    for ip in candidates:
        if ip != event_src_ip and not ip.startswith("10.0.10.") and not ip.startswith("10.0.20."):
            return ip

    return ""


def upsert_threat(event, attacker_ip=None):
    """
    Tu dong cap nhat bang threat_intel tu event da phan loai.
    Tra ve dict threat record hoac None neu khong phai attack.
    """
    from src.db_realtime import get_cursor

    cls = event.get("predicted_class", "Normal")
    if cls == "Normal":
        return None

    ip = attacker_ip or event.get("attacker_ip") or ""
    if not ip:
        return None

    technique = (event.get("metadata") or {}).get("technique") or ""
    if not technique:
        reason = event.get("reason", "")
        m = re.search(r"(T\d{4})", reason)
        technique = m.group(1) if m else ""

    now = datetime.now(timezone.utc)
    try:
        with get_cursor(commit=True) as cur:
            cur.execute("SELECT id, attack_count, classes, techniques, source_nodes FROM threat_intel WHERE ip = %s", (ip,))
            row = cur.fetchone()
            severity = int(event.get("severity") or 0)

            if row:
                classes = list(row["classes"] or [])
                techniques = list(row["techniques"] or [])
                nodes = list(row["source_nodes"] or [])
                if cls not in classes: classes.append(cls)
                if technique and technique not in techniques: techniques.append(technique)
                node = event.get("source_node") or ""
                if node and node not in nodes: nodes.append(node)

                cur.execute(
                    """
                    UPDATE threat_intel SET
                        attack_count = attack_count + 1,
                        last_seen = %s,
                        classes = %s,
                        techniques = %s,
                        source_nodes = %s,
                        max_severity = GREATEST(max_severity, %s),
                        last_reason = %s,
                        last_raw_message = %s,
                        updated_at = %s
                    WHERE ip = %s RETURNING *
                    """,
                    (now, json.dumps(classes), json.dumps(techniques), json.dumps(nodes),
                     severity, event.get("reason", ""), (event.get("raw_message") or "")[:1000], now, ip),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO threat_intel
                    (ip, first_seen, last_seen, attack_count, classes, techniques,
                     source_nodes, max_severity, last_reason, last_raw_message, status)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *
                    """,
                    (ip, now, now, 1, json.dumps([cls]), json.dumps([technique] if technique else []),
                     json.dumps([event.get("source_node") or ""]), severity,
                     event.get("reason", ""), (event.get("raw_message") or "")[:1000], "active"),
                )
            return dict(cur.fetchone())
    except Exception as e:
        print(f"[ThreatIntel] Loi: {e}")
        return None
