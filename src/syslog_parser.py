# =============================================================================
# src/syslog_parser.py - Parse Syslog RFC 3164
# Format: <PRI>Dec 03 15:00:00 hostname tag: message
# =============================================================================

import re
from datetime import datetime, timezone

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

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


def parse_pri(pri):
    facility = pri >> 3
    severity = pri & 7
    return facility, severity


def parse_rfc3164_timestamp(ts_str, year=None):
    """Chuyen 'Dec 03 15:00:00' sang ISO UTC."""
    try:
        parts = ts_str.split()
        mon = MONTHS.get(parts[0])
        day = int(parts[1])
        h, m, s = map(int, parts[2].split(":"))
        y = year or datetime.now(timezone.utc).year
        dt = datetime(y, mon, day, h, m, s, tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def parse_syslog(raw_message, source_ip="", received_at=None):
    """
    Tra ve dict:
      facility, severity, timestamp, hostname, tag, message, source_ip
    """
    result = {
        "facility": None,
        "severity": None,
        "timestamp": received_at,
        "hostname": "",
        "tag": "",
        "message": raw_message,
        "source_ip": source_ip,
        "raw_message": raw_message,
        "format": "unknown",
    }

    mpri = PRI_RE.match(raw_message)
    pri = int(mpri.group(1)) if mpri else None
    if pri is not None:
        result["facility"], result["severity"] = parse_pri(pri)

    # RFC 3164
    m = RFC3164_RE.match(raw_message)
    if m:
        ts, hostname, tag, message = m.groups()
        result.update({
            "timestamp": parse_rfc3164_timestamp(ts),
            "hostname": hostname,
            "tag": tag,
            "message": message,
            "format": "rfc3164",
        })
        return result

    # RFC 5424
    m = RFC5424_RE.match(raw_message)
    if m:
        pri2, version, ts, hostname, app, procid, msgid, message = m.groups()
        if pri2:
            result["facility"], result["severity"] = parse_pri(int(pri2))
        result.update({
            "timestamp": ts,
            "hostname": hostname,
            "tag": app,
            "message": message,
            "format": "rfc5424",
        })
        return result

    # Fallback: tim hostname/tag don gian
    if pri is not None and mpri:
        rest = raw_message[mpri.end():].strip()
        parts = rest.split(None, 2)
        if len(parts) >= 2:
            result["hostname"] = parts[1]
            result["tag"] = parts[2].split(":")[0] if ":" in parts[2] else parts[2]
            result["message"] = parts[2].split(":", 1)[1].strip() if ":" in parts[2] else ""
        result["format"] = "fallback"
    return result
