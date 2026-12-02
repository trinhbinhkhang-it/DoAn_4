# =============================================================================
# src/api/demo_store.py - Lưu trữ đơn giản bằng JSON (không cần PostgreSQL)
# Dùng cho chế độ Demo - chạy ngay không cần cài DB
# =============================================================================

import os
import json
import hashlib
from datetime import datetime

STORE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo_store.json")

DEFAULT_USERS = [
    {
        "id": 1,
        "username": "admin",
        "password_hash": hashlib.sha256("admin123".encode()).hexdigest(),
        "role": "admin",
        "org_id": 1,
        "org_name": "SIEM Demo",
        "email": "admin@siem.local",
        "is_active": True,
    }
]


DEFAULT_STANDARD_RULES = [
    {"id": 1, "rule_name": "SQL Injection - UNION SELECT", "rule_type": "pattern",
     "pattern": "(?i)(union\\s+select|union\\s+all\\s+select)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.99, "description": "Phát hiện SQL Injection", "is_active": True},
    {"id": 2, "rule_name": "Local File Inclusion", "rule_type": "pattern",
     "pattern": "(?i)(\\.\\./|/etc/passwd|boot\\.ini)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.97, "description": "Phát hiện LFI", "is_active": True},
    {"id": 3, "rule_name": "Cross-Site Scripting", "rule_type": "pattern",
     "pattern": "(?i)(<script>|javascript:|onerror=|alert\\()", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.96, "description": "Phát hiện XSS", "is_active": True},
    {"id": 4, "rule_name": "Windows Failed Login", "rule_type": "eventid",
     "pattern": "4625", "technique": "T1110", "predicted_class": "Scan/Probe",
     "confidence": 0.70, "description": "EventID 4625", "is_active": True},
    {"id": 5, "rule_name": "Nmap Port Scan", "rule_type": "pattern",
     "pattern": "(?i)(nmap|scanning)", "technique": "T1595", "predicted_class": "Scan/Probe",
     "confidence": 0.95, "description": "Nmap scan", "is_active": True},
]

DEFAULT_DEVICES = [
    {"id": 1, "name": "MikroTik CHR Router", "device_type": "router",
     "ip_address": "10.0.10.1", "syslog_port": 514, "syslog_protocol": "UDP",
     "status": "online", "total_events": 0, "alert_events": 0, "last_heartbeat": None},
]


def load_store():
    if not os.path.exists(STORE_PATH):
        save_store({
            "users": DEFAULT_USERS,
            "standard_rules": DEFAULT_STANDARD_RULES,
            "devices": DEFAULT_DEVICES,
            "events": [],
            "user_rules": [],
        })
    with open(STORE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_store(data):
    with open(STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def verify_user(username, password):
    store = load_store()
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    for u in store.get("users", []):
        if u["username"] == username and u["password_hash"] == password_hash and u.get("is_active", True):
            return u
    return None


def get_user_by_id(user_id):
    store = load_store()
    for u in store.get("users", []):
        if u["id"] == user_id:
            return u
    return None


def get_all_events():
    store = load_store()
    return store.get("events", [])


def add_event(event):
    store = load_store()
    events = store.setdefault("events", [])
    event["id"] = len(events) + 1
    event["created_at"] = datetime.utcnow().isoformat()
    events.insert(0, event)
    save_store(store)
    return event


def get_events_by_class(pred_class=None, limit=100):
    events = get_all_events()
    if pred_class:
        events = [e for e in events if e.get("predicted_class") == pred_class]
    return events[:limit]
