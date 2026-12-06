# =============================================================================
# src/api/main_realtime.py - SIEM Dashboard API (realtime pipeline)
# Chay: uvicorn src.api.main_realtime:app --port 8000
# =============================================================================

import os
import json
import hashlib
from datetime import datetime, timedelta
from typing import Optional, List

from fastapi import FastAPI, Depends, HTTPException, status, Query
from fastapi.security import OAuth2PasswordBearer
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

from src.api.auth import create_access_token, decode_access_token
from src.db_realtime import get_cursor, is_connected

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(PROJECT_DIR, ".env"))
FRONTEND_DIR = os.path.join(PROJECT_DIR, "frontend")
PROCESSOR_STATS = os.path.join(PROJECT_DIR, "data", "processed", "processor_stats.json")
COLLECTOR_STATS = os.path.join(PROJECT_DIR, "data", "processed", "collector_stats.json")

app = FastAPI(title="SIEM Realtime API", version="4.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

oauth2 = OAuth2PasswordBearer(tokenUrl="auth/token")


# -----------------------------------------------------------------------------
# Auth
# -----------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


def get_current_user(token: str = Depends(oauth2)):
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Khong hop le")
    return {"username": payload.get("sub"), "role": payload.get("role", "viewer"),
            "org_id": payload.get("org_id", 1), "user_id": 1}


@app.post("/auth/token")
def login(req: LoginRequest):
    admin = os.getenv("ADMIN_USERNAME", "admin")
    passwd = os.getenv("ADMIN_PASSWORD", "admin123")
    if req.username != admin or req.password != passwd:
        raise HTTPException(status_code=401, detail="Sai thong tin dang nhap")
    token = create_access_token(
        data={"sub": admin, "role": "admin", "org_id": 1},
        expires_delta=timedelta(minutes=int(os.getenv("API_TOKEN_EXPIRE_MINUTES", "120"))),
    )
    return {"access_token": token, "token_type": "bearer"}


@app.get("/auth/me")
def me(user=Depends(get_current_user)):
    return {"id": 1, "username": user["username"], "email": "admin@siem.local",
            "role": user["role"], "org_id": 1, "org_name": "SIEM Demo", "is_active": True}


@app.get("/organizations/{org_id}")
def get_org(org_id: int, user=Depends(get_current_user)):
    return {"id": org_id, "name": "SIEM Demo", "slug": "demo",
            "plan": "starter", "status": "active"}


@app.get("/health")
def health():
    return {"status": "ok", "service": "siem-realtime-api", "version": "4.0.0",
            "database_connected": is_connected()}


def _load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


# -----------------------------------------------------------------------------
# Pipeline status
# -----------------------------------------------------------------------------
@app.get("/pipeline/status")
def pipeline_status():
    c = _load_json(COLLECTOR_STATS)
    p = _load_json(PROCESSOR_STATS)
    return {
        "collector_running": c.get("running", False),
        "collector_host": c.get("collector_host", os.getenv("COLLECTOR_HOST", "0.0.0.0")),
        "collector_port": c.get("collector_port", int(os.getenv("COLLECTOR_PORT", "1514"))),
        "kafka_connected": p.get("kafka_connected", False),
        "kafka_topic": p.get("kafka_topic", os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")),
        "processor_running": p.get("running", False),
        "database_connected": is_connected(),
        "last_event_at": p.get("last_event_at"),
        "received_count": c.get("received_count", 0),
        "processed_count": p.get("processed_count", 0),
        "failed_count": c.get("failed_count", 0) + p.get("failed_count", 0),
    }


# -----------------------------------------------------------------------------
# Events
# -----------------------------------------------------------------------------
@app.get("/events")
def list_events(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    predicted_class: Optional[str] = None,
    source_node: Optional[str] = None,
    source_ip: Optional[str] = None,
    hours: Optional[int] = Query(None, ge=1, le=720),
    user=Depends(get_current_user),
):
    if not is_connected():
        return []
    where, params = [], []
    if predicted_class:
        where.append("predicted_class = %s"); params.append(predicted_class)
    if source_node:
        where.append("source_node = %s"); params.append(source_node)
    if source_ip:
        where.append("source_ip = %s"); params.append(source_ip)
    if hours:
        where.append("timestamp_utc >= NOW() - (%s || ' hours')::interval")
        params.append(str(hours))
    sql = "SELECT * FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY timestamp_utc DESC LIMIT %s OFFSET %s"
    params.extend([limit, offset])
    try:
        with get_cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []


@app.get("/events/stats")
def events_stats(user=Depends(get_current_user)):
    if not is_connected():
        return {"total_events": 0, "normal_count": 0, "scan_probe_count": 0,
                "real_attack_count": 0, "top_source_nodes": [], "top_source_ips": [],
                "last_event_at": None}
    try:
        with get_cursor() as cur:
            cur.execute("SELECT COUNT(*) c FROM events")
            total = cur.fetchone()["c"]
            cur.execute("SELECT predicted_class, COUNT(*) c FROM events GROUP BY predicted_class")
            counts = {r["predicted_class"]: r["c"] for r in cur.fetchall()}
            cur.execute("SELECT source_node, COUNT(*) c FROM events WHERE source_node IS NOT NULL "
                        "GROUP BY source_node ORDER BY c DESC LIMIT 10")
            nodes = [{"name": r["source_node"], "count": r["c"]} for r in cur.fetchall()]
            cur.execute("SELECT source_ip, COUNT(*) c FROM events WHERE source_ip IS NOT NULL "
                        "GROUP BY source_ip ORDER BY c DESC LIMIT 10")
            ips = [{"ip": r["source_ip"], "count": r["c"]} for r in cur.fetchall()]
            cur.execute("SELECT MAX(timestamp_utc) t FROM events")
            last = cur.fetchone()["t"]
        return {
            "total_events": total,
            "normal_count": counts.get("Normal", 0),
            "scan_probe_count": counts.get("Scan/Probe", 0),
            "real_attack_count": counts.get("Real Attack", 0),
            "top_source_nodes": nodes,
            "top_source_ips": ips,
            "last_event_at": str(last) if last else None,
        }
    except Exception:
        return {"total_events": 0, "normal_count": 0, "scan_probe_count": 0,
                "real_attack_count": 0, "top_source_nodes": [], "top_source_ips": [],
                "last_event_at": None}


@app.get("/events/{event_id}")
def get_event(event_id: str, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor() as cur:
        cur.execute("SELECT * FROM events WHERE event_id = %s OR id::text = %s", (event_id, event_id))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Khong tim thay")
        return dict(row)


# -----------------------------------------------------------------------------
# Devices
# -----------------------------------------------------------------------------
@app.get("/devices")
def list_devices(user=Depends(get_current_user)):
    if not is_connected():
        return []
    with get_cursor() as cur:
        cur.execute("SELECT * FROM devices ORDER BY id")
        return [dict(r) for r in cur.fetchall()]


@app.post("/devices", status_code=201)
def create_device(device: dict, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO devices (name, device_type, ip_address, syslog_port, syslog_protocol, "
            "source_node, hostname) VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *",
            (device.get("name"), device.get("device_type"), device.get("ip_address"),
             int(device.get("syslog_port", 1514)), device.get("syslog_protocol", "UDP"),
             device.get("source_node"), device.get("hostname")),
        )
        return dict(cur.fetchone())


@app.put("/devices/{device_id}")
def update_device(device_id: int, device: dict, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        fields, vals = [], []
        for k in ("name", "device_type", "ip_address", "syslog_port", "syslog_protocol",
                  "source_node", "hostname", "status"):
            if k in device:
                fields.append(f"{k} = %s"); vals.append(device[k])
        fields.append("updated_at = NOW()")
        vals.append(device_id)
        cur.execute(f"UPDATE devices SET {', '.join(fields)} WHERE id = %s RETURNING *", vals)
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Khong tim thay")
        return dict(row)


@app.delete("/devices/{device_id}")
def delete_device(device_id: int, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        cur.execute("DELETE FROM devices WHERE id = %s RETURNING id", (device_id,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Khong tim thay")
    return {"message": "Da xoa"}


@app.get("/devices/stats")
def device_stats(user=Depends(get_current_user)):
    if not is_connected():
        return {"total_devices": 0, "online_devices": 0, "offline_devices": 0,
                "warning_devices": 0, "total_events": 0, "total_alerts": 0}
    with get_cursor() as cur:
        cur.execute("SELECT status, COUNT(*) c FROM devices GROUP BY status")
        by_status = {r["status"]: r["c"] for r in cur.fetchall()}
        cur.execute("SELECT SUM(total_events) te, SUM(alert_events) ae FROM devices")
        r = cur.fetchone()
    return {
        "total_devices": sum(by_status.values()),
        "online_devices": by_status.get("online", 0),
        "offline_devices": by_status.get("offline", 0),
        "warning_devices": by_status.get("warning", 0),
        "total_events": r["te"] or 0,
        "total_alerts": r["ae"] or 0,
    }


# -----------------------------------------------------------------------------
# Rules (chuan chung + nguoi dung) - luu trong PostgreSQL
# -----------------------------------------------------------------------------
DEFAULT_STANDARD_RULES = [
    {"rule_name": "SQL Injection - UNION SELECT", "rule_type": "pattern",
     "pattern": "(?i)(union\\s+select|union\\s+all\\s+select)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.99,
     "description": "Phat hien SQL Injection qua UNION SELECT"},
    {"rule_name": "SQL Injection - OR 1=1", "rule_type": "pattern",
     "pattern": "(?i)(or\\s+1\\s*=\\s*1)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.98,
     "description": "Phat hien SQL Injection OR 1=1"},
    {"rule_name": "Local File Inclusion", "rule_type": "pattern",
     "pattern": "(?i)(\\.\\./|/etc/passwd|boot\\.ini)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.97,
     "description": "Phat hien LFI"},
    {"rule_name": "Cross-Site Scripting", "rule_type": "pattern",
     "pattern": "(?i)(<script|javascript:|onerror=|alert\\()", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.96,
     "description": "Phat hien XSS"},
    {"rule_name": "Windows Failed Login", "rule_type": "eventid",
     "pattern": "4625", "technique": "T1110",
     "predicted_class": "Scan/Probe", "confidence": 0.70,
     "description": "Windows EventID 4625"},
    {"rule_name": "Nmap Port Scan", "rule_type": "pattern",
     "pattern": "(?i)(nmap|port.scan)", "technique": "T1595",
     "predicted_class": "Scan/Probe", "confidence": 0.95,
     "description": "Nmap / port scan"},
    {"rule_name": "SSH Failed Password", "rule_type": "pattern",
     "pattern": "(?i)(failed password|invalid user)", "technique": "T1110",
     "predicted_class": "Scan/Probe", "confidence": 0.60,
     "description": "SSH login that bai don lan"},
    # --- Bo sung them de phu thuc te doanh nghiep ---
    {"rule_name": "Hydra Brute Force Tool", "rule_type": "pattern",
     "pattern": "(?i)(hydra|hydra v\\d)", "technique": "T1110",
     "predicted_class": "Real Attack", "confidence": 0.98,
     "description": "Phat hien cong cu Hydra"},
    {"rule_name": "sqlmap Automated Injection", "rule_type": "pattern",
     "pattern": "(?i)(sqlmap/|sqlmap -u)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.99,
     "description": "Phat hien cong cu sqlmap"},
    {"rule_name": "PowerShell EncodedCommand", "rule_type": "pattern",
     "pattern": "(?i)powershell.*(-enc|encodedcommand)", "technique": "T1059.001",
     "predicted_class": "Real Attack", "confidence": 0.97,
     "description": "Phat hien PowerShell ma hoa (laun ch thanh lenh)"},
    {"rule_name": "Directory Traversal URL-encoded", "rule_type": "pattern",
     "pattern": "(?i)(%2e%2e%2f|\\.\\.%2f|%252e%252e)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.96,
     "description": "LFI duoc ma hoa URL"},
    {"rule_name": "XSS Encoded Payload", "rule_type": "pattern",
     "pattern": "(?i)(%3cscript|%3c%73cript|javascript:|onerror=)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.95,
     "description": "XSS payload da ma hoa"},
    {"rule_name": "Windows RDP Brute Force (4625 port 3389)", "rule_type": "eventid",
     "pattern": "4625.*3389", "technique": "T1110",
     "predicted_class": "Real Attack", "confidence": 0.90,
     "description": "EventID 4625 tren RDP"},
    {"rule_name": "Nmap SYN Scan", "rule_type": "pattern",
     "pattern": "(?i)(syn scan|syn flood|nmap -ss)", "technique": "T1595",
     "predicted_class": "Scan/Probe", "confidence": 0.94,
     "description": "SYN scan / half-open scan"},
    {"rule_name": "IDS Probe Alert", "rule_type": "pattern",
     "pattern": "(?i)(IDS_PROBE|probe detected)", "technique": "T1046",
     "predicted_class": "Scan/Probe", "confidence": 0.93,
     "description": "IDS phat hien probe"},
    {"rule_name": "SQL Error Based Injection", "rule_type": "pattern",
     "pattern": "(?i)(union.*select|or\\s+['\"]?1['\"]?\\s*=\\s*['\"]?1)", "technique": "T1190",
     "predicted_class": "Real Attack", "confidence": 0.97,
     "description": "SQL injection error-based"},
]


def ensure_standard_rules():
    """Tu dong nap luat chuan (them luat moi neu chua co, ke ca bang da co luat cu)."""
    try:
        with get_cursor(commit=True) as cur:
            for r in DEFAULT_STANDARD_RULES:
                cur.execute("SELECT id FROM standard_rules WHERE rule_name = %s", (r["rule_name"],))
                if cur.fetchone():
                    continue  # luat da co -> khong them lai
                cur.execute(
                        "INSERT INTO standard_rules (rule_name,rule_type,pattern,technique,"
                        "predicted_class,confidence,description) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (r["rule_name"], r["rule_type"], r["pattern"], r["technique"],
                         r["predicted_class"], r["confidence"], r["description"]))
    except Exception:
        pass


@app.get("/standard-rules")
def list_standard_rules(user=Depends(get_current_user)):
    if not is_connected():
        return []
    ensure_standard_rules()
    with get_cursor() as cur:
        cur.execute("SELECT * FROM standard_rules WHERE is_active=TRUE ORDER BY id")
        return [dict(r) for r in cur.fetchall()]


@app.get("/user-rules")
def list_user_rules(user=Depends(get_current_user)):
    if not is_connected():
        return []
    with get_cursor() as cur:
        cur.execute("SELECT * FROM user_detection_rules ORDER BY id DESC")
        return [dict(r) for r in cur.fetchall()]


@app.post("/user-rules", status_code=201)
def create_user_rule(rule: dict, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO user_detection_rules (org_id,rule_name,rule_type,pattern,"
            "threshold_value,window_sec,technique,predicted_class,confidence,description,created_by) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *",
            (1, rule.get("rule_name"), rule.get("rule_type", "pattern"), rule.get("pattern"),
             rule.get("threshold_value"), rule.get("window_sec", 15), rule.get("technique"),
             rule.get("predicted_class", "Normal"), rule.get("confidence", 0.85),
             rule.get("description"), 1))
        return dict(cur.fetchone())


@app.put("/user-rules/{rule_id}")
def update_user_rule(rule_id: int, rule: dict, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        fields, vals = [], []
        for k in ("rule_name", "rule_type", "pattern", "threshold_value", "window_sec",
                  "technique", "predicted_class", "confidence", "description", "is_active"):
            if k in rule:
                fields.append(f"{k} = %s"); vals.append(rule[k])
        if not fields:
            raise HTTPException(status_code=400, detail="Khong co truong de cap nhat")
        vals.append(rule_id)
        cur.execute(f"UPDATE user_detection_rules SET {', '.join(fields)} WHERE id = %s RETURNING *", vals)
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Khong tim thay")
        return dict(row)


@app.delete("/user-rules/{rule_id}")
def delete_user_rule(rule_id: int, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    with get_cursor(commit=True) as cur:
        cur.execute("DELETE FROM user_detection_rules WHERE id = %s RETURNING id", (rule_id,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Khong tim thay")
    return {"message": "Da xoa luat"}


# -----------------------------------------------------------------------------
# Settings collector
# -----------------------------------------------------------------------------
@app.get("/settings/collector")
def get_collector(user=Depends(get_current_user)):
    return {"collector_host": os.getenv("COLLECTOR_HOST", "0.0.0.0"),
            "collector_port": int(os.getenv("COLLECTOR_PORT", "1514")),
            "kafka_topic": os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")}


@app.post("/settings/collector")
def save_collector(config: dict, user=Depends(get_current_user)):
    host = str(config.get("collector_host", "0.0.0.0")).strip()
    port = int(config.get("collector_port", 1514))
    if port < 1 or port > 65535:
        raise HTTPException(status_code=400, detail="Port khong hop le")
    env_path = os.path.join(PROJECT_DIR, ".env")
    lines = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

    def set_k(lines, key, value):
        for i, l in enumerate(lines):
            if l.strip().startswith(f"{key}="):
                lines[i] = f"{key}={value}\n"; return lines
        lines.append(f"{key}={value}\n"); return lines

    lines = set_k(lines, "COLLECTOR_HOST", host)
    lines = set_k(lines, "COLLECTOR_PORT", str(port))
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.environ["COLLECTOR_HOST"] = host
    os.environ["COLLECTOR_PORT"] = str(port)
    return {"message": f"Da luu {host}:{port}", "collector_host": host,
            "collector_port": port, "note": "Can restart collector"}


# -----------------------------------------------------------------------------
# Threat Intel - nguon tan cong tu dong nhan dang
# -----------------------------------------------------------------------------
@app.get("/threat-intel")
def list_threats(limit: int = Query(100, ge=1, le=1000), user=Depends(get_current_user)):
    if not is_connected():
        return []
    with get_cursor() as cur:
        cur.execute("SELECT * FROM threat_intel ORDER BY last_seen DESC LIMIT %s", (limit,))
        return [dict(r) for r in cur.fetchall()]


@app.get("/threat-intel/stats")
def threat_stats(user=Depends(get_current_user)):
    if not is_connected():
        return {"total_threats": 0, "active_threats": 0, "total_attacks": 0, "top_threats": []}
    with get_cursor() as cur:
        cur.execute("SELECT COUNT(*) c, SUM(attack_count) a, "
                    "SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) ac FROM threat_intel")
        r = cur.fetchone()
        cur.execute("SELECT ip, attack_count, classes, techniques, last_seen, status "
                    "FROM threat_intel ORDER BY attack_count DESC LIMIT 10")
        top = [dict(x) for x in cur.fetchall()]
    return {
        "total_threats": r["c"] or 0,
        "active_threats": r["ac"] or 0,
        "total_attacks": r["a"] or 0,
        "top_threats": top,
    }


@app.put("/threat-intel/{threat_id}/status")
def update_threat_status(threat_id: int, payload: dict, user=Depends(get_current_user)):
    if not is_connected():
        raise HTTPException(status_code=503, detail="DB khong san sang")
    status_value = payload.get("status", "blocked")
    with get_cursor(commit=True) as cur:
        cur.execute("UPDATE threat_intel SET status=%s, updated_at=NOW() WHERE id=%s RETURNING *",
                    (status_value, threat_id))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Khong tim thay")
        return dict(row)


# -----------------------------------------------------------------------------
# Settings Discord (thay the Gmail)
# -----------------------------------------------------------------------------
@app.get("/settings/discord")
def get_discord(user=Depends(get_current_user)):
    return {
        "webhook_url": os.getenv("DISCORD_WEBHOOK_URL", ""),
        "enabled": os.getenv("ENABLE_DISCORD_ALERT", "False") == "True",
    }


@app.post("/settings/discord")
def save_discord(config: dict, user=Depends(get_current_user)):
    url = str(config.get("webhook_url", "")).strip()
    enabled = bool(config.get("enabled", False))
    if url and not url.startswith("https://discord.com/api/webhooks/"):
        raise HTTPException(status_code=400, detail="Webhook URL khong hop le")

    env_path = os.path.join(PROJECT_DIR, ".env")
    lines = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

    def set_k(lines, key, value):
        for i, l in enumerate(lines):
            if l.strip().startswith(f"{key}="):
                lines[i] = f"{key}={value}\n"; return lines
        lines.append(f"{key}={value}\n"); return lines

    lines = set_k(lines, "DISCORD_WEBHOOK_URL", url)
    lines = set_k(lines, "ENABLE_DISCORD_ALERT", "True" if enabled else "False")
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.environ["DISCORD_WEBHOOK_URL"] = url
    os.environ["ENABLE_DISCORD_ALERT"] = "True" if enabled else "False"
    return {"message": "Da luu cau hinh Discord", "webhook_url": url, "enabled": enabled}


@app.post("/settings/discord/test")
def test_discord(user=Depends(get_current_user)):
    from src.discord_notifier import test_webhook
    ok = test_webhook()
    return {"ok": ok, "message": "Da gui tin nhắn test" if ok else "Gui that bai - kiem tra webhook URL"}


# -----------------------------------------------------------------------------
# Static frontend (same-origin)
# -----------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"), media_type="text/html")


@app.get("/style.css", include_in_schema=False)
def css():
    return FileResponse(os.path.join(FRONTEND_DIR, "style.css"), media_type="text/css")


@app.get("/app.js", include_in_schema=False)
def js():
    return FileResponse(os.path.join(FRONTEND_DIR, "app.js"), media_type="application/javascript")
