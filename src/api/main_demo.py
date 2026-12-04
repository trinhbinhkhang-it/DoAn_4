# =============================================================================
# src/api/main_demo.py - API demo KHÔNG CẦN POSTGRESQL
# Chạy: uvicorn src.api.main_demo:app --host 0.0.0.0 --port 8000
# Truy cập giao diện: http://localhost:8000/
# =============================================================================

import os
import hashlib
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

from src.api import demo_store
from src.api.auth import create_access_token, decode_access_token

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
load_dotenv(os.path.join(PROJECT_DIR, ".env"))  # ⭐ Doc cau hinh da luu
FRONTEND_DIR = os.path.join(PROJECT_DIR, "frontend")

app = FastAPI(title="SIEM Lab API (Demo Mode)", version="3.0.0-demo")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")


# -----------------------------------------------------------------------------
# Models
# -----------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class EventCreate(BaseModel):
    timestamp_utc: Optional[str] = None
    source_node: Optional[str] = None
    log_type: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[str] = None
    predicted_class: Optional[str] = "Normal"
    confidence: Optional[float] = 0.85
    reason: Optional[str] = None
    raw_message: Optional[str] = None


# -----------------------------------------------------------------------------
# Auth
# -----------------------------------------------------------------------------
def get_current_user(token: str = Depends(oauth2_scheme)):
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")
    return {
        "username": payload.get("sub"),
        "role": payload.get("role", "viewer"),
        "org_id": payload.get("org_id", 1),
        "user_id": 1,
    }


@app.post("/auth/token")
def login(req: LoginRequest):
    user = demo_store.verify_user(req.username, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Sai tên đăng nhập hoặc mật khẩu")
    token = create_access_token(
        data={"sub": user["username"], "role": user["role"], "org_id": user["org_id"]},
        expires_delta=timedelta(hours=2),
    )
    return {"access_token": token, "token_type": "bearer"}


@app.get("/auth/me")
def get_me(user=Depends(get_current_user)):
    return {
        "id": 1,
        "username": user["username"],
        "email": f"{user['username']}@siem.local",
        "role": user["role"],
        "org_id": user["org_id"],
        "org_name": "SIEM Demo",
        "is_active": True,
    }


@app.get("/health")
def health():
    return {"status": "ok", "service": "siem-api-demo", "version": "3.0.0-demo"}


# -----------------------------------------------------------------------------
# Events
# -----------------------------------------------------------------------------
@app.get("/events")
def list_events(limit: int = 100, predicted_class: Optional[str] = None, user=Depends(get_current_user)):
    return demo_store.get_events_by_class(predicted_class, limit)


@app.post("/events", status_code=201)
def create_event(event: EventCreate, user=Depends(get_current_user)):
    data = event.dict()
    data["timestamp_utc"] = data["timestamp_utc"] or datetime.utcnow().isoformat()
    return demo_store.add_event(data)


@app.get("/stats/{org_id}")
def get_stats(org_id: int, user=Depends(get_current_user)):
    events = demo_store.get_all_events()
    total = len(events)
    normal = sum(1 for e in events if e.get("predicted_class") == "Normal")
    scan = sum(1 for e in events if e.get("predicted_class") == "Scan/Probe")
    attack = sum(1 for e in events if e.get("predicted_class") == "Real Attack")
    ips = {}
    for e in events:
        ip = e.get("src_ip") or "unknown"
        ips[ip] = ips.get(ip, 0) + 1
    top_ips = [{"ip": k, "count": v} for k, v in sorted(ips.items(), key=lambda x: -x[1])[:10]]
    return {
        "total_events": total,
        "normal_count": normal,
        "scan_probe_count": scan,
        "real_attack_count": attack,
        "top_source_ips": top_ips,
        "events_by_hour": [],
    }


# -----------------------------------------------------------------------------
# Organizations (demo)
# -----------------------------------------------------------------------------
@app.get("/organizations/{org_id}")
def get_organization(org_id: int, user=Depends(get_current_user)):
    """Demo: tra ve thong tin to chuc. Tranh loi 404 neu UI goi."""
    return {
        "id": org_id,
        "name": user.get("org_name", "SIEM Demo") or "SIEM Demo",
        "slug": "demo",
        "plan": "starter",
        "status": "active",
    }


# -----------------------------------------------------------------------------
# Devices (demo - lưu trong store)
# -----------------------------------------------------------------------------
@app.get("/devices")
def list_devices(user=Depends(get_current_user)):
    store = demo_store.load_store()
    return store.get("devices", [])


@app.post("/devices", status_code=201)
def create_device(device: dict, user=Depends(get_current_user)):
    store = demo_store.load_store()
    devices = store.setdefault("devices", [])
    device["id"] = len(devices) + 1
    device["status"] = device.get("status", "online")
    device["total_events"] = 0
    device["alert_events"] = 0
    devices.append(device)
    demo_store.save_store(store)
    return device


@app.get("/devices/stats")
def device_stats(user=Depends(get_current_user)):
    store = demo_store.load_store()
    devices = store.get("devices", [])
    return {
        "total_devices": len(devices),
        "online_devices": sum(1 for d in devices if d.get("status") == "online"),
        "offline_devices": sum(1 for d in devices if d.get("status") == "offline"),
        "warning_devices": sum(1 for d in devices if d.get("status") == "warning"),
        "total_events": sum(d.get("total_events", 0) for d in devices),
        "total_alerts": sum(d.get("alert_events", 0) for d in devices),
        "by_type": {},
        "by_status": {},
    }


# -----------------------------------------------------------------------------
# Rules (demo)
# -----------------------------------------------------------------------------
@app.get("/standard-rules")
def list_standard_rules(user=Depends(get_current_user)):
    store = demo_store.load_store()
    return store.get("standard_rules", [])


@app.get("/user-rules")
def list_user_rules(user=Depends(get_current_user)):
    store = demo_store.load_store()
    return store.get("user_rules", [])


@app.post("/user-rules", status_code=201)
def create_user_rule(rule: dict, user=Depends(get_current_user)):
    store = demo_store.load_store()
    rules = store.setdefault("user_rules", [])
    rule["id"] = len(rules) + 1
    rule["org_id"] = user["org_id"]
    rule["is_active"] = True
    rules.append(rule)
    demo_store.save_store(store)
    return rule


@app.delete("/user-rules/{rule_id}")
def delete_user_rule(rule_id: int, user=Depends(get_current_user)):
    store = demo_store.load_store()
    store["user_rules"] = [r for r in store.get("user_rules", []) if r["id"] != rule_id]
    demo_store.save_store(store)
    return {"message": "Đã xóa"}


# -----------------------------------------------------------------------------
# Settings email (demo)
# -----------------------------------------------------------------------------
@app.post("/settings/email")
def save_email(config: dict, user=Depends(get_current_user)):
    store = demo_store.load_store()
    store["email_config"] = config
    demo_store.save_store(store)
    return {"message": "Đã lưu cấu hình Email (demo)"}


# -----------------------------------------------------------------------------
# Settings Collector (IP + PORT nhan log) - luu vao .env va cap nhat runtime
# -----------------------------------------------------------------------------
def _set_env_line(lines, key, value):
    found = False
    for i, line in enumerate(lines):
        if line.strip().startswith(f"{key}="):
            lines[i] = f"{key}={value}\n"
            found = True
            break
    if not found:
        lines.append(f"{key}={value}\n")
    return lines


@app.get("/settings/collector")
def get_collector_config(user=Depends(get_current_user)):
    host = os.getenv("COLLECTOR_HOST", os.getenv("SIEM_HOST", "0.0.0.0"))
    port = int(os.getenv("COLLECTOR_PORT", os.getenv("SIEM_PORT", "1514")))
    return {
        "collector_host": host,
        "collector_port": port,
        "siem_host": host,      # tuong thich cu
        "siem_port": port,
        "kafka_topic": os.getenv("KAFKA_TOPIC_RAW", "syslog-raw"),
    }


@app.post("/settings/collector")
def save_collector_config(config: dict, user=Depends(get_current_user)):
    # UI gui collector_host/collector_port; van chap nhan siem_host/siem_port (cu)
    host = str(config.get("collector_host") or config.get("siem_host") or "0.0.0.0").strip()
    port = int(config.get("collector_port") or config.get("siem_port") or 1514)

    if not host or port < 1 or port > 65535:
        raise HTTPException(status_code=400, detail="IP hoac port khong hop le")

    env_path = os.path.join(PROJECT_DIR, ".env")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    else:
        lines = []

    # ⭐ GHI CA 2 BO KEY de collector (COLLECTOR_*) va cac module khac (SIEM_*) deu thay
    for key, value in (
        ("COLLECTOR_HOST", host), ("COLLECTOR_PORT", str(port)),
        ("SIEM_HOST", host), ("SIEM_PORT", str(port)),
    ):
        lines = _set_env_line(lines, key, value)

    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    # Cap nhat runtime
    for key, value in (
        ("COLLECTOR_HOST", host), ("COLLECTOR_PORT", str(port)),
        ("SIEM_HOST", host), ("SIEM_PORT", str(port)),
    ):
        os.environ[key] = str(value)

    return {
        "message": f"Da luu cau hinh: {host}:{port}",
        "collector_host": host,
        "collector_port": port,
        "siem_host": host,
        "siem_port": port,
        "note": "Da luu vao .env. Can khoi dong lai collector de ap dung port moi.",
    }


# -----------------------------------------------------------------------------
# Phục vụ giao diện (same-origin - KHÔNG CÓ CORS)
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
