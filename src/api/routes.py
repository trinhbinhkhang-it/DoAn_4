# =============================================================================
# src/api/routes.py - Các endpoint REST API (Giai đoạn 3)
# =============================================================================

import os
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from fastapi import FastAPI, Depends, HTTPException, status, Header, Query
from fastapi.security import OAuth2PasswordBearer
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from psycopg2.extras import RealDictCursor

# routes.py nam o D:\Lab\src\api\routes.py -> can 3 cap dirname de ve D:\Lab
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FRONTEND_DIR = os.path.join(PROJECT_DIR, "frontend")

from src.api.models import (
    Token, TokenData, UserLogin, UserRegister, UserOut,
    OrganizationCreate, OrganizationOut,
    QuotaOut,
    EventCreate, EventOut,
    StatsOut, DailyUsageOut,
    ApiKeyCreate, ApiKeyOut, ApiKeyList,
    DeviceCreate, DeviceUpdate, DeviceOut, DeviceStatusUpdate, DeviceHeartbeatOut,
    StandardRuleCreate, StandardRuleUpdate, StandardRuleOut,
    UserDetectionRuleCreate, UserDetectionRuleUpdate, UserDetectionRuleOut,
)
from src.api.auth import (
    create_access_token, decode_access_token, verify_password,
    get_password_hash, get_token_expiry_minutes,
)
from src.api.quota import (
    check_rate_limit, check_daily_quota, check_alert_quota,
    increment_usage, get_org_quota, get_today_usage,
)
from src.db import get_cursor

# -----------------------------------------------------------------------------
# Khởi tạo FastAPI app
# -----------------------------------------------------------------------------
app = FastAPI(
    title="SIEM Lab API",
    description="REST API cho hệ thống Giám sát & Phân loại Log (Giai đoạn 3)",
    version="3.0.0",
)

# CORS (cho phép dashboard gọi API từ trình duyệt)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Middleware fallback để đảm bảo CORS header luôn có mặt trên mọi response
@app.middleware("http")
async def add_cors_header(request, call_next):
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "*"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/token")


# -----------------------------------------------------------------------------
# Dependencies
# -----------------------------------------------------------------------------
def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    payload = decode_access_token(token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ hoặc đã hết hạn",
            headers={"WWW-Authenticate": "Bearer"},
        )
    username: str = payload.get("sub")
    org_id: int = payload.get("org_id")
    role: str = payload.get("role", "viewer")
    if username is None or org_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không chứa thông tin người dùng",
        )

    # Lấy user_id từ DB
    with get_cursor() as cur:
        cur.execute(
            "SELECT id FROM users WHERE username = %s AND org_id = %s",
            (username, org_id),
        )
        user_row = cur.fetchone()
        user_id = user_row[0] if user_row else None

    return {"username": username, "org_id": org_id, "role": role, "user_id": user_id}


def get_org_id_from_header(x_organization_id: Optional[str] = Header(None)) -> int:
    """Lấy org_id từ header X-Organization-ID (dùng cho API key hoặc multi-tenant)."""
    if x_organization_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Thiếu header X-Organization-ID",
        )
    try:
        return int(x_organization_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Organization-ID phải là số nguyên",
        )


def require_role(allowed_roles: List[str]):
    """Decorator kiểm tra role."""
    def role_checker(current_user: dict = Depends(get_current_user)):
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Yêu cầu-role: {', '.join(allowed_roles)}",
            )
        return current_user
    return role_checker


# -----------------------------------------------------------------------------
# Health check
# -----------------------------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok", "service": "siem-api", "version": "3.0.0"}


# -----------------------------------------------------------------------------
# Auth endpoints
# -----------------------------------------------------------------------------
@app.post("/auth/token", response_model=Token)
def login(user_login: UserLogin):
    with get_cursor() as cur:
        cur.execute(
            "SELECT id, username, password_hash, role, org_id, is_active FROM users WHERE username = %s",
            (user_login.username,),
        )
        row = cur.fetchone()
        if not row or not verify_password(user_login.password, row[2]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tên đăng nhập hoặc mật khẩu không đúng",
            )
        if not row[5]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Tài khoản đã bị khóa",
            )

    access_token = create_access_token(
        data={"sub": row[1], "org_id": row[4], "role": row[3]},
        expires_delta=timedelta(minutes=get_token_expiry_minutes()),
    )
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/auth/register", response_model=UserOut)
def register(user_reg: UserRegister):
    # Tìm hoặc tạo tổ chức theo slug
    with get_cursor() as cur:
        cur.execute("SELECT id FROM organizations WHERE slug = %s", (user_reg.org_slug or "demo",))
        org_row = cur.fetchone()
        if not org_row:
            # Tạo org mặc định nếu không tìm thấy
            cur.execute(
                "INSERT INTO organizations (name, slug) VALUES (%s, %s) RETURNING id",
                (user_reg.org_slug or "Demo Organization", user_reg.org_slug or "demo"),
            )
            org_row = cur.fetchone()
        org_id = org_row[0]

        # Kiểm tra username/email đã tồn tại trong org
        cur.execute(
            "SELECT id FROM users WHERE (username = %s OR email = %s) AND org_id = %s",
            (user_reg.username, user_reg.email, org_id),
        )
        if cur.fetchone():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Tên đăng nhập hoặc email đã tồn tại trong tổ chức này",
            )

        # Tạo người dùng
        cur.execute(
            """
            INSERT INTO users (org_id, username, email, password_hash, role)
            VALUES (%s, %s, %s, %s, %s) RETURNING id, username, email, role, org_id, is_active
            """,
            (org_id, user_reg.username, user_reg.email, get_password_hash(user_reg.password), "viewer"),
        )
        new_user = cur.fetchone()
        cur.connection.commit()

    return {
        "id": new_user[0],
        "username": new_user[1],
        "email": new_user[2],
        "role": new_user[3],
        "org_id": new_user[4],
        "org_name": user_reg.org_slug or "Demo Organization",
        "is_active": new_user[5],
    }


@app.get("/auth/me", response_model=UserOut)
def get_me(current_user: dict = Depends(get_current_user)):
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT u.id, u.username, u.email, u.role, u.org_id, o.name, u.is_active
            FROM users u JOIN organizations o ON u.org_id = o.id
            WHERE u.id = (SELECT id FROM users WHERE username = %s AND org_id = %s)
            """,
            (current_user["username"], current_user["org_id"]),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy người dùng")
    return {
        "id": row[0], "username": row[1], "email": row[2], "role": row[3],
        "org_id": row[4], "org_name": row[5], "is_active": row[6],
    }


# -----------------------------------------------------------------------------
# Organization endpoints (Admin only)
# -----------------------------------------------------------------------------
@app.post("/organizations", response_model=OrganizationOut, dependencies=[Depends(require_role(["admin"]))])
def create_organization(org: OrganizationCreate):
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO organizations (name, slug, plan) VALUES (%s, %s, %s) RETURNING id, name, slug, plan, status, created_at",
            (org.name, org.slug, org.plan),
        )
        row = cur.fetchone()
        # Tạo quota mặc định
        cur.execute(
            "INSERT INTO quotas (org_id, daily_log_limit, daily_alert_limit, retention_days) VALUES (%s,%s,%s,%s)",
            (row[0], 100000, 1000, 30),
        )
        cur.connection.commit()
    return {
        "id": row[0], "name": row[1], "slug": row[2], "plan": row[3],
        "status": row[4], "created_at": row[5],
    }


@app.get("/organizations/{org_id}", response_model=OrganizationOut)
def get_organization(org_id: int, current_user: dict = Depends(get_current_user)):
    # Chỉ admin hoặc thành viên trong org đó mới xem được
    if current_user["role"] != "admin" and current_user["org_id"] != org_id:
        raise HTTPException(status_code=403, detail="Không có quyền xem tổ chức này")
    with get_cursor() as cur:
        cur.execute("SELECT id, name, slug, plan, status, created_at FROM organizations WHERE id = %s", (org_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy tổ chức")
    return {
        "id": row[0], "name": row[1], "slug": row[2], "plan": row[3],
        "status": row[4], "created_at": row[5],
    }


# -----------------------------------------------------------------------------
# Quota endpoints
# -----------------------------------------------------------------------------
@app.get("/quota/{org_id}", response_model=QuotaOut)
def get_quota(org_id: int, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["org_id"] != org_id:
        raise HTTPException(status_code=403, detail="Không có quyền xem quota")
    quota = get_org_quota(org_id)
    if not quota:
        raise HTTPException(status_code=404, detail="Không tìm thấy quota")
    return {"id": 0, "org_id": org_id, **quota, "updated_at": datetime.utcnow()}


@app.get("/usage/{org_id}", response_model=List[DailyUsageOut])
def get_usage(
    org_id: int,
    days: int = Query(7, ge=1, le=90),
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "admin" and current_user["org_id"] != org_id:
        raise HTTPException(status_code=403, detail="Không có quyền xem usage")
    start_date = datetime.utcnow().date() - timedelta(days=days - 1)
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT log_date, total_logs, alert_logs
            FROM daily_usage
            WHERE org_id = %s AND log_date >= %s
            ORDER BY log_date DESC
            """,
            (org_id, start_date),
        )
        rows = cur.fetchall()
    return [
        {"log_date": str(r[0]), "total_logs": r[1], "alert_logs": r[2]} for r in rows
    ]


# -----------------------------------------------------------------------------
# Settings: Collector config (IP + PORT nhan log)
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
def get_collector_config(current_user: dict = Depends(get_current_user)):
    return {
        "siem_host": os.getenv("SIEM_HOST", "127.0.0.1"),
        "siem_port": int(os.getenv("SIEM_PORT", "1514")),
    }


@app.post("/settings/collector")
def save_collector_config(config: dict, current_user: dict = Depends(get_current_user)):
    host = str(config.get("siem_host", "127.0.0.1")).strip()
    port = int(config.get("siem_port", 1514))
    if not host or port < 1 or port > 65535:
        raise HTTPException(status_code=400, detail="IP hoac port khong hop le")

    env_path = os.path.join(PROJECT_DIR, ".env")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    else:
        lines = []

    lines = _set_env_line(lines, "SIEM_HOST", host)
    lines = _set_env_line(lines, "SIEM_PORT", str(port))

    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    os.environ["SIEM_HOST"] = host
    os.environ["SIEM_PORT"] = str(port)

    return {
        "message": f"Da luu cau hinh: {host}:{port}",
        "siem_host": host,
        "siem_port": port,
        "note": "Can khoi dong lai collector de ap dung port moi",
    }


# -----------------------------------------------------------------------------
# Settings: Email config
# -----------------------------------------------------------------------------
@app.post("/settings/email")
def save_email_config(
    config: dict,
    current_user: dict = Depends(get_current_user),
):
    org_id = current_user["org_id"]
    sender = config.get("sender_email", "")
    app_pass = config.get("app_password", "")
    receiver = config.get("receiver_email", "")
    enable = config.get("enable_real_email", False)

    env_path = os.path.join(PROJECT_DIR, ".env")

    def set_env_line(lines, key, value):
        found = False
        for i, line in enumerate(lines):
            if line.strip().startswith(f"{key}="):
                lines[i] = f"{key}={value}\n"
                found = True
                break
        if not found:
            lines.append(f"{key}={value}\n")
        return lines

    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            env_lines = f.readlines()
    else:
        env_lines = []

    env_lines = set_env_line(env_lines, "SIEM_SENDER_EMAIL", sender)
    env_lines = set_env_line(env_lines, "SIEM_APP_PASSWORD", app_pass)
    env_lines = set_env_line(env_lines, "SIEM_RECEIVER_EMAIL", receiver)
    env_lines = set_env_line(env_lines, "ENABLE_REAL_EMAIL", "True" if enable else "False")

    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(env_lines)

    # Cập nhật os.environ cho phiên chạy hiện tại
    os.environ["SIEM_SENDER_EMAIL"] = sender
    os.environ["SIEM_APP_PASSWORD"] = app_pass
    os.environ["SIEM_RECEIVER_EMAIL"] = receiver
    os.environ["ENABLE_REAL_EMAIL"] = "True" if enable else "False"

    return {"message": "Đã lưu cấu hình Email vào .env!"}


# -----------------------------------------------------------------------------
# Events endpoints
# -----------------------------------------------------------------------------
@app.post("/events", response_model=EventOut, status_code=status.HTTP_201_CREATED)
def create_event(
    event: EventCreate,
    current_user: dict = Depends(get_current_user),
    x_organization_id: Optional[str] = Header(None),
):
    org_id = current_user["org_id"]

    # Kiểm tra rate limit
    allowed, remaining = check_rate_limit(org_id, "create_event")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Vượt quá giới hạn yêu cầu/phút. Vui lòng thử lại sau.",
        )

    # Kiểm tra quota log/ngày
    quota_ok, msg = check_daily_quota(org_id)
    if not quota_ok:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=msg,
        )

    is_alert = event.predicted_class in ("Real Attack", "Scan/Probe")

    # Kiểm tra quota cảnh báo nếu là alert
    if is_alert:
        alert_ok, alert_msg = check_alert_quota(org_id)
        if not alert_ok:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=alert_msg,
            )

    # Lưu vào PostgreSQL
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO security_events
            (timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
             user_name, action, status, uri, predicted_class, confidence, reason, raw_message, org_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id, timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
                      user_name, action, status, uri, predicted_class, confidence, reason,
                      raw_message, org_id, minio_object_name, created_at
            """,
            (
                event.timestamp_utc, event.source_node, event.log_type, event.src_ip,
                event.src_port, event.dst_ip, event.dst_port, event.user_name,
                event.action, event.status, event.uri, event.predicted_class,
                event.confidence, event.reason, event.raw_message, org_id,
            ),
        )
        row = cur.fetchone()
        # Cập nhật usage
        increment_usage(org_id, is_alert=is_alert)

    return {
        "id": row[0], "timestamp_utc": row[1], "source_node": row[2], "log_type": row[3],
        "src_ip": row[4], "src_port": row[5], "dst_ip": row[6], "dst_port": row[7],
        "user_name": row[8], "action": row[9], "status": row[10], "uri": row[11],
        "predicted_class": row[12], "confidence": row[13], "reason": row[14],
        "raw_message": row[15], "org_id": row[16], "minio_object_name": row[17],
        "created_at": row[18],
    }


@app.get("/events", response_model=List[EventOut])
def list_events(
    current_user: dict = Depends(get_current_user),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    predicted_class: Optional[str] = Query(None),
):
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        if predicted_class:
            cur.execute(
                """
                SELECT id, timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
                       user_name, action, status, uri, predicted_class, confidence, reason,
                       raw_message, org_id, minio_object_name, created_at
                FROM security_events
                WHERE org_id = %s AND predicted_class = %s
                ORDER BY timestamp_utc DESC
                LIMIT %s OFFSET %s
                """,
                (org_id, predicted_class, limit, offset),
            )
        else:
            cur.execute(
                """
                SELECT id, timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
                       user_name, action, status, uri, predicted_class, confidence, reason,
                       raw_message, org_id, minio_object_name, created_at
                FROM security_events
                WHERE org_id = %s
                ORDER BY timestamp_utc DESC
                LIMIT %s OFFSET %s
                """,
                (org_id, limit, offset),
            )
        rows = cur.fetchall()
    return [
        {
            "id": r[0], "timestamp_utc": r[1], "source_node": r[2], "log_type": r[3],
            "src_ip": r[4], "src_port": r[5], "dst_ip": r[6], "dst_port": r[7],
            "user_name": r[8], "action": r[9], "status": r[10], "uri": r[11],
            "predicted_class": r[12], "confidence": r[13], "reason": r[14],
            "raw_message": r[15], "org_id": r[16], "minio_object_name": r[17],
            "created_at": r[18],
        } for r in rows
    ]


# -----------------------------------------------------------------------------
# Stats endpoint
# -----------------------------------------------------------------------------
@app.get("/stats/{org_id}", response_model=StatsOut)
def get_stats(org_id: int, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["org_id"] != org_id:
        raise HTTPException(status_code=403, detail="Không có quyền xem thống kê")
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN predicted_class = 'Normal' THEN 1 ELSE 0 END) as normal,
                SUM(CASE WHEN predicted_class = 'Scan/Probe' THEN 1 ELSE 0 END) as scan_probe,
                SUM(CASE WHEN predicted_class = 'Real Attack' THEN 1 ELSE 0 END) as real_attack
            FROM security_events
            WHERE org_id = %s
            """,
            (org_id,),
        )
        agg = cur.fetchone()

        cur.execute(
            """
            SELECT src_ip, COUNT(*) as cnt
            FROM security_events
            WHERE org_id = %s AND src_ip IS NOT NULL
            GROUP BY src_ip
            ORDER BY cnt DESC
            LIMIT 10
            """,
            (org_id,),
        )
        top_ips = [{"ip": r[0], "count": r[1]} for r in cur.fetchall()]

        cur.execute(
            """
            SELECT DATE_TRUNC('hour', timestamp_utc) as hour, COUNT(*) as cnt
            FROM security_events
            WHERE org_id = %s AND timestamp_utc >= NOW() - INTERVAL '24 hours'
            GROUP BY hour
            ORDER BY hour
            """,
            (org_id,),
        )
        by_hour = [{"hour": str(r[0]), "count": r[1]} for r in cur.fetchall()]

    return {
        "total_events": agg[0] or 0,
        "normal_count": agg[1] or 0,
        "scan_probe_count": agg[2] or 0,
        "real_attack_count": agg[3] or 0,
        "top_source_ips": top_ips,
        "events_by_hour": by_hour,
    }


# -----------------------------------------------------------------------------
# API Key endpoints
# -----------------------------------------------------------------------------
@app.post("/api-keys", response_model=ApiKeyOut, dependencies=[Depends(require_role(["admin"]))])
def create_api_key(api_key: ApiKeyCreate, current_user: dict = Depends(get_current_user)):
    import secrets
    import hashlib
    raw_key = f"siem_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    with get_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO api_keys (org_id, name, key_hash) VALUES (%s,%s,%s) RETURNING id, name, key_hash, is_active, created_at",
            (current_user["org_id"], api_key.name, key_hash),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "name": row[1], "key": raw_key,
        "is_active": row[3], "created_at": row[4],
    }


@app.get("/api-keys", response_model=List[ApiKeyList], dependencies=[Depends(require_role(["admin", "analyst"]))])
def list_api_keys(current_user: dict = Depends(get_current_user)):
    with get_cursor() as cur:
        cur.execute(
            "SELECT id, name, is_active, last_used_at, created_at FROM api_keys WHERE org_id = %s",
            (current_user["org_id"],),
        )
        rows = cur.fetchall()
    return [
        {"id": r[0], "name": r[1], "is_active": r[2], "last_used_at": r[3], "created_at": r[4]} for r in rows
    ]


# -----------------------------------------------------------------------------
# Device Management endpoints
# -----------------------------------------------------------------------------
@app.post("/devices", response_model=DeviceOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_role(["admin", "analyst"]))])
def create_device(device: DeviceCreate, current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO devices (org_id, name, device_type, ip_address, syslog_port, syslog_protocol, config)
            VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id, name, device_type, ip_address, syslog_port, syslog_protocol,
                      status, last_heartbeat, total_events, alert_events, config, is_active, created_at, updated_at
            """,
            (org_id, device.name, device.device_type, device.ip_address,
             device.syslog_port, device.syslog_protocol,
             device.config if device.config else {}),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "org_id": org_id, "name": row[1], "device_type": row[2],
        "ip_address": str(row[3]), "syslog_port": row[4], "syslog_protocol": row[5],
        "status": row[6], "last_heartbeat": row[7], "total_events": row[8],
        "alert_events": row[9], "config": row[10], "is_active": row[11],
        "created_at": row[12], "updated_at": row[13],
    }


@app.get("/devices", response_model=List[DeviceOut])
def list_devices(current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, org_id, name, device_type, ip_address, syslog_port, syslog_protocol,
                   status, last_heartbeat, total_events, alert_events, config, is_active,
                   created_at, updated_at
            FROM devices WHERE org_id = %s ORDER BY created_at DESC
            """,
            (org_id,),
        )
        rows = cur.fetchall()
    return [
        {"id": r[0], "org_id": r[1], "name": r[2], "device_type": r[3],
         "ip_address": str(r[4]), "syslog_port": r[5], "syslog_protocol": r[6],
         "status": r[7], "last_heartbeat": r[8], "total_events": r[9],
         "alert_events": r[10], "config": r[11], "is_active": r[12],
         "created_at": r[13], "updated_at": r[14]} for r in rows
    ]


@app.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(device_id: int, current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        cur.execute(
            "SELECT id, org_id, name, device_type, ip_address, syslog_port, syslog_protocol, "
            "status, last_heartbeat, total_events, alert_events, config, is_active, "
            "created_at, updated_at FROM devices WHERE id = %s AND org_id = %s",
            (device_id, org_id),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    return {
        "id": row[0], "org_id": row[1], "name": row[2], "device_type": row[3],
        "ip_address": str(row[4]), "syslog_port": row[5], "syslog_protocol": row[6],
        "status": row[7], "last_heartbeat": row[8], "total_events": row[9],
        "alert_events": row[10], "config": row[11], "is_active": row[12],
        "created_at": row[13], "updated_at": row[14],
    }


@app.put("/devices/{device_id}", response_model=DeviceOut, dependencies=[Depends(require_role(["admin", "analyst"]))])
def update_device(device_id: int, device: DeviceUpdate, current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            "SELECT id FROM devices WHERE id = %s AND org_id = %s", (device_id, org_id)
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")

        update_fields = []
        values = []
        if device.name is not None:
            update_fields.append("name = %s"); values.append(device.name)
        if device.device_type is not None:
            update_fields.append("device_type = %s"); values.append(device.device_type)
        if device.ip_address is not None:
            update_fields.append("ip_address = %s"); values.append(device.ip_address)
        if device.syslog_port is not None:
            update_fields.append("syslog_port = %s"); values.append(device.syslog_port)
        if device.syslog_protocol is not None:
            update_fields.append("syslog_protocol = %s"); values.append(device.syslog_protocol)
        if device.status is not None:
            update_fields.append("status = %s"); values.append(device.status)
        if device.is_active is not None:
            update_fields.append("is_active = %s"); values.append(device.is_active)
        if device.config is not None:
            update_fields.append("config = %s"); values.append(device.config)
        update_fields.append("updated_at = NOW()")
        values.extend([device_id, org_id])

        cur.execute(
            f"UPDATE devices SET {', '.join(update_fields)} WHERE id = %s AND org_id = %s "
            "RETURNING id, org_id, name, device_type, ip_address, syslog_port, syslog_protocol, "
            "status, last_heartbeat, total_events, alert_events, config, is_active, created_at, updated_at",
            tuple(values),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "org_id": row[1], "name": row[2], "device_type": row[3],
        "ip_address": str(row[4]), "syslog_port": row[5], "syslog_protocol": row[6],
        "status": row[7], "last_heartbeat": row[8], "total_events": row[9],
        "alert_events": row[10], "config": row[11], "is_active": row[12],
        "created_at": row[13], "updated_at": row[14],
    }


@app.delete("/devices/{device_id}", dependencies=[Depends(require_role(["admin"]))])
def delete_device(device_id: int, current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            "DELETE FROM devices WHERE id = %s AND org_id = %s RETURNING id",
            (device_id, org_id),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    return {"message": f"Đã xóa thiết bị ID {device_id}"}


@app.get("/devices/{device_id}/heartbeat", response_model=List[DeviceHeartbeatOut])
def get_device_heartbeat(device_id: int, current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT h.id, h.device_id, h.timestamp_utc, h.status, h.message, h.created_at
            FROM device_heartbeat h
            JOIN devices d ON h.device_id = d.id
            WHERE d.id = %s AND d.org_id = %s
            ORDER BY h.timestamp_utc DESC LIMIT 50
            """,
            (device_id, org_id),
        )
        rows = cur.fetchall()
    return [
        {"id": r[0], "device_id": r[1], "timestamp_utc": r[2], "status": r[3],
         "message": r[4], "created_at": r[5]} for r in rows
    ]


@app.post("/devices/{device_id}/heartbeat")
def update_device_heartbeat(device_id: int, heartbeat: DeviceStatusUpdate,
                            current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            "SELECT id FROM devices WHERE id = %s AND org_id = %s", (device_id, org_id)
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")

        cur.execute(
            """
            UPDATE devices SET status = %s, last_heartbeat = NOW(), updated_at = NOW()
            WHERE id = %s AND org_id = %s
            """,
            (heartbeat.status, device_id, org_id),
        )

        cur.execute(
            """
            INSERT INTO device_heartbeat (device_id, timestamp_utc, status, message)
            VALUES (%s, NOW(), %s, %s)
            """,
            (device_id, heartbeat.status, heartbeat.message),
        )
    return {"message": f"Đã cập nhật trạng thái thiết bị {device_id}"}


# -----------------------------------------------------------------------------
# Device Stats endpoint
# -----------------------------------------------------------------------------
@app.get("/devices/stats", response_model=Dict[str, Any])
def get_device_stats(current_user: dict = Depends(get_current_user)):
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT status, COUNT(*) as cnt
            FROM devices
            WHERE org_id = %s
            GROUP BY status
            """,
            (org_id,),
        )
        status_counts = {r[0]: r[1] for r in cur.fetchall()}

        cur.execute(
            """
            SELECT device_type, COUNT(*) as cnt
            FROM devices
            WHERE org_id = %s
            GROUP BY device_type
            """,
            (org_id,),
        )
        type_counts = {r[0]: r[1] for r in cur.fetchall()}

        cur.execute(
            """
            SELECT SUM(total_events) as total, SUM(alert_events) as alerts
            FROM devices WHERE org_id = %s
            """,
            (org_id,),
        )
        totals = cur.fetchone()

    return {
        "total_devices": sum(status_counts.values()),
        "online_devices": status_counts.get("online", 0),
        "offline_devices": status_counts.get("offline", 0),
        "warning_devices": status_counts.get("warning", 0),
        "total_events": totals[0] or 0,
        "total_alerts": totals[1] or 0,
        "by_type": type_counts,
        "by_status": status_counts,
    }


# -----------------------------------------------------------------------------
# Standard Rules endpoints (Chuẩn chung - toàn hệ thống)
# -----------------------------------------------------------------------------
@app.get("/standard-rules", response_model=List[StandardRuleOut])
def list_standard_rules(current_user: dict = Depends(get_current_user)):
    """Lấy danh sách quy tắc chuẩn (chỉ xem, không sửa xóa)."""
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, rule_name, rule_type, pattern, technique, predicted_class,
                   confidence, description, is_active, created_at, updated_at
            FROM standard_rules
            WHERE is_active = TRUE
            ORDER BY id
            """
        )
        rows = cur.fetchall()
    return [
        {
            "id": r[0], "rule_name": r[1], "rule_type": r[2], "pattern": r[3],
            "technique": r[4], "predicted_class": r[5], "confidence": r[6],
            "description": r[7], "is_active": r[8],
            "created_at": r[9], "updated_at": r[10],
        } for r in rows
    ]


@app.post("/standard-rules", response_model=StandardRuleOut, status_code=status.HTTP_201_CREATED,
          dependencies=[Depends(require_role(["admin"]))])
def create_standard_rule(rule: StandardRuleCreate):
    """Tạo quy tắc chuẩn mới (chỉ Admin toàn hệ thống)."""
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO standard_rules (rule_name, rule_type, pattern, technique,
                   predicted_class, confidence, description)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            RETURNING id, rule_name, rule_type, pattern, technique,
                      predicted_class, confidence, description, is_active,
                      created_at, updated_at
            """,
            (rule.rule_name, rule.rule_type, rule.pattern, rule.technique,
             rule.predicted_class, rule.confidence, rule.description),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "rule_name": row[1], "rule_type": row[2], "pattern": row[3],
        "technique": row[4], "predicted_class": row[5], "confidence": row[6],
        "description": row[7], "is_active": row[8],
        "created_at": row[9], "updated_at": row[10],
    }


@app.put("/standard-rules/{rule_id}", response_model=StandardRuleOut,
         dependencies=[Depends(require_role(["admin"]))])
def update_standard_rule(rule_id: int, rule: StandardRuleUpdate):
    """Cập nhật quy tắc chuẩn (chỉ Admin toàn hệ thống)."""
    with get_cursor(commit=True) as cur:
        cur.execute("SELECT id FROM standard_rules WHERE id = %s", (rule_id,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Không tìm thấy quy tắc chuẩn")

        update_fields = []
        values = []
        if rule.rule_name is not None:
            update_fields.append("rule_name = %s"); values.append(rule.rule_name)
        if rule.rule_type is not None:
            update_fields.append("rule_type = %s"); values.append(rule.rule_type)
        if rule.pattern is not None:
            update_fields.append("pattern = %s"); values.append(rule.pattern)
        if rule.technique is not None:
            update_fields.append("technique = %s"); values.append(rule.technique)
        if rule.predicted_class is not None:
            update_fields.append("predicted_class = %s"); values.append(rule.predicted_class)
        if rule.confidence is not None:
            update_fields.append("confidence = %s"); values.append(rule.confidence)
        if rule.description is not None:
            update_fields.append("description = %s"); values.append(rule.description)
        if rule.is_active is not None:
            update_fields.append("is_active = %s"); values.append(rule.is_active)
        update_fields.append("updated_at = NOW()")
        values.append(rule_id)

        cur.execute(
            f"UPDATE standard_rules SET {', '.join(update_fields)} WHERE id = %s "
            "RETURNING id, rule_name, rule_type, pattern, technique, "
            "predicted_class, confidence, description, is_active, created_at, updated_at",
            tuple(values),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "rule_name": row[1], "rule_type": row[2], "pattern": row[3],
        "technique": row[4], "predicted_class": row[5], "confidence": row[6],
        "description": row[7], "is_active": row[8],
        "created_at": row[9], "updated_at": row[10],
    }


# -----------------------------------------------------------------------------
# User Detection Rules endpoints (Luật người dùng đặt)
# -----------------------------------------------------------------------------
@app.post("/user-rules", response_model=UserDetectionRuleOut, status_code=status.HTTP_201_CREATED)
def create_user_rule(rule: UserDetectionRuleCreate, current_user: dict = Depends(get_current_user)):
    """Tạo luật phát hiện do người dùng đặt (của tổ chức hiện tại)."""
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO user_detection_rules (org_id, rule_name, rule_type, pattern,
                   threshold_value, window_sec, technique, predicted_class,
                   confidence, description, created_by)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING id, org_id, rule_name, rule_type, pattern,
                      threshold_value, window_sec, technique, predicted_class,
                      confidence, description, is_active, created_by,
                      created_at, updated_at
            """,
            (org_id, rule.rule_name, rule.rule_type, rule.pattern,
             rule.threshold_value, rule.window_sec, rule.technique,
             rule.predicted_class, rule.confidence, rule.description,
             current_user.get("user_id", 1)),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "org_id": row[1], "rule_name": row[2], "rule_type": row[3],
        "pattern": row[4], "threshold_value": row[5], "window_sec": row[6],
        "technique": row[7], "predicted_class": row[8], "confidence": row[9],
        "description": row[10], "is_active": row[11], "created_by": row[12],
        "created_at": row[13], "updated_at": row[14],
    }


@app.get("/user-rules", response_model=List[UserDetectionRuleOut])
def list_user_rules(current_user: dict = Depends(get_current_user)):
    """Lấy danh sách luật người dùng của tổ chức hiện tại."""
    org_id = current_user["org_id"]
    with get_cursor() as cur:
        cur.execute(
            """
            SELECT id, org_id, rule_name, rule_type, pattern, threshold_value,
                   window_sec, technique, predicted_class, confidence,
                   description, is_active, created_by, created_at, updated_at
            FROM user_detection_rules
            WHERE org_id = %s
            ORDER BY id DESC
            """,
            (org_id,),
        )
        rows = cur.fetchall()
    return [
        {
            "id": r[0], "org_id": r[1], "rule_name": r[2], "rule_type": r[3],
            "pattern": r[4], "threshold_value": r[5], "window_sec": r[6],
            "technique": r[7], "predicted_class": r[8], "confidence": r[9],
            "description": r[10], "is_active": r[11], "created_by": r[12],
            "created_at": r[13], "updated_at": r[14],
        } for r in rows
    ]


@app.put("/user-rules/{rule_id}", response_model=UserDetectionRuleOut)
def update_user_rule(rule_id: int, rule: UserDetectionRuleUpdate,
                     current_user: dict = Depends(get_current_user)):
    """Cập nhật luật người dùng (chỉ người tạo hoặc Admin)."""
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            "SELECT id, created_by FROM user_detection_rules WHERE id = %s AND org_id = %s",
            (rule_id, org_id),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy luật người dùng")

        # Chỉ cho phép sửa nếu là người tạo hoặc Admin
        if current_user["role"] != "admin" and row[1] != current_user.get("user_id", 1):
            raise HTTPException(status_code=403, detail="Không có quyền sửa luật này")

        update_fields = []
        values = []
        if rule.rule_name is not None:
            update_fields.append("rule_name = %s"); values.append(rule.rule_name)
        if rule.rule_type is not None:
            update_fields.append("rule_type = %s"); values.append(rule.rule_type)
        if rule.pattern is not None:
            update_fields.append("pattern = %s"); values.append(rule.pattern)
        if rule.threshold_value is not None:
            update_fields.append("threshold_value = %s"); values.append(rule.threshold_value)
        if rule.window_sec is not None:
            update_fields.append("window_sec = %s"); values.append(rule.window_sec)
        if rule.technique is not None:
            update_fields.append("technique = %s"); values.append(rule.technique)
        if rule.predicted_class is not None:
            update_fields.append("predicted_class = %s"); values.append(rule.predicted_class)
        if rule.confidence is not None:
            update_fields.append("confidence = %s"); values.append(rule.confidence)
        if rule.description is not None:
            update_fields.append("description = %s"); values.append(rule.description)
        if rule.is_active is not None:
            update_fields.append("is_active = %s"); values.append(rule.is_active)
        update_fields.append("updated_at = NOW()")
        values.append(rule_id)

        cur.execute(
            f"UPDATE user_detection_rules SET {', '.join(update_fields)} WHERE id = %s "
            "RETURNING id, org_id, rule_name, rule_type, pattern, "
            "threshold_value, window_sec, technique, predicted_class, "
            "confidence, description, is_active, created_by, created_at, updated_at",
            tuple(values),
        )
        row = cur.fetchone()
    return {
        "id": row[0], "org_id": row[1], "rule_name": row[2], "rule_type": row[3],
        "pattern": row[4], "threshold_value": row[5], "window_sec": row[6],
        "technique": row[7], "predicted_class": row[8], "confidence": row[9],
        "description": row[10], "is_active": row[11], "created_by": row[12],
        "created_at": row[13], "updated_at": row[14],
    }


@app.delete("/user-rules/{rule_id}", dependencies=[Depends(require_role(["admin", "analyst"]))])
def delete_user_rule(rule_id: int, current_user: dict = Depends(get_current_user)):
    """Xóa luật người dùng."""
    org_id = current_user["org_id"]
    with get_cursor(commit=True) as cur:
        cur.execute(
            "DELETE FROM user_detection_rules WHERE id = %s AND org_id = %s RETURNING id",
            (rule_id, org_id),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Không tìm thấy luật người dùng")
    return {"message": f"Đã xóa luật người dùng ID {rule_id}"}


# -----------------------------------------------------------------------------
# Phục vụ giao diện Frontend từ chính FastAPI (same-origin - KHÔNG cần CORS)
# Truy cập giao diện tại: http://localhost:8000/
# -----------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
def serve_index():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"), media_type="text/html")


@app.get("/style.css", include_in_schema=False)
def serve_css():
    return FileResponse(os.path.join(FRONTEND_DIR, "style.css"), media_type="text/css")


@app.get("/app.js", include_in_schema=False)
def serve_js():
    return FileResponse(os.path.join(FRONTEND_DIR, "app.js"), media_type="application/javascript")


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon():
    """Tránh lỗi 404 cho favicon."""
    favicon = os.path.join(FRONTEND_DIR, "favicon.ico")
    if os.path.exists(favicon):
        return FileResponse(favicon)
    return {"status": "ok"}
