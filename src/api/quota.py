# =============================================================================
# src/api/quota.py - Kiểm tra quota & Rate limiting (Giai đoạn 3)
# =============================================================================

import os
import time
from datetime import date, datetime
from typing import Optional, Tuple
from collections import defaultdict

import psycopg2
from psycopg2.extras import RealDictCursor

from src.db import get_cursor


# -----------------------------------------------------------------------------
# In-memory rate limiter (single instance). Trong production hãy dùng Redis.
# -----------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._calls: dict = defaultdict(list)

    def is_allowed(self, key: str) -> Tuple[bool, int]:
        now = time.time()
        window_start = now - self.window_seconds
        # Giữ chỉ các lần gọi trong cửa sổ thời gian
        self._calls[key] = [t for t in self._calls[key] if t > window_start]
        if len(self._calls[key]) < self.max_requests:
            self._calls[key].append(now)
            remaining = self.max_requests - len(self._calls[key])
            return True, remaining
        return False, 0


# Singleton rate limiter (per org + per endpoint có thể mở rộng sau)
rate_limiter = RateLimiter(
    max_requests=int(os.getenv("API_RATE_LIMIT", "100")),
    window_seconds=int(os.getenv("API_RATE_WINDOW", "60")),
)


def check_rate_limit(org_id: int, endpoint: str) -> Tuple[bool, int]:
    """Kiểm tra rate limit cho tổ chức trên endpoint cụ thể."""
    key = f"org:{org_id}:{endpoint}"
    return rate_limiter.is_allowed(key)


# -----------------------------------------------------------------------------
# Quota checking (PostgreSQL)
# -----------------------------------------------------------------------------
def get_org_quota(org_id: int) -> Optional[dict]:
    """Lấy quota của tổ chức."""
    with get_cursor() as cur:
        cur.execute(
            "SELECT daily_log_limit, daily_alert_limit, retention_days FROM quotas WHERE org_id = %s",
            (org_id,),
        )
        row = cur.fetchone()
        if row:
            return {
                "daily_log_limit": row[0],
                "daily_alert_limit": row[1],
                "retention_days": row[2],
            }
        return None


def get_today_usage(org_id: int) -> dict:
    """Lấy lượt sử dụng hôm nay của tổ chức."""
    today = date.today()
    with get_cursor() as cur:
        cur.execute(
            "SELECT total_logs, alert_logs FROM daily_usage WHERE org_id = %s AND log_date = %s",
            (org_id, today),
        )
        row = cur.fetchone()
        if row:
            return {"total_logs": row[0], "alert_logs": row[1]}
        return {"total_logs": 0, "alert_logs": 0}


def increment_usage(org_id: int, is_alert: bool = False) -> None:
    """Tăng lượt sử dụng hôm nay (gọi sau khi lưu sự kiện thành công)."""
    today = date.today()
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO daily_usage (org_id, log_date, total_logs, alert_logs)
            VALUES (%s, %s, 1, %s)
            ON CONFLICT (org_id, log_date)
            DO UPDATE SET
                total_logs = daily_usage.total_logs + 1,
                alert_logs = daily_usage.alert_logs + %s
            """,
            (org_id, today, 1 if is_alert else 0, 1 if is_alert else 0),
        )


def check_daily_quota(org_id: int) -> Tuple[bool, str]:
    """
    Kiểm tra xem tổ chức đã vượt quota hôm nay chưa.
    Trả về (is_allowed, message).
    """
    quota = get_org_quota(org_id)
    if not quota:
        return True, ""  # Không có quota → cho phép

    usage = get_today_usage(org_id)

    if usage["total_logs"] >= quota["daily_log_limit"]:
        return False, f"Vượt quota log/ngày ({quota['daily_log_limit']})"

    if is_alert and usage["alert_logs"] >= quota["daily_alert_limit"]:
        return False, f"Vượt quota cảnh báo/ngày ({quota['daily_alert_limit']})"

    return True, ""


def check_alert_quota(org_id: int) -> Tuple[bool, str]:
    """Kiểm tra quota cảnh báo riêng lẻ."""
    quota = get_org_quota(org_id)
    if not quota:
        return True, ""
    usage = get_today_usage(org_id)
    if usage["alert_logs"] >= quota["daily_alert_limit"]:
        return False, f"Vượt quota cảnh báo/ngày ({quota['daily_alert_limit']})"
    return True, ""
