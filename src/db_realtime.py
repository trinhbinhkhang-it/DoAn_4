# =============================================================================
# src/db_realtime.py - Ket noi PostgreSQL qua DATABASE_URL hoac DB_* bien
# =============================================================================

import os
from contextlib import contextmanager
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

DATABASE_URL = os.getenv("DATABASE_URL")

if DATABASE_URL:
    DB_CONFIG = {"dsn": DATABASE_URL}
else:
    DB_CONFIG = {
        "host": os.getenv("DB_HOST", "localhost"),
        "port": int(os.getenv("DB_PORT", "5432")),
        "dbname": os.getenv("DB_NAME", "siem_db"),
        "user": os.getenv("DB_USER", "siem_user"),
        "password": os.getenv("DB_PASSWORD", "siem_password"),
    }


@contextmanager
def get_conn():
    conn = psycopg2.connect(**DB_CONFIG, connect_timeout=5)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def get_cursor(commit=False, dict_cursor=True):
    with get_conn() as conn:
        cur = conn.cursor(cursor_factory=RealDictCursor if dict_cursor else None)
        try:
            yield cur
            if commit:
                conn.commit()
        finally:
            cur.close()


def is_connected():
    try:
        with get_cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return True
    except Exception:
        return False
