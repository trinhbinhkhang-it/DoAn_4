# =============================================================================
# src/db.py - Kết nối PostgreSQL (Connection Pool)
# =============================================================================

import os
from contextlib import contextmanager
import psycopg2
from psycopg2 import pool
from psycopg2.extras import RealDictCursor

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "dbname": os.getenv("DB_NAME", "siem_db"),
    "user": os.getenv("DB_USER", "siem_user"),
    "password": os.getenv("DB_PASSWORD", "siem_password"),
}

_connection_pool = None


def init_pool(minconn=1, maxconn=10):
    global _connection_pool
    if _connection_pool is None:
        _connection_pool = pool.ThreadedConnectionPool(
            minconn=minconn,
            maxconn=maxconn,
            **DB_CONFIG,
        )


@contextmanager
def get_conn():
    init_pool()
    conn = _connection_pool.getconn()
    try:
        yield conn
    finally:
        _connection_pool.putconn(conn)


@contextmanager
def get_cursor(commit=False, dict_cursor=False):
    with get_conn() as conn:
        cursor_factory = RealDictCursor if dict_cursor else None
        cur = conn.cursor(cursor_factory=cursor_factory)
        try:
            yield cur
            if commit:
                conn.commit()
        finally:
            cur.close()
