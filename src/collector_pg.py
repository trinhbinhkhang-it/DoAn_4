# =============================================================================
# src/collector_pg.py - Thu thập Syslog UDP/514 → Ghi trực tiếp PostgreSQL
# Chạy: python src/collector_pg.py
# =============================================================================

import socket
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.db import get_cursor

OUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "raw", "collected",
)
os.makedirs(OUT_DIR, exist_ok=True)

LISTEN_HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("COLLECTOR_PORT", "514"))

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((LISTEN_HOST, LISTEN_PORT))
print(f"[Collector] Listening Syslog UDP on {LISTEN_HOST}:{LISTEN_PORT} ...")

while True:
    try:
        data, addr = sock.recvfrom(65535)
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        src_ip = addr[0]
        raw = data.rstrip(b"\n").decode("utf-8", errors="replace")

        # Ghi file raw (backup)
        with open(os.path.join(OUT_DIR, f"{src_ip}.log"), "ab") as f:
            f.write(f"{ts} {raw}\n".encode("utf-8"))

        # Ghi thô vào PostgreSQL (parser chi tiết sẽ chạy ở pipeline sau)
        with get_cursor(commit=True) as cur:
            cur.execute(
                """
                INSERT INTO security_events
                (timestamp_utc, source_node, log_type, src_ip, raw_message,
                 predicted_class, confidence, reason)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (ts, src_ip, "syslog_raw", src_ip, raw, "Normal", 0.0, "Collected raw syslog"),
            )

        print(f"[Collector] {ts} from {src_ip}: {raw[:80]}...")
    except KeyboardInterrupt:
        print("[Collector] Stopped.")
        break
    except Exception as e:
        print(f"[Collector] Error: {e}")
