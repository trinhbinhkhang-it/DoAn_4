# =============================================================================
# scripts/sync_devices.py - Dong bo thiet bi tu simulator sang SIEM PostgreSQL
# Chay: python scripts/sync_devices.py
# =============================================================================

import os, sys, json
import urllib.request
from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

from src.db_realtime import get_cursor, is_connected

SIM_URL = os.getenv("SIMULATOR_URL", "http://localhost:2110")


def fetch_devices():
    with urllib.request.urlopen(f"{SIM_URL}/api/state", timeout=5) as r:
        state = json.loads(r.read().decode("utf-8"))
    return state.get("devices", [])


def main():
    if not is_connected():
        print("[LOI] PostgreSQL khong san sang"); return
    devices = fetch_devices()
    print(f"[INFO] Simulator co {len(devices)} thiet bi")
    synced = 0
    with get_cursor(commit=True) as cur:
        for d in devices:
            name = d.get("name") or d.get("source_node")
            if not name:
                continue
            cur.execute(
                """
                INSERT INTO devices (name, device_type, ip_address, syslog_port, syslog_protocol,
                                     source_node, hostname, status, is_active)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (name) DO UPDATE SET
                    device_type = EXCLUDED.device_type,
                    ip_address = EXCLUDED.ip_address,
                    syslog_port = EXCLUDED.syslog_port,
                    source_node = EXCLUDED.source_node,
                    hostname = EXCLUDED.hostname,
                    updated_at = NOW()
                """,
                (name, d.get("device_type", "other"), d.get("ip_address"),
                 int(d.get("syslog_port", 1515)), d.get("syslog_protocol", "UDP"),
                 d.get("source_node") or name, d.get("hostname") or name,
                 d.get("status", "online"), True),
            )
            synced += 1
    print(f"[OK] Da dong bo {synced} thiet bi vao SIEM")
    with get_cursor() as cur:
        cur.execute("SELECT name, ip_address, device_type FROM devices ORDER BY id")
        for r in cur.fetchall():
            print(f"  - {r['name']} | {r['ip_address']} | {r['device_type']}")


if __name__ == "__main__":
    main()
