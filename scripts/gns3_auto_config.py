# =============================================================================
# scripts/gns3_auto_config.py
# Tu dong cau hinh syslog tren cac node trong project GNS3 qua API
# Chay: python scripts/gns3_auto_config.py
# =============================================================================

import sys

try:
    import requests
except ImportError:
    print("[LOI] Chay: pip install requests")
    sys.exit(1)

API = "http://localhost:3080/v2"
PROJECT_NAME = "SIEM_Lab_20Devices"
SIEM_IP = "192.168.1.100"   # Thay bang IP may Windows chay SIEM

session = requests.Session()
session.headers.update({"Content-Type": "application/json"})


def api_get(path):
    r = session.get(f"{API}{path}", timeout=10)
    r.raise_for_status()
    return r.json()


def api_post(path, payload):
    r = session.post(f"{API}{path}", json=payload, timeout=30)
    r.raise_for_status()
    return r.json() if r.text else {}


def get_project_id():
    for p in api_get("/projects"):
        if p.get("name") == PROJECT_NAME:
            return p["project_id"]
    print(f"[LOI] Khong tim thay project '{PROJECT_NAME}'.")
    print("      Hay chay scripts/gns3_topology_builder.py truoc.")
    sys.exit(1)


def send_console_command(pid, node_id, commands):
    """Gui lenh vao console cua node thong qua WebSocket (can websocket-client)."""
    try:
        from websocket import create_connection
    except ImportError:
        print("[WARN] Khong co websocket-client. Cannot auto-config qua console.")
        print("       Cai: pip install websocket-client")
        print("       Hoac cau hinh thu cong theo huong dan trong file .md")
        return False

    node = api_get(f"/projects/{pid}/nodes/{node_id}")
    console_url = node.get("console_url")
    if not console_url:
        print(f"[WARN] Node {node_id[:8]} khong co console_url")
        return False

    console_url = console_url.replace("ws://localhost:3080", "ws://localhost:3080")
    ws = create_connection(console_url, timeout=10)
    for cmd in commands:
        ws.send(cmd + "\n")
        import time
        time.sleep(0.3)
    ws.close()
    return True


def main():
    pid = get_project_id()
    nodes = api_get(f"/projects/{pid}/nodes")

    cisco_cmds = [
        "enable",
        "configure terminal",
        f"logging host {SIEM_IP}",
        "logging trap informational",
        "logging facility local0",
        "end",
        "write memory",
    ]

    configured = 0
    for n in nodes:
        name = n.get("name", "")
        ntype = n.get("node_type", "")
        if "router" in name.lower() or ntype == "dynamips":
            print(f"   Cau hinh syslog tren {name}...")
            if send_console_command(pid, n["node_id"], cisco_cmds):
                configured += 1

    print(f"[OK] Da cau hinh syslog tren {configured} router.")
    print(f"     SIEM IP: {SIEM_IP}")
    print()
    print("  Luu y: Neu auto-config that bai, hay cau hinh thu cong:")
    print("     enable -> configure terminal -> logging host " + SIEM_IP)
    print("     logging trap informational -> end -> write memory")


if __name__ == "__main__":
    main()
