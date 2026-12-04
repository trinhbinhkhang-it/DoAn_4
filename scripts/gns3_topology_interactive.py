# =============================================================================
# scripts/gns3_topology_interactive.py
# Topology GNS3 TUONG TAC:
#   - Node Kali --> web Attack Console (http://localhost:5000)
#   - Node Server --> web Server Console (http://localhost:5001)
#   - Internet --> Router/FW --> Ubuntu-Web + 20 PC --> tat ca day log ve SIEM
#
# Chay: python scripts/gns3_topology_interactive.py
# =============================================================================

import os
import sys
try:
    import requests
except ImportError:
    print("[LOI] pip install requests"); sys.exit(1)

API = "http://localhost:3080/v2"
PROJECT_NAME = "SIEM_Interactive_Lab"
SIEM_IP = os.getenv("SIEM_IP", "127.0.0.1")
SIEM_PORT = int(os.getenv("SIEM_PORT", "1514"))

session = requests.Session()
session.headers.update({"Content-Type": "application/json"})


def api_get(p):
    r = session.get(f"{API}{p}", timeout=10); r.raise_for_status(); return r.json()


def api_post(p, data):
    r = session.post(f"{API}{p}", json=data, timeout=30)
    if r.status_code >= 400:
        print(f"   [DEBUG] {data} -> {r.text[:300]}")
    r.raise_for_status()
    return r.json() if r.text else {}


def api_delete(p):
    r = session.delete(f"{API}{p}", timeout=10); r.raise_for_status()


def find_t(templates, keys, ttype=None):
    for kw in keys:
        for t in templates:
            if kw.lower() in (t.get("name") or "").lower():
                if ttype is None or t.get("template_type") == ttype:
                    t["id"] = t.get("template_id") or t.get("id")
                    return t
    return None


def node(pid, t, name, x, y, ntype, extra=None):
    p = {"template_id": t["id"], "name": name, "x": x, "y": y,
         "compute_id": "local", "node_type": ntype}
    if extra: p.update(extra)
    return api_post(f"/projects/{pid}/nodes", p).get("node_id")


def link(pid, a, pa, b, pb):
    p = {"nodes": [{"node_id": a, "adapter_number": 0, "port_number": pa},
                   {"node_id": b, "adapter_number": 0, "port_number": pb}]}
    try:
        api_post(f"/projects/{pid}/links", p); return True
    except Exception as e:
        print(f"   [WARN] Link {pa}<->{pb}: {e}"); return False


def main():
    print(f"[1] GNS3: {api_get('/version').get('version')}")
    ts = api_get("/templates")
    t_cloud = find_t(ts, ["cloud"], "cloud")
    t_vpcs = find_t(ts, ["vpcs", "pc"], "vpcs")
    t_switch = find_t(ts, ["ethernet switch", "switch"], "ethernet_switch")
    t_docker = find_t(ts, ["kali", "ubuntu", "alpine"], "docker")

    for p in api_get("/projects"):
        if p["name"] == PROJECT_NAME:
            api_delete(f"/projects/{p['project_id']}")
            print("   Xoa project cu...")

    pid = api_post("/projects", {"name": PROJECT_NAME}).get("project_id")
    print(f"[2] Tao project '{PROJECT_NAME}'")

    nodes = {}
    links = 0

    # Cloud Internet + Cloud SIEM
    if t_cloud:
        nodes["internet"] = node(pid, t_cloud, "Internet-Cloud", 100, 100, "cloud")
        nodes["siem"] = node(pid, t_cloud, "Cloud-SIEM", 100, 500, "cloud")
        print("   [+] Internet-Cloud + Cloud-SIEM")

    # Router/FW
    nodes["fw"] = node(pid, t_vpcs, "FW-Edge-Router", 400, 100, "vpcs")
    print("   [+] FW-Edge-Router")

    # Ubuntu-Web
    if t_docker:
        nodes["ubuntu"] = node(pid, t_docker, "Ubuntu-Web", 700, 100, "docker")
    else:
        nodes["ubuntu"] = node(pid, t_vpcs, "Ubuntu-Web", 700, 100, "vpcs")
    print("   [+] Ubuntu-Web")

    # Server manager + 20 PC
    nodes["sw"] = node(pid, t_switch, "SW-LAN", 700, 400, "ethernet_switch")
    nodes["server"] = node(pid, t_vpcs, "Server-Console-20PC", 950, 400, "vpcs")
    print("   [+] SW-LAN + Server-Console-20PC")
    for i in range(1, 21):
        nodes[f"pc{i}"] = node(pid, t_vpcs, f"PC-{i:02d}",
                              100+(i-1)%10*110, 650+(i-1)//10*110, "vpcs")
    print("   [+] 20 PC")

    # Kali (ngoai Internet)
    nodes["kali"] = node(pid, t_vpcs, "Kali-Console-Attacker", 100, 300, "vpcs")
    print("   [+] Kali-Console-Attacker (NGOAI Internet)")

    # Links
    print("[3] Noi day...")
    if "internet" in nodes and link(pid, nodes["kali"], 0, nodes["internet"], 0): links += 1
    if "internet" in nodes and link(pid, nodes["internet"], 1, nodes["fw"], 0): links += 1
    if link(pid, nodes["fw"], 1, nodes["ubuntu"], 0): links += 1
    if link(pid, nodes["fw"], 2, nodes["sw"], 0): links += 1
    if link(pid, nodes["server"], 0, nodes["sw"], 1): links += 1
    for i in range(1, 8):
        if link(pid, nodes[f"pc{i}"], 0, nodes["sw"], i+1): links += 1
    if "siem" in nodes and link(pid, nodes["siem"], 0, nodes["fw"], 3): links += 1

    print(f"[OK] {len(nodes)} nodes, {links} links")
    print()
    print("=" * 60)
    print("  TOPOLOGY TUONG TAC DA TAO")
    print("=" * 60)
    print("  Kali (NGOAI Internet) -> Internet-Cloud -> FW -> Ubuntu + LAN")
    print("  Tat ca log ve Cloud-SIEM -> SIEM")
    print()
    print("  CACH DUNG:")
    print("  1. Bat SIEM:  start.bat  -> http://localhost:8000/")
    print("  2. Bat Console: uvicorn attack_console.app:app --port 5000")
    print("     -> http://localhost:5000/ (chon Tan cong / Kiem thu / Server)")
    print(f"  3. SIEM nhan log tai {SIEM_IP}:{SIEM_PORT}")
    print("=" * 60)


if __name__ == "__main__":
    main()
