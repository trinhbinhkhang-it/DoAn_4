# =============================================================================
# scripts/gns3_topology_builder.py  (PHIEN BAN CU - KICH BAN B / insider)
# ⚠️  DA THAY THE boi scripts/gns3_topology_builder_realistic.py (KICH BAN A)
#
# Script nay tao topology cu: Kali noi thang vao SW1 (khong dung thuc te).
# De tao topology DUNG THUC TE (Kali ngoai Internet -> Firewall -> DMZ/LAN),
# chay: python scripts/gns3_topology_builder_realistic.py
#
# Cai dat: pip install requests
# Chay cu: python scripts/gns3_topology_builder.py
# =============================================================================

import json
import sys
import time

try:
    import requests
except ImportError:
    print("[LOI] Thieu thu vien requests. Chay: pip install requests")
    sys.exit(1)

# -----------------------------------------------------------------------------
# Cau hinh
# -----------------------------------------------------------------------------
import os

GNS3_HOST = "http://localhost:3080"
API = f"{GNS3_HOST}/v2"
PROJECT_NAME = "SIEM_Lab_20Devices"

# IP may Windows chay SIEM (se cau hinh syslog tro ve day)
SIEM_IP = os.getenv("SIEM_IP", "192.168.1.100")

# Xac thuc GNS3 (neu co bat)
GNS3_USER = os.getenv("GNS3_USER", "admin")
GNS3_PASS = os.getenv("GNS3_PASS", "")

session = requests.Session()
session.headers.update({"Content-Type": "application/json"})
if GNS3_PASS:
    session.auth = (GNS3_USER, GNS3_PASS)


def api_get(path):
    r = session.get(f"{API}{path}", timeout=10)
    r.raise_for_status()
    return r.json()


def api_post(path, payload):
    r = session.post(f"{API}{path}", json=payload, timeout=30)
    if r.status_code >= 400:
        print(f"   [DEBUG] Payload: {payload}")
        print(f"   [DEBUG] Response: {r.text[:500]}")
    r.raise_for_status()
    return r.json() if r.text else {}


def api_delete(path):
    r = session.delete(f"{API}{path}", timeout=10)
    r.raise_for_status()


# -----------------------------------------------------------------------------
# 1. Kiem tra GNS3 server
# -----------------------------------------------------------------------------
def check_server():
    try:
        v = api_get("/version")
        print(f"[OK] GNS3 server: {v.get('version', '?')}")
    except Exception as e:
        print(f"[LOI] Khong ket noi duoc GNS3 tai {GNS3_HOST}: {e}")
        print("      Hay mo GNS3 GUI va dam bao Local server dang chay (port 3080).")
        sys.exit(1)


# -----------------------------------------------------------------------------
# 2. Lay danh sach templates
# -----------------------------------------------------------------------------
def list_templates():
    templates = api_get("/templates")
    result = []
    for t in templates:
        result.append({
            "id": t.get("template_id"),
            "name": t.get("name"),
            "type": t.get("template_type"),
        })
    return result


def find_template(templates, keywords, preferred_type=None):
    """Tim template theo tu khoa trong ten hoac loai."""
    for kw in keywords:
        for t in templates:
            if kw.lower() in (t["name"] or "").lower():
                if preferred_type is None or t["type"] == preferred_type:
                    return t
    return None


# -----------------------------------------------------------------------------
# 3. Tao project
# -----------------------------------------------------------------------------
def create_project():
    # Xoa project cu neu ton tai
    for p in api_get("/projects"):
        if p.get("name") == PROJECT_NAME:
            print(f"   Xoa project cu '{PROJECT_NAME}'...")
            api_delete(f"/projects/{p['project_id']}")

    p = api_post("/projects", {"name": PROJECT_NAME})
    pid = p.get("project_id")
    print(f"[OK] Da tao project: {PROJECT_NAME} (id={pid})")
    return pid


# -----------------------------------------------------------------------------
# 4. Tao node
# -----------------------------------------------------------------------------
def create_node(pid, template_id, name, x, y, node_type=None, extra=None):
    payload = {
        "template_id": template_id,
        "name": name,
        "x": x,
        "y": y,
        "compute_id": "local",        # bat buoc trong GNS3 2.2.x
        "node_type": node_type or "vpcs",  # bat buoc trong GNS3 2.2.x
    }
    if extra:
        payload.update(extra)
    n = api_post(f"/projects/{pid}/nodes", payload)
    return n.get("node_id")


# -----------------------------------------------------------------------------
# 5. Tao link (noi day)
# -----------------------------------------------------------------------------
def create_link(pid, node_a, port_a, node_b, port_b, adapter_a=0, adapter_b=0):
    # GNS3 2.2.61 dung adapter_number / port_number (khong phai adapter_id / port_id)
    payload = {
        "nodes": [
            {"node_id": node_a, "adapter_number": adapter_a, "port_number": port_a},
            {"node_id": node_b, "adapter_number": adapter_b, "port_number": port_b},
        ]
    }
    try:
        api_post(f"/projects/{pid}/links", payload)
        return True
    except Exception as e:
        print(f"   [WARN] Khong noi duoc {node_a[:8]}:{port_a} <-> {node_b[:8]}:{port_b}: {e}")
        return False


# -----------------------------------------------------------------------------
# 6. Build topology
# -----------------------------------------------------------------------------
def build_topology():
    check_server()

    templates = list_templates()
    print(f"[OK] Tim thay {len(templates)} templates:")
    for t in templates:
        print(f"   - {t['name']} ({t['type']})")

    # Tim cac template can thiet
    t_router = find_template(templates, ["cisco 7200", "cisco 3745", "cisco 1841", "router"], "dynamips")
    t_vpcs = find_template(templates, ["vpc", "pc"], "vpcs")
    t_cloud = find_template(templates, ["cloud"], "cloud")
    t_docker = find_template(templates, ["kali", "alpine", "ubuntu"], "docker")

    t_switch = find_template(templates, ["ethernet switch", "switch"], "ethernet_switch")

    if not t_vpcs:
        print("[LOI] Khong tim thay VPCS template. Hay kiem tra lai GNS3 installation.")
        sys.exit(1)
    if not t_switch:
        print("[LOI] Khong tim thay Ethernet switch template.")
        sys.exit(1)

    pid = create_project()

    nodes = {}
    links_count = 0

    # --- Tao Cloud (bridge ra mang that) ---
    if t_cloud:
        nodes["cloud"] = create_node(pid, t_cloud["id"], "Cloud-SIEM", 100, 100, node_type="cloud")
        print("   [+] Cloud-SIEM")

    # --- Tao Router ---
    if t_router:
        nodes["router"] = create_node(pid, t_router["id"], "R1-Office-Router", 400, 100, node_type="dynamips")
        print(f"   [+] R1-Office-Router ({t_router['name']})")
    else:
        print("   [WARN] Khong co Cisco template. Dung VPCS lam router.")
        nodes["router"] = create_node(pid, t_vpcs["id"], "R1-Office-Router", 400, 100, node_type="vpcs")

    # --- Tao Ubuntu Server (muc tieu tan cong) ---
    nodes["server"] = create_node(pid, t_vpcs["id"], "Ubuntu-Web-10.0.20.10", 700, 100, node_type="vpcs")
    print("   [+] Ubuntu-Web-10.0.20.10")

    # --- Tao Kali Attacker ---
    if t_docker:
        nodes["attacker"] = create_node(pid, t_docker["id"], "Kali-Attacker-10.0.30.10", 700, 400, node_type="docker")
        print(f"   [+] Kali-Attacker-10.0.30.10 ({t_docker['name']})")
    else:
        nodes["attacker"] = create_node(pid, t_vpcs["id"], "Kali-Attacker-10.0.30.10", 700, 400, node_type="vpcs")
        print("   [+] Kali-Attacker-10.0.30.10 (VPCS thay)")

    # --- Tao 4 Ethernet switch (moi switch 8 port -> tong 28 port) ---
    print("   Dang tao 4 Ethernet switch...")
    for s in range(1, 5):
        nodes[f"sw{s}"] = create_node(
            pid, t_switch["id"], f"SW{s}-Office", 300 + (s - 1) * 200, 250,
            node_type="ethernet_switch",
        )
        print(f"   [+] SW{s}-Office")

    # --- Tao 20 PC van phong ---
    print("   Dang tao 20 PC van phong...")
    for i in range(1, 21):
        col = (i - 1) % 10
        row = (i - 1) // 10
        x = 100 + col * 110
        y = 550 + row * 110
        nodes[f"pc{i}"] = create_node(pid, t_vpcs["id"], f"PC-{i:02d}", x, y, node_type="vpcs")
    print("   [+] Da tao 20 PC")

    # --- Noi day: suy lua chuoi 4 switch ---
    print("   Dang noi day...")
    # Uplink giua cac switch: SW1.port7 <-> SW2.port0, SW2.port7 <-> SW3.port0, ...
    if create_link(pid, nodes["sw1"], 7, nodes["sw2"], 0): links_count += 1
    if create_link(pid, nodes["sw2"], 7, nodes["sw3"], 0): links_count += 1
    if create_link(pid, nodes["sw3"], 7, nodes["sw4"], 0): links_count += 1

    # Cloud -> SW1.port0
    if "cloud" in nodes:
        if create_link(pid, nodes["cloud"], 0, nodes["sw1"], 0): links_count += 1

    # Router, Server, Attacker -> SW1 (port 1,2,3)
    if create_link(pid, nodes["router"], 0, nodes["sw1"], 1): links_count += 1
    if create_link(pid, nodes["server"], 0, nodes["sw1"], 2): links_count += 1
    if create_link(pid, nodes["attacker"], 0, nodes["sw1"], 3): links_count += 1

    # 20 PC phan bo vao cac switch con trong:
    # SW1: port 4,5,6 (3 PC: 1-3)
    # SW2: port 1..6 (6 PC: 4-9)
    # SW3: port 1..6 (6 PC: 10-15)
    # SW4: port 1..6 (6 PC: 16-21 -> chi co 20 PC nen 5 PC: 16-20)
    pc_index = 1
    for sw, ports in [("sw1", [4, 5, 6]), ("sw2", [1, 2, 3, 4, 5, 6]),
                      ("sw3", [1, 2, 3, 4, 5, 6]), ("sw4", [1, 2, 3, 4, 5, 6])]:
        for port in ports:
            if pc_index > 20:
                break
            if create_link(pid, nodes[f"sw{sw[-1]}"], port, nodes[f"pc{pc_index}"], 0):
                links_count += 1
            pc_index += 1

    print(f"[OK] Da tao {links_count} links")

    # --- Huong dan cau hinh syslog ---
    print()
    print("=" * 60)
    print("  TOPOLOGY DA TAO XONG!")
    print("=" * 60)
    print(f"  Project: {PROJECT_NAME}")
    print(f"  Nodes:   {len(nodes)}")
    print(f"  Links:   {links_count}")
    print()
    print("  CAC BUOC TIEP THEO:")
    print(f"  1. Trong GNS3, mo project '{PROJECT_NAME}'")
    print("  2. Right-click Router R1 -> Console -> cau hinh:")
    print(f"     enable")
    print(f"     configure terminal")
    print(f"     logging host {SIEM_IP}")
    print(f"     logging trap informational")
    print(f"     end")
    print(f"     write memory")
    print("  3. Right-click Ubuntu Server -> Console -> cau hinh IP 10.0.20.10")
    print("  4. Right-click Kali -> Console -> chay nmap/hydra")
    print("  5. Chay SIEM: start.bat -> http://localhost:8000/")
    print("=" * 60)


if __name__ == "__main__":
    build_topology()
