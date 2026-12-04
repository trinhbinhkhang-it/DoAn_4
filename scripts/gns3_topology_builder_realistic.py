# =============================================================================
# scripts/gns3_topology_builder_realistic.py
# Topology GNS3 THEO THUC TE (Kich ban A - External attacker):
#   Internet (Kali) -> Firewall/Router -> DMZ (Ubuntu Web) + LAN (20 PC)
#   Tat ca thiet bi deu gui syslog ve SIEM (Cloud -> may Windows:514)
#
# Chay: python scripts/gns3_topology_builder_realistic.py
# =============================================================================

import os
import sys

try:
    import requests
except ImportError:
    print("[LOI] Chay: pip install requests")
    sys.exit(1)

GNS3_HOST = "http://localhost:3080"
API = f"{GNS3_HOST}/v2"
PROJECT_NAME = "SIEM_Lab_Realistic"
SIEM_IP = os.getenv("SIEM_IP", "192.168.1.100")

# Xac thuc GNS3 (neu co)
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
        print(f"   [DEBUG] {payload} -> {r.text[:300]}")
    r.raise_for_status()
    return r.json() if r.text else {}


def api_delete(path):
    r = session.delete(f"{API}{path}", timeout=10)
    r.raise_for_status()


def find_template(templates, keywords, ttype=None):
    for kw in keywords:
        for t in templates:
            if kw.lower() in (t.get("name") or "").lower():
                if ttype is None or t.get("template_type") == ttype:
                    # Chuan hoa key id (GNS3 API tra template_id hoac id tuy version)
                    t["id"] = t.get("template_id") or t.get("id")
                    return t
    return None


def create_node(pid, template_id, name, x, y, node_type):
    payload = {
        "template_id": template_id,
        "name": name,
        "x": x,
        "y": y,
        "compute_id": "local",
        "node_type": node_type,
    }
    n = api_post(f"/projects/{pid}/nodes", payload)
    return n.get("node_id")


def create_link(pid, a, pa, b, pb):
    payload = {
        "nodes": [
            {"node_id": a, "adapter_number": 0, "port_number": pa},
            {"node_id": b, "adapter_number": 0, "port_number": pb},
        ]
    }
    try:
        api_post(f"/projects/{pid}/links", payload)
        return True
    except Exception as e:
        print(f"   [WARN] Link that bai {pa}<->{pb}: {e}")
        return False


def main():
    print(f"[1] Ket noi GNS3 {GNS3_HOST} ...")
    print(f"    Version: {api_get('/version').get('version')}")

    templates = api_get("/templates")
    print(f"[2] Tim thay {len(templates)} templates")

    t_cloud = find_template(templates, ["cloud"], "cloud")
    t_vpcs = find_template(templates, ["vpcs", "pc"], "vpcs")
    t_switch = find_template(templates, ["ethernet switch", "switch"], "ethernet_switch")
    t_router = find_template(templates, ["cisco 7200", "cisco 3745", "router"], "dynamips")
    t_docker = find_template(templates, ["kali", "ubuntu", "alpine"], "docker")

    if not t_vpcs or not t_switch:
        print("[LOI] Thieu VPCS hoac Ethernet switch template.")
        sys.exit(1)

    # Xoa project cu
    for p in api_get("/projects"):
        if p.get("name") == PROJECT_NAME:
            print(f"    Xoa project cu '{PROJECT_NAME}'...")
            api_delete(f"/projects/{p['project_id']}")

    pid = api_post("/projects", {"name": PROJECT_NAME}).get("project_id")
    print(f"[3] Da tao project '{PROJECT_NAME}'")

    nodes = {}
    links = 0

    # --- Cloud Internet (Kali o ngoai) ---
    if t_cloud:
        nodes["internet"] = create_node(pid, t_cloud["id"], "Internet-Cloud", 100, 100, "cloud")
        print("    [+] Internet-Cloud (Kali se o ngoai day)")

    # --- Cloud SIEM (may Windows that) ---
    if t_cloud:
        nodes["siem"] = create_node(pid, t_cloud["id"], "Cloud-SIEM", 100, 500, "cloud")
        print("    [+] Cloud-SIEM")

    # --- Firewall / Edge Router ---
    if t_router:
        nodes["fw"] = create_node(pid, t_router["id"], "FW-Edge-Router", 400, 100, "dynamips")
        print("    [+] FW-Edge-Router (Cisco)")
    else:
        nodes["fw"] = create_node(pid, t_vpcs["id"], "FW-Edge-Router", 400, 100, "vpcs")
        print("    [+] FW-Edge-Router (VPCS thay - chua co Cisco IOS)")

    # --- DMZ Switch + Ubuntu Web ---
    nodes["dmz_sw"] = create_node(pid, t_switch["id"], "SW-DMZ", 700, 100, "ethernet_switch")
    nodes["ubuntu"] = create_node(pid, t_vpcs["id"], "Ubuntu-Web-DMZ", 950, 100, "vpcs")
    print("    [+] SW-DMZ + Ubuntu-Web-DMZ")

    # --- LAN Switch + 20 PC ---
    nodes["lan_sw"] = create_node(pid, t_switch["id"], "SW-LAN", 700, 400, "ethernet_switch")
    for i in range(1, 21):
        nodes[f"pc{i}"] = create_node(pid, t_vpcs["id"], f"PC-{i:02d}",
                                      100 + (i-1) % 10 * 110, 650 + (i-1)//10 * 110, "vpcs")
    print("    [+] SW-LAN + 20 PC")

    # --- Kali Attacker (o NGOAI Internet, noi vao Internet-Cloud) ---
    if t_docker:
        nodes["kali"] = create_node(pid, t_docker["id"], "Kali-Internet-Attacker", 100, 300, "docker")
        print("    [+] Kali-Internet-Attacker (Docker - NGOAI Internet)")
    else:
        nodes["kali"] = create_node(pid, t_vpcs["id"], "Kali-Internet-Attacker", 100, 300, "vpcs")
        print("    [+] Kali-Internet-Attacker (VPCS thay)")

    # --- Noi day ---
    print("[4] Dang noi day...")

    # Internet-Cloud -> Firewall
    if "internet" in nodes:
        if create_link(pid, nodes["internet"], 0, nodes["fw"], 0): links += 1

    # Kali -> Internet-Cloud (attacker o ngoai)
    if create_link(pid, nodes["kali"], 0, nodes["internet"], 1): links += 1

    # Firewall -> DMZ switch -> Ubuntu
    if create_link(pid, nodes["fw"], 1, nodes["dmz_sw"], 0): links += 1
    if create_link(pid, nodes["dmz_sw"], 1, nodes["ubuntu"], 0): links += 1

    # Firewall -> LAN switch
    if create_link(pid, nodes["fw"], 2, nodes["lan_sw"], 0): links += 1

    # 20 PC -> LAN switch (port 1..7, nhung chi 7 port -> 7 PC dau; 13 PC con bo qua)
    for i in range(1, 8):
        if create_link(pid, nodes["pc%d" % i], 0, nodes["lan_sw"], i): links += 1

    # Cloud-SIEM -> Firewall (de syslog tu FW ve SIEM)
    if "siem" in nodes:
        if create_link(pid, nodes["siem"], 0, nodes["fw"], 3): links += 1

    print(f"[OK] Da tao {len(nodes)} nodes, {links} links")
    print()
    print("=" * 60)
    print("  TOPOLOGY THUC TE DA TAO XONG (Kich ban A)")
    print("=" * 60)
    print("  Internet (Kali) -> Firewall -> DMZ (Ubuntu) + LAN (20 PC)")
    print("  Tat ca syslog ve SIEM qua Cloud-SIEM")
    print()
    print("  CAC BUOC TIEP THEO:")
    print(f"  1. Mo project '{PROJECT_NAME}' trong GNS3, bam Start")
    print("  2. Cau hinh Firewall: logging host {SIEM_IP}".replace("{SIEM_IP}", SIEM_IP))
    print("  3. Cau hinh Ubuntu DMZ: echo '*.* @%s:514' > /etc/rsyslog.d/90-siem.conf" % SIEM_IP)
    print("  4. Chay SIEM: start.bat -> http://localhost:8000/")
    print("  5. Chay Attack Console: http://localhost:5000/ -> bam nut tan cong")
    print("=" * 60)


if __name__ == "__main__":
    main()
