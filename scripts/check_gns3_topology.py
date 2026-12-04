import requests

API = "http://localhost:3080/v2"
projects = requests.get(f"{API}/projects").json()
for p in projects:
    print(f"Project: {p['name']}")
    nodes = requests.get(f"{API}/projects/{p['project_id']}/nodes").json()
    links = requests.get(f"{API}/projects/{p['project_id']}/links").json()
    print(f"  Nodes: {len(nodes)} | Links: {len(links)}")
    for n in nodes:
        print(f"    - {n['name']} ({n.get('node_type')})")
