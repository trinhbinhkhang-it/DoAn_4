import requests

API = "http://localhost:3080/v2"

# Xoa project cu
for p in requests.get(f"{API}/projects").json():
    if p["name"] == "SIEM_Lab_20Devices":
        requests.delete(f"{API}/projects/{p['project_id']}")
        print("Da xoa project cu SIEM_Lab_20Devices")

# Doi ten project realistic
for p in requests.get(f"{API}/projects").json():
    if p["name"] == "SIEM_Lab_Realistic":
        requests.put(f"{API}/projects/{p['project_id']}", json={"name": "SIEM_Lab_20Devices"})
        print("Da doi ten SIEM_Lab_Realistic -> SIEM_Lab_20Devices")

print("--- Projects hien co ---")
for p in requests.get(f"{API}/projects").json():
    print(p["name"])
