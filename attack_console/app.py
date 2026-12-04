# =============================================================================
# attack_console/app.py - GUI dieu khien tan cong + KIEM THU + SERVER LOG
# Chay: uvicorn attack_console.app:app --host 0.0.0.0 --port 5000
# Truy cap: http://localhost:5000 (Kali) | http://localhost:5001 (Server)
# =============================================================================

import os
import socket
import time
import threading
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

SIEM_HOST = os.getenv("SIEM_HOST", "127.0.0.1")
SIEM_PORT = int(os.getenv("SIEM_PORT", "1514"))
TARGET_IP = os.getenv("TARGET_IP", "10.0.20.10")
ATTACKER_IP = os.getenv("ATTACKER_IP", "203.0.113.50")

app = FastAPI(title="SIEM Attack Console")

# Trang thái server log realtime
server_running = False
server_thread = None
server_count = 0


def send_log(tag, message, log_type="ATTACK"):
    """
    Gui log ve SIEM. log_type: ATTACK | TEST | NORMAL
    SIEM se doc prefix de phan biet log kiem thu vs tan cong that.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prefix = f"[{log_type}]"
    line = f"{ts} {prefix} {tag}: {message}\n"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(line.encode("utf-8"), (SIEM_HOST, SIEM_PORT))
    s.close()


ATTACKS = {
    "nmap": {
        "name": "Nmap Port Scan", "icon": "fa-radar", "color": "#d97706",
        "class": "Scan/Probe", "mitre": "T1595",
        "logs": ["nmap: Starting Nmap 7.92 scan at {a} against {t}",
                 "nmap: Scanning {t} ports 22,80,443,3306",
                 "firewall: DROP TCP connection {a}->{t}:22 (port scan detected)",
                 "nmap: Nmap scan report for {t}: 22/tcp open ssh, 80/tcp open http"],
    },
    "ssh_brute": {
        "name": "SSH Brute Force", "icon": "fa-key", "color": "#dc2626",
        "class": "Real Attack", "mitre": "T1110",
        "logs": ["sshd: Failed password for invalid user admin from {a} port 40001",
                 "sshd: Failed password for invalid user test from {a} port 40002",
                 "sshd: Failed password for root from {a} port 40003",
                 "sshd: Accepted password for test from {a} (brute force success)"],
    },
    "sqli": {
        "name": "SQL Injection", "icon": "fa-database", "color": "#dc2626",
        "class": "Real Attack", "mitre": "T1190",
        "logs": ['apache: {a} - - "GET /login.php?id=1%27 OR 1=1 HTTP/1.1" 200',
                 'apache: {a} - - "GET /login.php?id=1 UNION SELECT user,password FROM users HTTP/1.1" 200'],
    },
    "lfi": {
        "name": "Local File Inclusion", "icon": "fa-file-code", "color": "#dc2626",
        "class": "Real Attack", "mitre": "T1190",
        "logs": ['apache: {a} - - "GET /page=../../../../etc/passwd HTTP/1.1" 200',
                 'apache: {a} - - "GET /page=../../../windows/win.ini HTTP/1.1" 200'],
    },
    "xss": {
        "name": "Cross-Site Scripting", "icon": "fa-code", "color": "#dc2626",
        "class": "Real Attack", "mitre": "T1190",
        "logs": ['apache: {a} - - "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200',
                 'apache: {a} - - "GET /comment?body=<img src=x onerror=alert(1)> HTTP/1.1" 200'],
    },
    "hydra": {
        "name": "Hydra SSH Attack", "icon": "fa-user-lock", "color": "#dc2626",
        "class": "Real Attack", "mitre": "T1110",
        "logs": ["hydra: Hydra v9.5 starting, 4 tasks, target {t}",
                 "sshd: Failed password for testuser from {a} port 40101",
                 "sshd: Failed password for testuser from {a} port 40102",
                 "hydra: [40101,ssh] login: testuser password: password123"],
    },
}

# Log KIEM THU (danh dau [TEST]) - SIEM se phan biet khong bao dong
TEST_LOGS = {
    "test_ping": {
        "name": "Test Ping / Heartbeat", "icon": "fa-heartbeat", "color": "#0ea5e9",
        "logs": ["healthcheck: ping from {a} to {t} - OK",
                 "system,info test syslog tu router"],
    },
    "test_scan": {
        "name": "Test Scan (duoc phep)", "icon": "fa-shield-check", "color": "#0ea5e9",
        "logs": ["nmap: AUTHORIZED TEST - internal vulnerability scan by admin",
                 "firewall,info test scan allowed from 10.0.10.2"],
    },
    "test_login": {
        "name": "Test Login hop le", "icon": "fa-user-check", "color": "#0ea5e9",
        "logs": ["sshd: Accepted password for admin from 10.0.10.2 (authorized test)",
                 "system,info user admin logged in via ssh - TEST"],
    },
}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {
        "request": request, "attacks": ATTACKS, "tests": TEST_LOGS,
        "siem_host": SIEM_HOST, "siem_port": SIEM_PORT,
        "target_ip": TARGET_IP, "attacker_ip": ATTACKER_IP,
        "server_running": server_running,
    })


@app.post("/attack/{attack_type}")
async def run_attack(attack_type: str):
    if attack_type not in ATTACKS:
        return JSONResponse({"ok": False, "error": "Khong ton tai"}, status_code=404)
    atk = ATTACKS[attack_type]
    for tmpl in atk["logs"]:
        send_log("Kali-Attacker", tmpl.format(a=ATTACKER_IP, t=TARGET_IP), "ATTACK")
        time.sleep(0.1)
    return {"ok": True, "attack": atk["name"], "type": "ATTACK",
            "class": atk["class"], "mitre": atk["mitre"],
            "logs_sent": len(atk["logs"]), "siem": f"{SIEM_HOST}:{SIEM_PORT}"}


@app.post("/test/{test_type}")
async def run_test(test_type: str):
    if test_type not in TEST_LOGS:
        return JSONResponse({"ok": False, "error": "Khong ton tai"}, status_code=404)
    t = TEST_LOGS[test_type]
    for tmpl in t["logs"]:
        send_log("Test-Agent", tmpl.format(a=ATTACKER_IP, t=TARGET_IP), "TEST")
        time.sleep(0.1)
    return {"ok": True, "test": t["name"], "type": "TEST",
            "logs_sent": len(t["logs"]), "siem": f"{SIEM_HOST}:{SIEM_PORT}"}


# ---- Server log realtime ----
NORMAL_MSGS = [
    "sshd: Accepted password for admin from 10.0.1.{i}",
    "system,info user admin logged in from 10.0.1.{i} via ssh",
    "apache: 10.0.1.{i} GET /index.php 200 OK",
    "kernel: eth0 link up on PC-{i:02d}",
]


def server_loop():
    global server_count
    import random
    while server_running:
        i = random.randint(1, 20)
        msg = random.choice(NORMAL_MSGS).format(i=i)
        send_log(f"PC-{i:02d}", msg, "NORMAL")
        server_count += 1
        time.sleep(1)


@app.post("/server/start")
async def server_start():
    global server_running, server_thread
    if server_running:
        return {"ok": True, "status": "already running", "count": server_count}
    server_running = True
    server_thread = threading.Thread(target=server_loop, daemon=True)
    server_thread.start()
    return {"ok": True, "status": "started", "siem": f"{SIEM_HOST}:{SIEM_PORT}"}


@app.post("/server/stop")
async def server_stop():
    global server_running
    server_running = False
    return {"ok": True, "status": "stopped", "total_logs": server_count}


@app.get("/server/status")
async def server_status():
    return {"running": server_running, "total_logs": server_count}


@app.get("/health")
async def health():
    return {"status": "ok", "service": "attack-console", "siem": f"{SIEM_HOST}:{SIEM_PORT}"}
