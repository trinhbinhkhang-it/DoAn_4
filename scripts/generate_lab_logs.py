# =============================================================================
# scripts/generate_lab_logs.py
# Sinh log mô phỏng 20 thiet bi van phong + router + attacker
# gui ve SIEM qua UDP port 514 (localhost)
# tuong duong voi viec cac thiet bi GNS3 gui syslog
#
# Chay: python scripts/generate_lab_logs.py
# Chay lien tuc (60s): python scripts/generate_lab_logs.py --loop 60
# =============================================================================

import socket
import time
import random
import sys
from datetime import datetime, timezone

import os

# Trong Docker, dung host.docker.internal de tro ve may Windows (moi Docker Desktop)
# Tren may Windows chay truc tiep: mac dinh 127.0.0.1
SIEM_HOST = os.getenv("SIEM_HOST", "127.0.0.1")
SIEM_PORT = int(os.getenv("SIEM_PORT", "514"))

DEVICES = [f"10.0.1.{i}" for i in range(1, 21)]
ROUTER = "10.0.10.1"
UBUNTU = "10.0.20.10"
ATTACKER = "10.0.30.10"

# Cac mau log
NORMAL_LOGS = [
    "sshd[1234]: Accepted password for admin from {ip} port 54321",
    "system,info,account user admin logged in from {ip} via ssh",
    "apache: 10.0.1.10 - - [30/Nov/2026:09:00:00 +0000] \"GET /index.php HTTP/1.1\" 200",
    "kernel: eth0: link up",
    "system,info log rule added by ssh:admin@10.0.10.2",
]

SCAN_LOGS = [
    "firewall,info DROP ATT-LAN-DROP: {ip} -> 10.0.10.20 ping",
    "nmap: Starting Nmap 7.92 at {ip} targeting 10.0.20.10",
    "firewall,info port scan detected from {ip}: 22,80,443",
]

ATTACK_LOGS = [
    "sshd[5678]: Failed password for invalid user test from {ip} port 40000",
    "apache: {ip} - - [30/Nov/2026:09:00:26 +0000] \"GET /login.php?id=1' OR '1'='1 HTTP/1.1\" 200",
    "apache: {ip} - - [30/Nov/2026:09:00:29 +0000] \"GET /page=../../../../etc/passwd HTTP/1.1\" 200",
    "apache: {ip} - - [30/Nov/2026:09:00:32 +0000] \"GET /search?q=<script>alert(1)</script> HTTP/1.1\" 200",
]


def send_syslog(sock, tag, message):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{ts} {tag}: {message}\n"
    sock.sendto(line.encode("utf-8"), (SIEM_HOST, SIEM_PORT))


def generate_batch(sock):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Dang gui log mau ve {SIEM_HOST}:{SIEM_PORT} ...")
    count = 0

    # 20 thiet bi van phong - log binh thuong
    for ip in DEVICES:
        for _ in range(3):
            msg = random.choice(NORMAL_LOGS).format(ip=ip)
            send_syslog(sock, f"device-{ip}", msg)
            count += 1

    # Router - log scan/phat hien
    for _ in range(5):
        msg = random.choice(SCAN_LOGS).format(ip=random.choice(DEVICES))
        send_syslog(sock, "MikroTik-CHR", msg)
        count += 1

    # Ubuntu server - log tan cong
    for _ in range(8):
        msg = random.choice(ATTACK_LOGS).format(ip=ATTACKER)
        send_syslog(sock, "Ubuntu-Web", msg)
        count += 1

    # Kali attacker - log tan cong
    for _ in range(3):
        msg = random.choice(ATTACK_LOGS).format(ip=ATTACKER)
        send_syslog(sock, "Kali-Attacker", msg)
        count += 1

    print(f"[OK] Da gui {count} dong log.")
    return count


def main():
    interval = None
    if "--loop" in sys.argv:
        try:
            idx = sys.argv.index("--loop")
            interval = int(sys.argv[idx + 1])
        except (IndexError, ValueError):
            interval = 60

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    if interval:
        print(f"[INFO] Che do lap: moi {interval} giay gui mot batch. Nhan Ctrl+C de dung.")
        while True:
            try:
                generate_batch(sock)
                time.sleep(interval)
            except KeyboardInterrupt:
                print("\n[INFO] Da dung.")
                break
    else:
        generate_batch(sock)

    sock.close()


if __name__ == "__main__":
    main()
