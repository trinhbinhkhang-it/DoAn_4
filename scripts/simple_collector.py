# =============================================================================
# scripts/simple_collector.py
# Collector Syslog UDP/514 don gian - ghi log vao file
# khong can Kafka/PostgreSQL - chay ngay duoc
# Chay: python scripts/simple_collector.py
# =============================================================================

import socket
import os
from datetime import datetime, timezone

OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "raw", "collected")
os.makedirs(OUT_DIR, exist_ok=True)

HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
PORT = int(os.getenv("COLLECTOR_PORT", "514"))  # Mac dinh 514; doi thanh 1514 neu bi chiem

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((HOST, PORT))
print(f"[Collector] Lắng nghe UDP {HOST}:{PORT} ...")
print(f"[Collector] Ghi log vào: {OUT_DIR}")

count = 0
while True:
    try:
        data, addr = sock.recvfrom(65535)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = data.decode("utf-8", errors="replace").strip()
        src_ip = addr[0]
        with open(os.path.join(OUT_DIR, "siem_lab.log"), "a", encoding="utf-8") as f:
            f.write(f"{ts} [{src_ip}] {line}\n")
        count += 1
        if count % 10 == 0:
            print(f"[Collector] Đã nhận {count} dòng log ...")
    except KeyboardInterrupt:
        print(f"\n[Collector] Dừng. Tổng: {count} dòng.")
        break
