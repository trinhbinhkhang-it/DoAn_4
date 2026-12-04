# =============================================================================
# src/siem_collector_redis.py - Collector UDP -> Redis queue (buffer)
# Ghi raw backup TRUOC, sau day Redis LPUSH, stats, graceful shutdown
# =============================================================================

import os, sys, json, time, signal, socket, threading
from datetime import datetime, timezone
from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

try:
    import redis
except ImportError:
    print("[LOI] pip install redis"); sys.exit(1)

HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
PORT = int(os.getenv("COLLECTOR_PORT", "1514"))
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
QUEUE = os.getenv("REDIS_QUEUE", "syslog-raw")

RAW_DIR = os.path.join(PROJECT_DIR, "data", "raw", "collected")
os.makedirs(RAW_DIR, exist_ok=True)
RAW_FILE = os.path.join(RAW_DIR, "siem_lab.log")
STATS_FILE = os.path.join(PROJECT_DIR, "data", "processed", "collector_stats.json")
os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)

running = True
received = forwarded = failed = 0
r = None


def write_raw(ts, ip, port, raw):
    line = f"{ts} [{ip}:{port}] {raw}\n"
    with open(RAW_FILE, "a", encoding="utf-8") as f:
        f.write(line); f.flush()


def write_stats():
    with open(STATS_FILE, "w", encoding="utf-8") as f:
        json.dump({"running": running, "collector_host": HOST, "collector_port": PORT,
                   "received_count": received, "forwarded_count": forwarded,
                   "failed_count": failed, "queue": QUEUE,
                   "last_update": datetime.now(timezone.utc).isoformat()}, f, indent=2)


def shutdown(sig, frame):
    global running
    running = False


signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)


def main():
    global received, forwarded, failed, r
    for i in range(1, 11):
        try:
            r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True, socket_connect_timeout=3)
            r.ping()
            print(f"[OK] Redis {REDIS_HOST}:{REDIS_PORT} queue={QUEUE}")
            break
        except Exception as e:
            print(f"[RETRY {i}/10] Redis: {e}")
            time.sleep(2)
    if r is None:
        print("[WARN] Redis khong san sang - van tiep tuc ghi raw backup")

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(1.0)
    s.bind((HOST, PORT))
    print(f"[Collector] UDP {HOST}:{PORT} -> Redis {QUEUE}")
    last = time.time()

    while running:
        try:
            data, addr = s.recvfrom(65535)
        except socket.timeout:
            if time.time() - last >= 10: write_stats(); last = time.time()
            continue
        except OSError as e:
            if running: print(f"[ERROR] {e}")
            break

        ts = datetime.now(timezone.utc).isoformat()
        ip, p = addr[0], addr[1]
        raw = data.decode("utf-8", errors="replace").rstrip("\r\n")

        write_raw(ts, ip, p, raw)  # 1. raw truoc
        received += 1

        msg = {"received_at": ts, "source_ip": ip, "source_port": p,
               "raw_message": raw, "collector_port": PORT}
        if r:
            try:
                r.lpush(QUEUE, json.dumps(msg, ensure_ascii=False))  # 2. Redis
                forwarded += 1
            except Exception as e:
                failed += 1
                print(f"[ERROR] Redis push: {e}")

        if received % 50 == 0:
            print(f"[STATS] received={received} forwarded={forwarded} failed={failed}")

    s.close(); write_stats()
    print(f"[DONE] received={received} forwarded={forwarded} failed={failed}")


if __name__ == "__main__":
    main()
