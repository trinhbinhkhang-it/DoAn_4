# =============================================================================
# src/siem_processor_redis.py - Redis queue -> Parse -> Classify -> PostgreSQL
# =============================================================================

import os, sys, json, time, signal
from datetime import datetime, timezone
from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

import redis
from src.syslog_parser import parse_syslog
from src.event_normalizer import normalize_event
from src.db_realtime import get_cursor, is_connected
from src.minio_storage import get_minio_storage
from src.discord_notifier import send_alert as discord_send_alert
from src.threat_intel import upsert_threat

REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
QUEUE = os.getenv("REDIS_QUEUE", "syslog-raw")
STATS_FILE = os.path.join(PROJECT_DIR, "data", "processed", "processor_stats.json")
os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)

running = True
processed = failed = 0
last_event_at = None


def save_stats(redis_ok=False):
    with open(STATS_FILE, "w", encoding="utf-8") as f:
        json.dump({"running": running, "processed_count": processed, "failed_count": failed,
                   "last_event_at": last_event_at, "database_connected": is_connected(),
                   "kafka_connected": redis_ok, "kafka_topic": QUEUE + " (Redis)",
                   "processor_running": running}, f, indent=2)


def shutdown(sig, frame):
    global running
    running = False


signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)


def map_device(event):
    try:
        with get_cursor() as cur:
            node = event.get("source_node") or ""
            ip = event.get("src_ip") or ""
            # 1. Theo source_node / hostname
            cur.execute("SELECT id FROM devices WHERE source_node=%s OR hostname=%s LIMIT 1", (node, node))
            row = cur.fetchone()
            # 2. Theo IP rieng [IP:...] tu simulator
            if not row and ip:
                cur.execute("SELECT id FROM devices WHERE ip_address=%s LIMIT 1", (ip,))
                row = cur.fetchone()
            return row["id"] if row else None
    except Exception:
        return None


def main():
    global processed, failed, last_event_at
    r = None
    for i in range(1, 11):
        try:
            r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True, socket_connect_timeout=3)
            r.ping(); break
        except Exception as e:
            print(f"[RETRY {i}/10] Redis: {e}"); time.sleep(2)
    if r is None:
        print("[WARN] Redis khong san sang"); return

    print(f"[Processor] Redis OK, DB={is_connected()}")
    last = time.time()
    while running:
        try:
            item = r.brpop(QUEUE, timeout=1)
            if not item:
                if time.time() - last >= 5: save_stats(True); last = time.time()
                continue
            raw = item[1]
            meta = json.loads(raw)
            parsed = parse_syslog(meta.get("raw_message", ""), meta.get("source_ip", ""), meta.get("received_at"))
            event = normalize_event(parsed, meta.get("source_ip", ""), meta)
            device_id = map_device(event)

            with get_cursor(commit=True) as cur:
                cur.execute(
                    "INSERT INTO events (event_id,timestamp_utc,source_ip,source_node,hostname,log_type,"
                    "facility,severity,src_ip,src_port,dst_ip,dst_port,action,status,uri,predicted_class,"
                    "confidence,reason,raw_message,metadata,device_id) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                    "ON CONFLICT (event_id) DO NOTHING",
                    (event["event_id"], event["timestamp_utc"], event["source_ip"],
                     event["source_node"], event["hostname"], event["log_type"],
                     event["facility"], event["severity"], event["src_ip"], event["src_port"],
                     event["dst_ip"], event["dst_port"], event["action"], event["status"],
                     event["uri"], event["predicted_class"], event["confidence"],
                     event["reason"], event["raw_message"], json.dumps(event["metadata"]), device_id))
            # ⭐ Tu dong nhan dang & ghi nhan nguon tan cong (thay vi them thu cong)
            try:
                if event.get("predicted_class") != "Normal":
                    threat = upsert_threat(event)
                    if threat:
                        print(f"[THREAT] {threat['ip']} | {threat['attack_count']} attacks | {event['predicted_class']}")
            except Exception as e:
                print(f"[WARN] Threat intel: {e}")

            # Gui canh bao qua Discord (thay Gmail)
            try:
                discord_send_alert(event)
            except Exception as e:
                print(f"[WARN] Discord alert: {e}")

            processed += 1
            last_event_at = event["timestamp_utc"]
            if processed % 10 == 0:
                print(f"[STATS] processed={processed} class={event['predicted_class']}")
        except Exception as e:
            failed += 1
            print(f"[ERROR] {e}")
    save_stats(False)
    print(f"[DONE] processed={processed} failed={failed}")


if __name__ == "__main__":
    main()
