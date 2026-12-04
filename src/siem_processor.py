# =============================================================================
# src/siem_processor.py - Kafka consumer → Parse → Classify → PostgreSQL + MinIO
# =============================================================================

import os
import sys
import json
import time
import signal
import socket
from datetime import datetime, timezone

from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

try:
    from kafka import KafkaConsumer
except ImportError:
    KafkaConsumer = None

from src.syslog_parser import parse_syslog
from src.event_normalizer import normalize_event
from src.db_realtime import get_cursor, get_conn, is_connected
from src.minio_storage import get_minio_storage

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")
KAFKA_GROUP_ID = os.getenv("KAFKA_GROUP_ID", "siem-processor-group")
STATS_FILE = os.path.join(PROJECT_DIR, "data", "processed", "processor_stats.json")
os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)

running = True
processed_count = 0
failed_count = 0
last_event_at = None


def save_stats(kafka_ok=False):
    data = {
        "running": running,
        "processed_count": processed_count,
        "failed_count": failed_count,
        "last_event_at": last_event_at,
        "database_connected": is_connected(),
        "kafka_connected": kafka_ok,
        "kafka_topic": KAFKA_TOPIC_RAW,
        "kafka_group": KAFKA_GROUP_ID,
    }
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, STATS_FILE)


def map_device(event):
    """Map event -> device_id theo: source_node/hostname > source_ip > device_type."""
    try:
        with get_cursor() as cur:
            node = event.get("source_node") or event.get("hostname") or ""
            ip = event.get("source_ip") or ""
            cur.execute(
                "SELECT id FROM devices WHERE source_node = %s OR hostname = %s LIMIT 1",
                (node, node),
            )
            row = cur.fetchone()
            if not row and ip:
                cur.execute("SELECT id FROM devices WHERE ip_address = %s LIMIT 1", (ip,))
                row = cur.fetchone()
            if not row and ip and ip.startswith("127."):
                cur.execute("SELECT id FROM devices WHERE device_type = 'router' LIMIT 1")
                row = cur.fetchone()
            return row["id"] if row else None
    except Exception:
        return None


def insert_event(event, device_id):
    with get_cursor(commit=True) as cur:
        cur.execute(
            """
            INSERT INTO events (
                event_id, timestamp_utc, source_ip, source_node, hostname, log_type,
                facility, severity, src_ip, src_port, dst_ip, dst_port, action, status, uri,
                predicted_class, confidence, reason, raw_message, metadata, device_id
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (event_id) DO NOTHING
            """,
            (
                event["event_id"], event["timestamp_utc"], event["source_ip"],
                event["source_node"], event["hostname"], event["log_type"],
                event["facility"], event["severity"], event["src_ip"], event["src_port"],
                event["dst_ip"], event["dst_port"], event["action"], event["status"], event["uri"],
                event["predicted_class"], event["confidence"], event["reason"],
                event["raw_message"], json.dumps(event["metadata"]), device_id,
            ),
        )
        if device_id:
            cur.execute(
                "UPDATE devices SET total_events=total_events+1, "
                "alert_events=alert_events+%s, last_seen=NOW() WHERE id=%s",
                (1 if event["predicted_class"] != "Normal" else 0, device_id),
            )


def save_raw_minio(event):
    try:
        minio = get_minio_storage()
        if minio:
            day = datetime.now(timezone.utc).strftime("%Y/%m/%d")
            name = f"raw/{day}/{event['event_id']}.json"
            minio.upload_json_event(name, event)
    except Exception:
        pass


def signal_handler(signum, frame):
    global running
    running = False


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)


def main():
    global processed_count, failed_count, last_event_at

    if KafkaConsumer is None:
        print("[FATAL] kafka-python chua cai: pip install kafka-python")
        return

    consumer = None
    for attempt in range(1, 11):
        try:
            consumer = KafkaConsumer(
                KAFKA_TOPIC_RAW,
                bootstrap_servers=KAFKA_BOOTSTRAP,
                group_id=KAFKA_GROUP_ID,
                auto_offset_reset="earliest",
                enable_auto_commit=True,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                consumer_timeout_ms=1000,
            )
            print(f"[OK] Kafka connected, topic={KAFKA_TOPIC_RAW}, group={KAFKA_GROUP_ID}")
            break
        except Exception as e:
            print(f"[RETRY {attempt}/10] Kafka: {e}")
            time.sleep(3)

    if consumer is None:
        print("[WARN] Khong ket noi Kafka. Processor van chay de cap nhat stats.")
        while running:
            save_stats(kafka_ok=False)
            time.sleep(5)
        return

    print(f"[Processor] DB connected={is_connected()}")
    save_stats(kafka_ok=True)
    last_stats = time.time()

    while running:
        try:
            records = consumer.poll(timeout_ms=1000)
            for tp, messages in records.items():
                for msg in messages:
                    try:
                        meta = msg.value
                        raw = meta.get("raw_message", "")
                        source_ip = meta.get("source_ip", "")

                        parsed = parse_syslog(raw, source_ip, meta.get("received_at"))
                        event = normalize_event(parsed, source_ip, meta)

                        device_id = map_device(event)
                        insert_event(event, device_id)
                        save_raw_minio(event)

                        processed_count += 1
                        last_event_at = event["timestamp_utc"]

                        if processed_count % 10 == 0:
                            print(f"[STATS] processed={processed_count} failed={failed_count} "
                                  f"class={event['predicted_class']}")
                    except Exception as e:
                        failed_count += 1
                        print(f"[ERROR] Xu ly message that bai: {e}")

            if time.time() - last_stats >= 5:
                save_stats(kafka_ok=True)
                last_stats = time.time()

        except Exception as e:
            print(f"[ERROR] Poll: {e}")
            time.sleep(2)

    consumer.close()
    save_stats(kafka_ok=False)
    print(f"[DONE] processed={processed_count} failed={failed_count}")


if __name__ == "__main__":
    main()
