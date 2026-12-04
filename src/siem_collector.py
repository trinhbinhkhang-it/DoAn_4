# =============================================================================
# src/siem_collector.py - Syslog UDP Collector (chuan production)
# Bind COLLECTOR_HOST:COLLECTOR_PORT (mac dinh 0.0.0.0:1514)
# Moi datagram:
#   1. Ghi raw backup TRUOC
#   2. Day vao Kafka topic syslog-raw (JSON, retry, khong mat message)
#   3. Statistics + graceful shutdown
# =============================================================================

import os
import sys
import json
import time
import signal
import socket
import threading
from datetime import datetime, timezone

from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)
load_dotenv(os.path.join(PROJECT_DIR, ".env"))  # ⭐ Doc cau hinh da luu tu UI

try:
    from kafka import KafkaProducer
    from kafka.errors import KafkaError, NoBrokersAvailable
except ImportError:
    KafkaProducer = None
    KafkaError = Exception
    NoBrokersAvailable = Exception

# -----------------------------------------------------------------------------
# Cau hinh
# -----------------------------------------------------------------------------
COLLECTOR_HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
COLLECTOR_PORT = int(os.getenv("COLLECTOR_PORT", "1514"))
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")

RAW_DIR = os.path.join(PROJECT_DIR, "data", "raw", "collected")
os.makedirs(RAW_DIR, exist_ok=True)
RAW_FILE = os.path.join(RAW_DIR, "siem_lab.log")

STATS_FILE = os.path.join(PROJECT_DIR, "data", "processed", "collector_stats.json")
os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)

# -----------------------------------------------------------------------------
# Trang thai
# -----------------------------------------------------------------------------
running = True
received_count = 0
forwarded_count = 0
failed_count = 0
producer = None
stats_lock = threading.Lock()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def write_raw(received_at, source_ip, source_port, raw_text):
    """Ghi raw backup TRUOC khi day Kafka - khong bao gio mat log."""
    line = f"{received_at} [{source_ip}:{source_port}] {raw_text}\n"
    with open(RAW_FILE, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
    # Backup theo ngay
    day_dir = os.path.join(RAW_DIR, datetime.now(timezone.utc).strftime("%Y/%m/%d"))
    os.makedirs(day_dir, exist_ok=True)
    with open(os.path.join(day_dir, f"{source_ip.replace('.', '_')}.log"), "a", encoding="utf-8") as f2:
        f2.write(line)


def write_stats():
    with stats_lock:
        data = {
            "running": running,
            "collector_host": COLLECTOR_HOST,
            "collector_port": COLLECTOR_PORT,
            "received_count": received_count,
            "forwarded_count": forwarded_count,
            "failed_count": failed_count,
            "last_update": now_iso(),
        }
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, STATS_FILE)


def create_producer_with_retry(max_retries=10, delay=3):
    """Tao Kafka producer, retry neu Kafka chua san sang."""
    if KafkaProducer is None:
        print("[WARN] kafka-python chua cai - se chi ghi raw backup")
        return None
    for attempt in range(1, max_retries + 1):
        try:
            p = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_serializer=lambda v: json.dumps(v, ensure_ascii=False).encode("utf-8"),
                key_serializer=lambda k: k.encode("utf-8") if k else None,
                acks="all",
                retries=5,
                linger_ms=50,
                request_timeout_ms=10000,
            )
            # Kiem tra topic ton tai / tao moi
            try:
                from kafka.admin import KafkaAdminClient, NewTopic
                admin = KafkaAdminClient(bootstrap_servers=KAFKA_BOOTSTRAP, client_id="siem-collector")
                topics = admin.list_topics()
                if KAFKA_TOPIC_RAW not in topics:
                    admin.create_topics([NewTopic(name=KAFKA_TOPIC_RAW, num_partitions=1, replication_factor=1)])
                admin.close()
            except Exception as e:
                print(f"[WARN] Khong tao/kiem tra topic duoc: {e}")
            print(f"[OK] Kafka san sang tai {KAFKA_BOOTSTRAP}, topic={KAFKA_TOPIC_RAW}")
            return p
        except (NoBrokersAvailable, Exception) as e:
            print(f"[RETRY {attempt}/{max_retries}] Kafka chua san sang: {e}")
            if attempt < max_retries:
                time.sleep(delay)
    print("[WARN] Kafka khong san sang - van tiep tuc ghi raw backup")
    return None


def signal_handler(signum, frame):
    global running
    print(f"\n[SHUTDOWN] Nhan tin hieu {signum}, dang dung collector...")
    running = False


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)


def main():
    global received_count, forwarded_count, failed_count, producer

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(1.0)
    sock.bind((COLLECTOR_HOST, COLLECTOR_PORT))

    print("=" * 60)
    print(f"[Collector] UDP {COLLECTOR_HOST}:{COLLECTOR_PORT}")
    print(f"[Collector] Kafka {KAFKA_BOOTSTRAP} topic {KAFKA_TOPIC_RAW}")
    print(f"[Collector] Raw backup: {RAW_FILE}")
    print("=" * 60)

    producer = create_producer_with_retry()
    write_stats()

    last_stats = time.time()

    while running:
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            if time.time() - last_stats >= 10:
                write_stats()
                last_stats = time.time()
            continue
        except OSError as e:
            if running:
                print(f"[ERROR] recvfrom: {e}")
            break

        received_at = now_iso()
        source_ip, source_port = addr[0], addr[1]
        raw_text = data.decode("utf-8", errors="replace").rstrip("\r\n")

        # 1. Raw backup TRUOC
        try:
            write_raw(received_at, source_ip, source_port, raw_text)
        except Exception as e:
            print(f"[ERROR] Ghi raw that bai: {e}")

        received_count += 1

        # 2. Metadata + push Kafka
        metadata = {
            "received_at": received_at,
            "source_ip": source_ip,
            "source_port": source_port,
            "raw_message": raw_text,
            "collector_port": COLLECTOR_PORT,
        }

        if producer:
            # Partition key: uu tien hostname, sau do source_ip
            key = source_ip
            try:
                # RFC3164: <PRI>timestamp hostname tag: msg
                import re
                m = re.match(r"^<\d+>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+(\S+)", raw_text)
                if m:
                    key = m.group(1) or source_ip
            except Exception:
                pass

            try:
                future = producer.send(KAFKA_TOPIC_RAW, key=key, value=metadata)
                future.get(timeout=10)
                forwarded_count += 1
            except Exception as e:
                failed_count += 1
                print(f"[ERROR] Kafka send that bai, raw da duoc luu: {e}")
                # Thu lai 1 lan
                try:
                    producer.send(KAFKA_TOPIC_RAW, key=key, value=metadata).get(timeout=10)
                    forwarded_count += 1
                    failed_count -= 1
                except Exception:
                    pass

        if received_count % 50 == 0:
            print(f"[STATS] received={received_count} forwarded={forwarded_count} failed={failed_count}")

    # Graceful shutdown
    if producer:
        try:
            producer.flush(timeout=10)
            producer.close(timeout=10)
        except Exception:
            pass
    sock.close()
    write_stats()
    print(f"[DONE] Tong: received={received_count} forwarded={forwarded_count} failed={failed_count}")


if __name__ == "__main__":
    main()
