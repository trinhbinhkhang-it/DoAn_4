# =============================================================================
# src/collector_kafka.py - Thu thập Syslog UDP/514 → Gửi Kafka (Buffer)
# Giai đoạn 2: Real-time pipeline
# Chạy: python src/collector_kafka.py
# =============================================================================

import socket
import datetime
import os
import sys
import json

# Thêm thư mục gốc vào path để import kafka-python (nếu cài)
try:
    from kafka import KafkaProducer
except ImportError:
    KafkaProducer = None
    print("[WARN] kafka-python chưa cài đặt. Chạy: pip install kafka-python")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "raw", "collected",
)
os.makedirs(OUT_DIR, exist_ok=True)

LISTEN_HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("COLLECTOR_PORT", "514"))
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")

# Khởi tạo Kafka Producer
producer = None
if KafkaProducer:
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP,
            value_serializer=lambda v: json.dumps(v, ensure_ascii=False).encode("utf-8"),
            key_serializer=lambda k: k.encode("utf-8") if k else None,
            acks="all",
            retries=3,
        )
        print(f"[Collector] Kết nối Kafka tại {KAFKA_BOOTSTRAP}, topic: {KAFKA_TOPIC_RAW}")
    except Exception as e:
        print(f"[WARN] Không thể kết nối Kafka: {e}")
        producer = None

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((LISTEN_HOST, LISTEN_PORT))
print(f"[Collector] Lắng nghe Syslog UDP trên {LISTEN_HOST}:{LISTEN_PORT} ...")

message_count = 0

while True:
    try:
        data, addr = sock.recvfrom(65535)
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        src_ip = addr[0]
        raw = data.rstrip(b"\n").decode("utf-8", errors="replace")

        message_count += 1

        # 1. Ghi file raw (backup cục bộ)
        with open(os.path.join(OUT_DIR, f"{src_ip}.log"), "ab", buffering=0) as f:
            f.write(f"{ts} {raw}\n".encode("utf-8"))

        # 2. Gửi lên Kafka topic syslog-raw
        if producer:
            event = {
                "timestamp_utc": ts,
                "source_ip": src_ip,
                "raw_message": raw,
                "collected_at": ts,
            }
            producer.send(KAFKA_TOPIC_RAW, key=src_ip, value=event)
            producer.flush()

        if message_count % 10 == 0:
            print(f"[Collector] Đã thu {message_count} bản tin, mới nhất từ {src_ip}: {raw[:60]}...")
        else:
            print(f"[Collector] {ts} from {src_ip}: {raw[:60]}...")

    except KeyboardInterrupt:
        print("[Collector] Dừng bởi người dùng.")
        break
    except Exception as e:
        print(f"[Collector] Lỗi: {e}")

if producer:
    producer.close()
