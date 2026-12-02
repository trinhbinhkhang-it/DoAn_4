# =============================================================================
# src/collector_tls.py - Thu thập Syslog qua TCP/TLS cổng 6514 (SSL/TLS)
# Giai đoạn 3: Hỗ trợ mã hóa truyền tải
# Chạy: python src/collector_tls.py
# =============================================================================

import socket
import ssl
import datetime
import os
import sys
import json

try:
    from kafka import KafkaProducer
except ImportError:
    KafkaProducer = None
    print("[WARN] kafka-python chưa cài đặt. Chạy: pip install kafka-python")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "raw", "collected_tls",
)
os.makedirs(OUT_DIR, exist_ok=True)

LISTEN_HOST = os.getenv("COLLECTOR_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("COLLECTOR_PORT", "6514"))
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")
SSL_CERT = os.getenv("SSL_CERT", "ssl/siem.crt")
SSL_KEY = os.getenv("SSL_KEY", "ssl/siem.key")

# Khởi tạo SSL context
context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
context.load_cert_chain(certfile=SSL_CERT, keyfile=SSL_KEY)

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
        print(f"[Collector TLS] Kết nối Kafka tại {KAFKA_BOOTSTRAP}, topic: {KAFKA_TOPIC_RAW}")
    except Exception as e:
        print(f"[WARN] Không thể kết nối Kafka: {e}")
        producer = None

# Tạo socket TCP với SSL
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((LISTEN_HOST, LISTEN_PORT))
sock.listen(128)
print(f"[Collector TLS] Lắng nghe Syslog TCP/TLS trên {LISTEN_HOST}:{LISTEN_PORT} ...")

message_count = 0

while True:
    try:
        client_sock, addr = sock.accept()
        try:
            # Gói SSL vào socket client
            ssl_sock = context.wrap_socket(client_sock, server_side=True)
            src_ip = addr[0]

            data = ssl_sock.recv(65535)
            if not data:
                ssl_sock.close()
                continue

            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            raw = data.rstrip(b"\n").decode("utf-8", errors="replace")

            message_count += 1

            # Ghi file raw (backup)
            with open(os.path.join(OUT_DIR, f"{src_ip}.log"), "ab", buffering=0) as f:
                f.write(f"{ts} {raw}\n".encode("utf-8"))

            # Gửi lên Kafka
            if producer:
                event = {
                    "timestamp_utc": ts,
                    "source_ip": src_ip,
                    "raw_message": raw,
                    "collected_at": ts,
                    "protocol": "syslog-tls",
                }
                producer.send(KAFKA_TOPIC_RAW, key=src_ip, value=event)
                producer.flush()

            if message_count % 10 == 0:
                print(f"[Collector TLS] Đã thu {message_count} bản tin TLS, mới nhất từ {src_ip}: {raw[:60]}...")
            else:
                print(f"[Collector TLS] {ts} TLS from {src_ip}: {raw[:60]}...")

            ssl_sock.close()
        except ssl.SSLError as e:
            print(f"[Collector TLS] Lỗi SSL từ {addr[0]}: {e}")
            try:
                client_sock.close()
            except:
                pass
        except Exception as e:
            print(f"[Collector TLS] Lỗi xử lý client: {e}")
            try:
                client_sock.close()
            except:
                pass

    except KeyboardInterrupt:
        print("[Collector TLS] Dừng bởi người dùng.")
        break
    except Exception as e:
        print(f"[Collector TLS] Lỗi: {e}")

if producer:
    producer.close()
