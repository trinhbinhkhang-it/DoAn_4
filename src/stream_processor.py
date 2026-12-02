# =============================================================================
# src/stream_processor.py - Xử lý stream từ Kafka
# Giai đoạn 2: Consume syslog-raw → phân loại → lưu alert vào PostgreSQL (hot)
#                                                        → lưu raw vào MinIO (cold)
# Chạy: python src/stream_processor.py
# =============================================================================

import os
import sys
import json
import signal
import time
from datetime import datetime
from typing import Optional

try:
    from kafka import KafkaConsumer
except ImportError:
    KafkaConsumer = None
    print("[WARN] kafka-python chưa cài đặt. Chạy: pip install kafka-python")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.alert_hot_storage import save_alert_event, hot_storage
from src.minio_storage import get_minio_storage

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC_RAW = os.getenv("KAFKA_TOPIC_RAW", "syslog-raw")
KAFKA_GROUP_ID = os.getenv("KAFKA_GROUP_ID", "siem-processor-group")

# Import parser từ pipeline (tái xử lý Unified Schema)
try:
    from src.pipeline import (
        parse_router_line,
        parse_linux_line,
        parse_windows_line,
        HybridDetectorFinal,
        CLASS_ORDER,
    )
    PARSER_AVAILABLE = True
except ImportError:
    PARSER_AVAILABLE = False
    print("[WARN] src.pipeline không có sẵn. Sử dụng phân loại mặc định.")

# Khởi tạo detector
detector = HybridDetectorFinal(window_sec=15) if PARSER_AVAILABLE else None

running = True


def signal_handler(signum, frame):
    global running
    print("\n[StreamProcessor] Nhận tín hiệu dừng...")
    running = False


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)


def classify_event(raw_event: dict) -> dict:
    """
    Phân loại sự kiện thô thành Unified Schema + predicted_class.
    Nếu pipeline không có sẵn, gán mặc định Normal.
    """
    event = {
        "timestamp_utc": raw_event.get("timestamp_utc"),
        "source_node": "Unknown",
        "log_type": "syslog_raw",
        "src_ip": raw_event.get("source_ip"),
        "src_port": "",
        "dst_ip": "",
        "dst_port": "",
        "user": "",
        "action": "",
        "status": "",
        "uri": "",
        "predicted_class": "Normal",
        "confidence": 0.0,
        "reason": "Collected raw syslog",
        "raw_message": raw_event.get("raw_message", ""),
    }

    if not PARSER_AVAILABLE or detector is None:
        return event

    raw_msg = event["raw_message"]
    src_ip = event["src_ip"] or ""

    # Thử parse theo từng loại thiết bị (router, linux, windows)
    parsers = [
        ("router", parse_router_line),
        ("linux_web", parse_linux_line),
        ("windows", parse_windows_line),
    ]

    parsed = None
    for name, parser in parsers:
        parsed = parser(raw_msg)
        if parsed:
            event["source_node"] = parsed.get("source_node", name)
            event["log_type"] = parsed.get("log_type", name)
            event["src_ip"] = parsed.get("src_ip", src_ip)
            event["src_port"] = parsed.get("src_port", "")
            event["dst_ip"] = parsed.get("dst_ip", "")
            event["dst_port"] = parsed.get("dst_port", "")
            event["user"] = parsed.get("user", "")
            event["action"] = parsed.get("action", "")
            event["status"] = parsed.get("status", "")
            event["uri"] = parsed.get("uri", "")
            break

    # Phân loại bằng HybridDetector
    if parsed:
        pred_class, reason, conf = detector.classify(parsed)
        event["predicted_class"] = pred_class
        event["reason"] = reason
        event["confidence"] = conf

    return event


def main():
    if KafkaConsumer is None:
        print("[ERROR] kafka-python chưa cài đặt. Thoát.")
        return

    consumer = KafkaConsumer(
        KAFKA_TOPIC_RAW,
        bootstrap_servers=KAFKA_BOOTSTRAP,
        group_id=KAFKA_GROUP_ID,
        auto_offset_reset="earliest",
        enable_auto_commit=True,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        key_deserializer=lambda k: k.decode("utf-8") if k else None,
        consumer_timeout_ms=1000,
    )

    print(f"[StreamProcessor] Bắt đầu consume topic: {KAFKA_TOPIC_RAW}")
    print(f"[StreamProcessor] Group ID: {KAFKA_GROUP_ID}")
    print("[StreamStorage] Hot: PostgreSQL | Cold: MinIO")

    processed = 0
    alerts_saved = 0
    cold_uploaded = 0

    minio = get_minio_storage()

    while running:
        try:
            records = consumer.poll(timeout_ms=1000)
            if not records:
                continue

            for tp, messages in records.items():
                for message in messages:
                    if not running:
                        break

                    raw_event = message.value
                    processed += 1

                    # Phân loại sự kiện
                    event = classify_event(raw_event)

                    # 1. Luôn tải raw message lên MinIO cold storage (dùng cho điều tra sau này)
                    if minio:
                        object_name = (
                            f"raw/{datetime.utcnow().strftime('%Y/%m/%d')}/"
                            f"{raw_event.get('source_ip') or 'unknown'}_"
                            f"{int(datetime.utcnow().timestamp()*1000)}.json"
                        )
                        if minio.upload_json_event(object_name, raw_event):
                            cold_uploaded += 1

                    # 2. Chỉ lưu cảnh báo (Real Attack / Scan/Probe) vào PostgreSQL hot storage
                    if hot_storage.is_alert_class(event.get("predicted_class")):
                        if save_alert_event(event):
                            alerts_saved += 1
                            print(
                                f"[ALERT] {event['predicted_class']} | "
                                f"{event['src_ip']} | {event['reason'][:60]}"
                            )

                    if processed % 10 == 0:
                        print(
                            f"[StreamProcessor] Đã xử lý {processed} sự kiện, "
                            f"cảnh báo: {alerts_saved}, raw cold: {cold_uploaded}"
                        )

        except Exception as e:
            print(f"[StreamProcessor] Lỗi: {e}")
            time.sleep(2)

    consumer.close()
    print(
        f"[StreamProcessor] Dừng. Tổng: {processed} sự kiện, "
        f"cảnh báo: {alerts_saved}, raw cold: {cold_uploaded}"
    )


if __name__ == "__main__":
    main()
