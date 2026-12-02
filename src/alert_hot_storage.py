# =============================================================================
# src/alert_hot_storage.py - Lưu chỉ CẢNH BÁO vào PostgreSQL (Hot Storage)
# Giai đoạn 2: Raw log vào MinIO, chỉ Real Attack + Scan/Probe vào DB hot
# =============================================================================

import os
import json
from datetime import datetime
from typing import Optional, Dict, Any

try:
    from src.db import get_cursor
except ImportError:
    # Fallback nếu chạy độc lập
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from src.db import get_cursor

from src.minio_storage import get_minio_storage


class HotStorage:
    def __init__(self):
        self.minio = get_minio_storage()

    def save_alert(self, event: Dict[str, Any]) -> bool:
        """
        Lưu sự kiện cảnh báo (Real Attack / Scan/Probe) vào PostgreSQL hot storage.
        Raw message đầy đủ cũng được gửi lên MinIO cold storage cho mục đích điều tra sau này.
        """
        try:
            # 1. Ghi raw event vào MinIO cold storage (dùng cho điều tra sâu)
            raw_event = {
                "timestamp_utc": event.get("timestamp_utc"),
                "source_ip": event.get("source_ip") or event.get("src_ip"),
                "raw_message": event.get("raw_message", ""),
                "predicted_class": event.get("predicted_class"),
                "collected_at": datetime.utcnow().isoformat(),
            }
            object_name = f"raw/{datetime.utcnow().strftime('%Y/%m/%d')}/{event.get('source_ip') or event.get('src_ip') or 'unknown'}_{int(datetime.utcnow().timestamp()*1000)}.json"
            if self.minio:
                self.minio.upload_json_event(object_name, raw_event)

            # 2. Chỉ lưu cảnh báo vào PostgreSQL (hot storage - truy vấn nhanh)
            with get_cursor(commit=True) as cur:
                cur.execute(
                    """
                    INSERT INTO security_events
                    (timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
                     user_name, action, status, uri, predicted_class, confidence, reason, raw_message)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        event.get("timestamp_utc"),
                        event.get("source_node"),
                        event.get("log_type"),
                        event.get("src_ip"),
                        int(event.get("src_port")) if event.get("src_port") else None,
                        event.get("dst_ip"),
                        int(event.get("dst_port")) if event.get("dst_port") else None,
                        event.get("user"),
                        event.get("action"),
                        event.get("status"),
                        event.get("uri"),
                        event.get("predicted_class"),
                        float(event.get("confidence") or 0),
                        event.get("reason"),
                        event.get("raw_message"),
                    ),
                )
                row = cur.fetchone()
                return row is not None

        except Exception as e:
            print(f"[HotStorage] Lỗi lưu cảnh báo: {e}")
            return False

    def save_batch_alerts(self, events: list) -> int:
        """Lưu nhiều cảnh báo cùng lúc."""
        saved = 0
        for ev in events:
            if self.save_alert(ev):
                saved += 1
        return saved

    def is_alert_class(self, predicted_class: Optional[str]) -> bool:
        """Kiểm tra xem có phải lớp cảnh báo cần lưu hot storage không."""
        return predicted_class in ("Real Attack", "Scan/Probe")


hot_storage = HotStorage()


def save_alert_event(event: Dict[str, Any]) -> bool:
    """Hàm tiện ích để lưu một sự kiện cảnh báo."""
    return hot_storage.save_alert(event)
