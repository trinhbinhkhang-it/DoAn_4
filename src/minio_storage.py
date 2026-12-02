# =============================================================================
# src/minio_storage.py - Cold storage cho raw log (S3-compatible MinIO)
# Giai đoạn 2: Raw log gửi vào cold storage, chỉ lưu cảnh báo vào hot DB
# =============================================================================

import os
import io
import json
from datetime import datetime
from typing import Optional

try:
    from minio import Minio
    from minio.error import S3Error
except ImportError:
    Minio = None
    S3Error = Exception
    print("[WARN] minio chưa cài đặt. Chạy: pip install minio")


class MinIOStorage:
    def __init__(
        self,
        endpoint: str = "localhost",
        port: int = 9000,
        access_key: str = "minioadmin",
        secret_key: str = "minioadmin",
        bucket_raw: str = "siem-raw-logs",
        secure: bool = False,
    ):
        self.endpoint = f"{endpoint}:{port}"
        self.access_key = access_key
        self.secret_key = secret_key
        self.bucket_raw = bucket_raw
        self.secure = secure
        self.client: Optional[Minio] = None
        self._init_client()

    def _init_client(self):
        if Minio is None:
            return
        try:
            self.client = Minio(
                self.endpoint,
                access_key=self.access_key,
                secret_key=self.secret_key,
                secure=self.secure,
            )
            self._ensure_bucket()
            print(f"[MinIO] Kết nối {self.endpoint}, bucket: {self.bucket_raw}")
        except Exception as e:
            print(f"[WARN] Không thể kết nối MinIO: {e}")
            self.client = None

    def _ensure_bucket(self):
        if self.client and not self.client.bucket_exists(self.bucket_raw):
            self.client.make_bucket(self.bucket_raw)
            print(f"[MinIO] Đã tạo bucket: {self.bucket_raw}")

    def upload_raw_log(self, object_name: str, data: bytes) -> bool:
        """Tải raw log lên cold storage."""
        if self.client is None:
            return False
        try:
            self.client.put_object(
                bucket_name=self.bucket_raw,
                object_name=object_name,
                data=io.BytesIO(data),
                length=len(data),
                content_type="text/plain",
            )
            return True
        except S3Error as e:
            print(f"[MinIO] Lỗi upload {object_name}: {e}")
            return False

    def upload_json_event(self, object_name: str, event: dict) -> bool:
        """Tải sự kiện JSON lên cold storage."""
        data = json.dumps(event, ensure_ascii=False).encode("utf-8")
        return self.upload_raw_log(object_name, data)

    def list_raw_logs(self, prefix: str = "") -> list:
        """Danh sách raw log trong cold storage."""
        if self.client is None:
            return []
        try:
            objects = self.client.list_objects(self.bucket_raw, prefix=prefix, recursive=True)
            return [obj.object_name for obj in objects]
        except S3Error as e:
            print(f"[MinIO] Lỗi list objects: {e}")
            return []


# Singleton instance (dùng cho import dễ dàng)
minio_storage = None


def get_minio_storage() -> Optional[MinIOStorage]:
    global minio_storage
    if minio_storage is None:
        minio_storage = MinIOStorage(
            endpoint=os.getenv("MINIO_ENDPOINT", "localhost"),
            port=int(os.getenv("MINIO_PORT", "9000")),
            access_key=os.getenv("MINIO_ACCESS_KEY", "minioadmin"),
            secret_key=os.getenv("MINIO_SECRET_KEY", "minioadmin"),
            bucket_raw=os.getenv("MINIO_BUCKET_RAW", "siem-raw-logs"),
        )
    return minio_storage
