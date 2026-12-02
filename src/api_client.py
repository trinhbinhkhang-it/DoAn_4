# =============================================================================
# src/api_client.py - Client gọi SIEM REST API từ Dashboard (Giai đoạn 3)
# Thay thế truy cập trực tiếp database bằng gọi HTTP đến FastAPI.
# =============================================================================

import os
from typing import Optional, List, Dict, Any
from datetime import datetime

import httpx

API_BASE_URL = os.getenv("API_URL", "http://localhost:8000")
API_SECRET_KEY = os.getenv("API_SECRET_KEY", "siem-secret-key-change-in-production")


class SIEMClient:
    def __init__(self, base_url: str = API_BASE_URL):
        self.base_url = base_url.rstrip("/")
        self.token: Optional[str] = None
        self.client = httpx.Client(base_url=self.base_url, timeout=30.0)

    # -------------------------------------------------------------------------
    # Auth
    # -------------------------------------------------------------------------
    def login(self, username: str, password: str) -> dict:
        resp = self.client.post("/auth/token", data={"username": username, "password": password})
        if resp.status_code != 200:
            raise Exception(f"Đăng nhập thất bại: {resp.text}")
        data = resp.json()
        self.token = data["access_token"]
        self.client.headers["Authorization"] = f"Bearer {self.token}"
        return data

    def logout(self):
        self.token = None
        self.client.headers.pop("Authorization", None)

    def get_me(self) -> dict:
        resp = self.client.get("/auth/me")
        if resp.status_code != 200:
            raise Exception(f"Lấy thông tin người dùng thất bại: {resp.text}")
        return resp.json()

    # -------------------------------------------------------------------------
    # Headers helper
    # -------------------------------------------------------------------------
    def _headers(self, extra: Optional[dict] = None) -> dict:
        h = {}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if extra:
            h.update(extra)
        return h

    # -------------------------------------------------------------------------
    # Events
    # -------------------------------------------------------------------------
    def create_event(self, event: dict, org_id: int) -> dict:
        resp = self.client.post(
            "/events",
            json=event,
            headers=self._headers({"X-Organization-ID": str(org_id)}),
        )
        if resp.status_code not in (200, 201):
            raise Exception(f"Tạo sự kiện thất bại: {resp.text}")
        return resp.json()

    def list_events(
        self,
        org_id: int,
        limit: int = 100,
        offset: int = 0,
        predicted_class: Optional[str] = None,
    ) -> List[dict]:
        params: Dict[str, Any] = {"limit": limit, "offset": offset}
        if predicted_class:
            params["predicted_class"] = predicted_class
        resp = self.client.get(
            "/events",
            params=params,
            headers=self._headers({"X-Organization-ID": str(org_id)}),
        )
        if resp.status_code != 200:
            raise Exception(f"Lấy danh sách sự kiện thất bại: {resp.text}")
        return resp.json()

    # -------------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------------
    def get_stats(self, org_id: int) -> dict:
        resp = self.client.get(
            f"/stats/{org_id}",
            headers=self._headers({"X-Organization-ID": str(org_id)}),
        )
        if resp.status_code != 200:
            raise Exception(f"Lấy thống kê thất bại: {resp.text}")
        return resp.json()

    # -------------------------------------------------------------------------
    # Quota & Usage
    # -------------------------------------------------------------------------
    def get_quota(self, org_id: int) -> dict:
        resp = self.client.get(
            f"/quota/{org_id}",
            headers=self._headers({"X-Organization-ID": str(org_id)}),
        )
        if resp.status_code != 200:
            raise Exception(f"Lấy quota thất bại: {resp.text}")
        return resp.json()

    def get_usage(self, org_id: int, days: int = 7) -> List[dict]:
        resp = self.client.get(
            f"/usage/{org_id}",
            params={"days": days},
            headers=self._headers({"X-Organization-ID": str(org_id)}),
        )
        if resp.status_code != 200:
            raise Exception(f"Lấy usage thất bại: {resp.text}")
        return resp.json()

    # -------------------------------------------------------------------------
    # Infrastructure status (Phase 2)
    # -------------------------------------------------------------------------
    def health(self) -> dict:
        resp = self.client.get("/health")
        if resp.status_code != 200:
            return {"status": "error"}
        return resp.json()


# Singleton instance
siem_client = SIEMClient()


def get_client() -> SIEMClient:
    return siem_client
