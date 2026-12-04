# =============================================================================
# src/discord_notifier.py - Gui canh bao SIEM qua Discord Webhook
# Doc cau hinh TU RUNTIME (khong cache luc import) -> luu xong la co tac dung ngay
# =============================================================================

import os
import json
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from dotenv import load_dotenv

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(PROJECT_DIR, ".env"))

_last_sent = {}
ALERT_LOG = os.path.join(PROJECT_DIR, "data", "processed", "discord_alerts.log")
os.makedirs(os.path.dirname(ALERT_LOG), exist_ok=True)


def log_event(action, key, cls):
    """Ghi nhat ky gui/b qua alert de de theo doi."""
    try:
        line = f"{datetime.now(timezone.utc).isoformat()} | {action} | {key} | {cls}\n"
        with open(ALERT_LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def get_webhook_url():
    """Doc URL tu env moi lan goi (sau khi UI luu la co hieu luc ngay)."""
    return os.getenv("DISCORD_WEBHOOK_URL", "").strip()


def enabled():
    return os.getenv("ENABLE_DISCORD_ALERT", "False") == "True" and bool(get_webhook_url())


def send_message(content: str, embed: dict = None):
    """Gui POST den Discord webhook."""
    url = get_webhook_url()
    if not url:
        print("[Discord] Chua cau hinh webhook URL")
        return False
    payload = {"content": content}
    if embed:
        payload["embeds"] = [embed]
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            # ⭐ Discord/Cloudflare chan User-Agent mac dinh cua urllib -> 403 code 1010
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status in (200, 204)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        print(f"[Discord] HTTP {e.code}: {body}")
        return False
    except Exception as e:
        print(f"[Discord] Loi gui: {e}")
        return False


def send_alert(event: dict, cooldown_sec: int = 60):
    """Gui canh bao tu event da phan loai. Co cooldown theo src_ip + class."""
    if not enabled():
        log_event("SKIP-DISABLED", "-", "-")
        return False

    cls = event.get("predicted_class", "Normal")
    if cls == "Normal":
        log_event("SKIP-NORMAL", "-", cls)
        return False

    key = (event.get("src_ip") or event.get("source_ip") or "unknown", cls)
    now = time.time()
    elapsed = now - _last_sent.get(key, 0)
    if elapsed < cooldown_sec:
        log_event(f"SKIP-COOLDOWN({int(elapsed)}s/{cooldown_sec}s)", str(key), cls)
        return False
    _last_sent[key] = now
    log_event("SEND", str(key), cls)

    color = 0xDC2626 if cls == "Real Attack" else 0xD97706  # do / vang
    icon = "🚨" if cls == "Real Attack" else "⚠️"
    embed = {
        "title": f"{icon} SIEM Alert - {cls}",
        "color": color,
        "fields": [
            {"name": "Thời gian (UTC)", "value": str(event.get("timestamp_utc", "-"))[:64], "inline": True},
            {"name": "Thiết bị", "value": str(event.get("source_node") or event.get("hostname") or "-")[:64], "inline": True},
            {"name": "IP nguồn", "value": str(event.get("src_ip") or event.get("source_ip") or "-")[:64], "inline": True},
            {"name": "Mức độ", "value": str(event.get("severity", "-")), "inline": True},
            {"name": "Lý do", "value": str(event.get("reason", "-"))[:256], "inline": False},
            {"name": "MITRE", "value": str((event.get("metadata") or {}).get("technique") or "-")[:64], "inline": True},
            {"name": "Log gốc", "value": "```" + str(event.get("raw_message", "-"))[:700] + "```", "inline": False},
        ],
        "footer": {"text": "SIEM Lab - Realtime Detection"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return send_message(f"{icon} **Phát hiện {cls}**", embed)


def test_webhook():
    """Gui tin nhắn test."""
    return send_message("✅ SIEM Lab - Kiểm tra kết nối Discord webhook thành công!")
