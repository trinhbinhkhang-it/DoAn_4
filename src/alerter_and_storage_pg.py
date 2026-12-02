# =============================================================================
# src/alerter_and_storage_pg.py - Đọc CSV pipeline, lưu PostgreSQL, gửi Gmail
# Chạy: python src/alerter_and_storage_pg.py
# =============================================================================

import os
import csv
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

from src.db import get_cursor

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(CURRENT_DIR)
DATASET_CSV = os.path.join(PROJECT_DIR, "data", "processed", "labeled_network_dataset.csv")
SAMPLE_ALERT_TXT = os.path.join(PROJECT_DIR, "data", "processed", "sample_email_alert.txt")

SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SENDER_EMAIL = os.getenv("SIEM_SENDER_EMAIL", "your_email@gmail.com")
SENDER_APP_PASSWORD = os.getenv("SIEM_APP_PASSWORD", "xxxx xxxx xxxx xxxx")
RECEIVER_EMAIL = os.getenv("SIEM_RECEIVER_EMAIL", "your_email@gmail.com")
ENABLE_REAL_EMAIL = os.getenv("ENABLE_REAL_EMAIL", "False") == "True"
COOLDOWN_SEC = int(os.getenv("ALERT_COOLDOWN_SEC", "60"))


def send_gmail(subject, body):
    if not ENABLE_REAL_EMAIL:
        print(f"[SIMULATED EMAIL] {subject}")
        return
    msg = MIMEMultipart()
    msg["From"] = SENDER_EMAIL
    msg["To"] = RECEIVER_EMAIL
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain", "utf-8"))

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
        server.send_message(msg)
    print(f"[SENT GMAIL] {subject}")


def build_alert(event):
    severity = "CRITICAL" if event["predicted_class"] == "Real Attack" else "WARNING"
    subject = f"[SIEM ALERT - {severity}] {event['predicted_class']} từ {event['src_ip']}"
    body = f"""CẢNH BÁO AN NINH - HỆ THỐNG SIEM
====================================
Mức độ: {severity}
Phân loại: {event['predicted_class']} (Độ tin cậy: {float(event['confidence'])*100:.0f}%)
Thời gian (UTC): {event['timestamp_utc']}
Nguồn: {event['source_node']} ({event['log_type']})
IP Nguồn: {event['src_ip']}
IP Đích: {event['dst_ip']}:{event['dst_port']}
Lý do: {event['reason']}
Log gốc: {event['raw_message']}
"""
    return subject, body


def main():
    if not os.path.exists(DATASET_CSV):
        print(f"[ERROR] Không tìm thấy {DATASET_CSV}. Hãy chạy pipeline.py trước.")
        return

    with open(DATASET_CSV, "r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    inserted = 0
    alerts = []

    with get_cursor(commit=True) as cur:
        for r in rows:
            cur.execute(
                """
                INSERT INTO security_events
                (timestamp_utc, source_node, log_type, src_ip, src_port, dst_ip, dst_port,
                 user_name, action, status, uri, predicted_class, confidence, reason, raw_message)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    r.get("timestamp_utc"),
                    r.get("source_node"),
                    r.get("log_type"),
                    r.get("src_ip") or None,
                    int(r["src_port"]) if r.get("src_port") else None,
                    r.get("dst_ip") or None,
                    int(r["dst_port"]) if r.get("dst_port") else None,
                    r.get("user"),
                    r.get("action"),
                    r.get("status"),
                    r.get("uri"),
                    r.get("predicted_class"),
                    float(r.get("confidence") or 0),
                    r.get("reason"),
                    r.get("raw_message"),
                ),
            )
            inserted += 1

            if r.get("predicted_class") != "Normal":
                alerts.append(r)

    print(f"[OK] Đã lưu {inserted} sự kiện vào PostgreSQL.")

    last_alert = {}
    sent = 0
    sample_outputs = []
    for ev in alerts:
        key = (ev.get("src_ip") or "unknown", ev.get("predicted_class"))
        now = datetime.now().timestamp()
        if now - last_alert.get(key, 0) >= COOLDOWN_SEC:
            last_alert[key] = now
            subj, body = build_alert(ev)
            send_gmail(subj, body)
            sample_outputs.append(f"SUBJECT: {subj}\n\n{body}\n")
            sent += 1

    with open(SAMPLE_ALERT_TXT, "w", encoding="utf-8") as f_txt:
        f_txt.write("\n".join(sample_outputs))

    print(f"[OK] Đã gửi {sent} email cảnh báo (cooldown {COOLDOWN_SEC}s).")


if __name__ == "__main__":
    main()
