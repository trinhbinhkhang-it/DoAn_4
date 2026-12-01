import os
import csv
import time
import sqlite3
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# ==========================================
# 1. CẤU HÌNH GMAIL SMTP (DÙNG APP PASSWORD)
# ==========================================
# Lưu ý: Không ghi mật khẩu thật vào báo cáo khi nộp!
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SENDER_EMAIL = os.getenv("SIEM_SENDER_EMAIL", "your_email@gmail.com")
SENDER_APP_PASSWORD = os.getenv("SIEM_APP_PASSWORD", "xxxx xxxx xxxx xxxx")
RECEIVER_EMAIL = os.getenv("SIEM_RECEIVER_EMAIL", "your_email@gmail.com")

# Bật True khi bạn đã điền đúng Email + App Password để gửi mail thật
ENABLE_REAL_EMAIL = False

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(CURRENT_DIR)
DATASET_CSV = os.path.join(PROJECT_DIR, "data", "processed", "labeled_network_dataset.csv")
DB_PATH = os.path.join(PROJECT_DIR, "data", "processed", "siem_events.db")
SAMPLE_ALERT_TXT = os.path.join(PROJECT_DIR, "data", "processed", "sample_email_alert.txt")


# ==========================================
# 2. LƯU TRỮ SQLITE & CHỐNG SPAM (COOLDOWN)
# ==========================================
class AlertManager:
    def __init__(self, db_path, cooldown_sec=60):
        self.db_path = db_path
        self.cooldown_sec = cooldown_sec
        self.last_alert_time = {}  # (src_ip, predicted_class) -> timestamp
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT,
                source_node TEXT,
                log_type TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port TEXT,
                predicted_class TEXT,
                confidence REAL,
                reason TEXT,
                raw_message TEXT
            )
        """)
        conn.commit()
        conn.close()

    def save_events_bulk(self, rows):
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.executemany("""
            INSERT INTO security_events (
                timestamp_utc, source_node, log_type, src_ip, dst_ip,
                dst_port, predicted_class, confidence, reason, raw_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                r['timestamp_utc'], r['source_node'], r['log_type'],
                r['src_ip'], r['dst_ip'], r['dst_port'],
                r['predicted_class'], float(r['confidence']),
                r['reason'], r['raw_message']
            ) for r in rows
        ])
        conn.commit()
        conn.close()

    def should_alert(self, src_ip, pred_class, event_ts):
        if pred_class == 'Normal':
            return False
        key = (src_ip or 'unknown', pred_class)
        last_ts = self.last_alert_time.get(key, -999999)
        if event_ts - last_ts >= self.cooldown_sec:
            self.last_alert_time[key] = event_ts
            return True
        return False

    def build_email_content(self, event, grouped_count):
        severity = "CRITICAL (Mức cao)" if event['predicted_class'] == 'Real Attack' else "WARNING (Cảnh báo dò quét)"
        subject = f"[SIEM ALERT - {severity}] Phát hiện {event['predicted_class']} từ {event['src_ip']}"
        body = f"""HỆ THỐNG GIÁM SÁT VÀ PHÂN LOẠI LOG TẬP TRUNG - CẢNH BÁO AN NINH
====================================================================
- Mức độ nghiêm trọng : {severity}
- Phân loại hoạt động : {event['predicted_class']} (Độ tin cậy: {float(event['confidence'])*100:.0f}%)
- Thời gian (UTC)     : {event['timestamp_utc']}
- Nguồn phát hiện     : {event['source_node']} ({event['log_type']})
- IP Nguồn tấn công   : {event['src_ip']}
- IP Đích / Cổng      : {event['dst_ip']}:{event['dst_port']}
- Lý do & MITRE ATT&CK: {event['reason']}
- Số sự kiện gom nhóm : {grouped_count} sự kiện liên tiếp trong cửa sổ cooldown ({self.cooldown_sec}s)

BẰNG CHỨNG LOG GỐC (RAW EVIDENCE):
--------------------------------------------------------------------
{event['raw_message']}
====================================================================
Ghi chú: Cảnh báo tự động từ hệ thống Lab SOC. Không tự động chặn lưu lượng.
"""
        return subject, body

    def send_gmail(self, subject, body):
        if not ENABLE_REAL_EMAIL:
            print(f"[SIMULATED EMAIL] {subject}")
            return
        msg = MIMEMultipart()
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain', 'utf-8'))

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
            server.send_message(msg)
        print(f"[SENT GMAIL] Da gui thanh cong: {subject}")


def main():
    with open(DATASET_CSV, 'r', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))

    manager = AlertManager(DB_PATH, cooldown_sec=60)
    manager.save_events_bulk(rows)
    print(f"[OK] Da luu {len(rows)} ban ghi vao SQLite: {DB_PATH}")

    alerts_to_send = []
    grouped_counts = {}

    for idx, r in enumerate(rows):
        pred = r['predicted_class']
        if pred == 'Normal':
            continue
        key = (r['src_ip'] or 'unknown', pred)
        grouped_counts[key] = grouped_counts.get(key, 0) + 1
        if manager.should_alert(r['src_ip'], pred, idx):
            alerts_to_send.append((key, r))

    print(f"[OK] Tong so canh bao sau khi chong spam (Cooldown): {len(alerts_to_send)} email")

    sample_outputs = []
    for key, ev in alerts_to_send:
        subj, body = manager.build_email_content(ev, grouped_counts[key])
        manager.send_gmail(subj, body)
        sample_outputs.append(f"SUBJECT: {subj}\n\n{body}\n")

    with open(SAMPLE_ALERT_TXT, 'w', encoding='utf-8') as f_txt:
        f_txt.write("\n".join(sample_outputs))
    print(f"[OK] Da xuat mau email canh bao cho Phu luc tai: {SAMPLE_ALERT_TXT}")


if __name__ == '__main__':
    main()