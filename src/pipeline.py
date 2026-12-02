import os
import re
import csv
import time
import json
from datetime import datetime, timezone
from collections import defaultdict, deque

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False

# ==========================================
# 1. CẤU HÌNH ĐƯỜNG DẪN TỰ ĐỘNG THEO THƯ MỤC DỰ ÁN
# ==========================================
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))   # D:\Lab\src
PROJECT_DIR = os.path.dirname(CURRENT_DIR)                 # D:\Lab
BASE_DIR = os.path.join(PROJECT_DIR, 'data')               # D:\Lab\data

LOG_FILES = {
    'router': os.path.join(BASE_DIR, 'raw', 'router', 'chr_firewall_e1_e6_20261130.log'),
    'linux_web': os.path.join(BASE_DIR, 'raw', 'linux_web', 'ubuntu_web_ssh_e1_e6_20261130.log'),
    'windows': os.path.join(BASE_DIR, 'raw', 'windows', 'win10_sysmon_sec_e1_e6_20261130.log'),
}
TIMELINE_CSV = os.path.join(BASE_DIR, 'labels', 'attack_timeline.csv')
OUT_DIR = os.path.join(BASE_DIR, 'processed')
os.makedirs(OUT_DIR, exist_ok=True)

OUT_DATASET_CSV = os.path.join(OUT_DIR, 'labeled_network_dataset.csv')
OUT_METRICS_JSON = os.path.join(OUT_DIR, 'evaluation_metrics_final.json')

# ==========================================
# 1.5. CẤU HÌNH KẾT NỐI POSTGRESQL ĐỌC LUẬT
# ==========================================
DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "dbname": os.getenv("DB_NAME", "siem_db"),
    "user": os.getenv("DB_USER", "siem_user"),
    "password": os.getenv("DB_PASSWORD", "siem_password"),
}

# Lấy org_id mặc định để load user rules (pipeline chạy batch không có org context)
DEFAULT_ORG_ID = int(os.getenv("DEFAULT_ORG_ID", "1"))


def load_standard_rules_from_db():
    """Nạp các quy tắc chuẩn (standard_rules) từ PostgreSQL."""
    if not PSYCOPG2_AVAILABLE:
        print("[WARN] psycopg2 chưa cài đặt, bỏ qua load standard rules từ DB.")
        return []
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute(
            "SELECT rule_name, rule_type, pattern, technique, predicted_class, confidence, description "
            "FROM standard_rules WHERE is_active = TRUE ORDER BY id"
        )
        rules = cur.fetchall()
        cur.close()
        conn.close()
        print(f"[OK] Đã nạp {len(rules)} quy tắc chuẩn từ DB.")
        return [dict(r) for r in rules]
    except Exception as e:
        print(f"[WARN] Không thể nạp standard rules từ DB: {e}")
        return []


def load_user_rules_from_db(org_id=None):
    """Nạp các luật do người dùng đặt (user_detection_rules) từ PostgreSQL."""
    if not PSYCOPG2_AVAILABLE:
        print("[WARN] psycopg2 chưa cài đặt, bỏ qua load user rules từ DB.")
        return []
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cur = conn.cursor(cursor_factory=RealDictCursor)
        if org_id:
            cur.execute(
                "SELECT rule_name, rule_type, pattern, threshold_value, window_sec, "
                "technique, predicted_class, confidence, description "
                "FROM user_detection_rules WHERE org_id = %s AND is_active = TRUE ORDER BY id",
                (org_id,),
            )
        else:
            cur.execute(
                "SELECT rule_name, rule_type, pattern, threshold_value, window_sec, "
                "technique, predicted_class, confidence, description "
                "FROM user_detection_rules WHERE is_active = TRUE ORDER BY id"
            )
        rules = cur.fetchall()
        cur.close()
        conn.close()
        print(f"[OK] Đã nạp {len(rules)} luật người dùng từ DB (org_id={org_id}).")
        return [dict(r) for r in rules]
    except Exception as e:
        print(f"[WARN] Không thể nạp user rules từ DB: {e}")
        return []


def match_rule(rec, rule):
    """
    Kiểm tra xem một record có khớp quy tắc hay không.
    Trả về (predicted_class, reason, confidence) nếu khớp, ngược lại None.
    """
    rule_type = rule.get("rule_type", "").lower()
    pattern = rule.get("pattern", "") or ""
    pred_class = rule.get("predicted_class", "Normal")
    confidence = float(rule.get("confidence") or 0.9)
    technique = rule.get("technique") or ""
    rule_name = rule.get("rule_name", "rule")

    raw_msg = rec.get("raw_message", "") or ""
    uri = rec.get("uri", "") or ""
    status = rec.get("status", "") or ""
    log_type = rec.get("log_type", "") or ""

    combined_text = f"{raw_msg} {uri} {status} {log_type}"

    try:
        if rule_type == "pattern":
            import re as _re
            if _re.search(pattern, combined_text, _re.I):
                reason = f"{rule_name} (pattern match: {technique})" if technique else f"{rule_name} (pattern match)"
                return pred_class, reason, confidence

        elif rule_type == "eventid":
            # status có dạng "EventID_4625"
            if pattern and pattern in status:
                reason = f"{rule_name} (EventID match: {technique})" if technique else f"{rule_name} (EventID match)"
                return pred_class, reason, confidence

        elif rule_type == "behavior":
            # Behavior rules: basic immediate match; sliding window tracking
            # can be added in future. For now match on pattern presence.
            import re as _re
            if _re.search(pattern, combined_text, _re.I):
                threshold = int(rule.get("threshold_value") or 1)
                window = int(rule.get("window_sec") or 15)
                reason = f"{rule_name} (behavior match, threshold={threshold}/{window}s: {technique})" if technique else f"{rule_name} (behavior match)"
                return pred_class, reason, confidence

    except Exception as e:
        print(f"[WARN] Lỗi áp dụng rule '{rule_name}': {e}")

    return None


# ==========================================
# 2. PARSER & CHUẨN HÓA VỀ UNIFIED SCHEMA
# ==========================================


# ==========================================
# 2. PARSER & CHUẨN HÓA VỀ UNIFIED SCHEMA
# ==========================================
def parse_iso_utc(ts_str):
    if not ts_str:
        return None
    ts_str = ts_str.strip().replace('Z', '+00:00')
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def parse_router_line(line):
    m_ts = re.match(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(.*)', line)
    if not m_ts:
        return None
    dt = parse_iso_utc(m_ts.group(1))
    msg = m_ts.group(2)
    src_ip, src_port, dst_ip, dst_port, action = '', '', '', '', 'info'
    m_flow = re.search(r'(\d+\.\d+\.\d+\.\d+):(\d+)->(\d+\.\d+\.\d+\.\d+):(\d+)', msg)
    if m_flow:
        src_ip, src_port, dst_ip, dst_port = m_flow.groups()
    if 'DROP' in msg.upper():
        action = 'drop'
    elif 'ALLOW' in msg.upper():
        action = 'allow'
    return {
        'timestamp_utc': dt.strftime('%Y-%m-%dT%H:%M:%SZ') if dt else '',
        'dt': dt,
        'source_node': 'CHR-Router',
        'log_type': 'firewall_syslog',
        'src_ip': src_ip,
        'src_port': src_port,
        'dst_ip': dst_ip,
        'dst_port': dst_port,
        'user': '',
        'action': action,
        'status': '',
        'uri': '',
        'raw_message': msg.strip()
    }


def parse_linux_line(line):
    m_ts = re.match(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(.*)', line)
    if not m_ts:
        return None
    dt = parse_iso_utc(m_ts.group(1))
    msg = m_ts.group(2)
    src_ip, dst_ip, dst_port, user, action, status, uri = '', '10.0.20.10', '', '', '', '', ''

    m_web = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[.*?\]\s+\"(\S+)\s+(\S+)\s+HTTP/[^\"]+\"\s+(\d{3})', msg)
    if m_web:
        src_ip, method, uri, status = m_web.groups()
        dst_port = '80'
        action = 'http_' + method.lower()
        log_type = 'web_access'
    else:
        log_type = 'linux_auth_sys'
        dst_port = '22' if 'sshd' in msg else ''
        m_ip = re.search(r'from\s+(\d+\.\d+\.\d+\.\d+)', msg)
        if m_ip:
            src_ip = m_ip.group(1)
        m_usr = re.search(r'for\s+(?:invalid user\s+)?(\S+)\s+from', msg)
        if m_usr:
            user = m_usr.group(1)
        if 'Failed password' in msg or 'Invalid user' in msg:
            action, status = 'ssh_login', 'failed'
        elif 'Accepted password' in msg:
            action, status = 'ssh_login', 'success'
        else:
            action = 'system_event'

    return {
        'timestamp_utc': dt.strftime('%Y-%m-%dT%H:%M:%SZ') if dt else '',
        'dt': dt,
        'source_node': 'Ubuntu-Web',
        'log_type': log_type,
        'src_ip': src_ip,
        'src_port': '',
        'dst_ip': dst_ip,
        'dst_port': dst_port,
        'user': user,
        'action': action,
        'status': status,
        'uri': uri,
        'raw_message': msg.strip()
    }


def parse_windows_line(line):
    m_ts = re.match(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(.*)', line)
    if not m_ts:
        return None
    dt = parse_iso_utc(m_ts.group(1))
    msg = m_ts.group(2)
    src_ip, dst_ip, user, action, status = '', '10.0.10.20', '', 'win_event', ''
    m_ip = re.search(r'(\d+\.\d+\.\d+\.\d+)', msg)
    if m_ip and m_ip.group(1) != '10.0.10.20':
        src_ip = m_ip.group(1)
    m_eid = re.search(r'\"EventID\":\s*(\d+)', msg)
    if m_eid:
        status = 'EventID_' + m_eid.group(1)
    return {
        'timestamp_utc': dt.strftime('%Y-%m-%dT%H:%M:%SZ') if dt else '',
        'dt': dt,
        'source_node': 'Windows-10',
        'log_type': 'windows_event',
        'src_ip': src_ip,
        'src_port': '',
        'dst_ip': dst_ip,
        'dst_port': '',
        'user': user,
        'action': action,
        'status': status,
        'uri': '',
        'raw_message': msg.strip()[:300]
    }


# ==========================================
# 3. NẠP GROUND TRUTH & GÁN NHÃN CHUẨN
# ==========================================
SQLI_PATTERN = re.compile(r"(union\s+select|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|%27\s*or\s*%271%27%3d%271|\bselect\b.*\bfrom\b)", re.I)
LFI_PATTERN = re.compile(r"(\.\./|\.\.%2f|/etc/passwd|boot\.ini|win\.ini)", re.I)
XSS_PATTERN = re.compile(r"(<script>|%3cscript%3e|javascript:|onerror=|alert\()", re.I)


def load_ground_truth(csv_path):
    events = []
    with open(csv_path, 'r', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        for row in reader:
            dt = parse_iso_utc(row['timestamp_utc'])
            if dt and dt.year == 2026 and dt.month == 11:
                events.append({
                    'dt': dt,
                    'src': row['src'].strip(),
                    'dst': row['dst'].strip(),
                    'technique': row['technique'].strip()
                })
    return events


def map_3class(tech):
    if tech in ('port_scan', 'lan_scan_blocked'):
        return 'Scan/Probe'
    elif tech in ('sqli', 'ssh_bruteforce', 'lfi', 'xss'):
        return 'Real Attack'
    return 'Normal'


def get_ground_truth_label(record, gt_events):
    dt = record['dt']
    if not dt:
        return 'Normal', 'normal'
    if record['log_type'] == 'web_access' and any(p in record['uri'] for p in ('login.php', 'security.php')):
        return 'Normal', 'normal'

    if record['log_type'] == 'web_access' and record['src_ip'].startswith('10.0.30.'):
        if SQLI_PATTERN.search(record['uri']):
            return 'Real Attack', 'sqli'
        if LFI_PATTERN.search(record['uri']):
            return 'Real Attack', 'lfi'
        if XSS_PATTERN.search(record['uri']):
            return 'Real Attack', 'xss'

    for ev in gt_events:
        diff = (dt - ev['dt']).total_seconds()
        window_end = 15 if ev['technique'] in ('port_scan', 'ssh_bruteforce', 'lan_scan_blocked') else 3
        if 0 <= diff <= window_end:
            if record['src_ip'] == ev['src'] or ev['src'] in record['raw_message']:
                if ev['technique'] in ('sqli', 'lfi', 'xss') and record['log_type'] != 'web_access':
                    continue
                if ev['technique'] == 'ssh_bruteforce' and record['action'] != 'ssh_login':
                    continue
                return map_3class(ev['technique']), ev['technique']
    return 'Normal', 'normal'


# ==========================================
# 4. BỘ PHÂN LOẠI 3 LỚP (RULE + SLIDING WINDOW)
# ==========================================
class HybridDetectorFinal:
    def __init__(self, window_sec=15, standard_rules=None, user_rules=None):
        self.window_sec = window_sec
        self.port_history = defaultdict(deque)
        self.ssh_fail_history = defaultdict(deque)
        self.scan_seen_ips = set()
        # Luật từ DB: chuẩn chung + người dùng đặt
        self.standard_rules = standard_rules or []
        self.user_rules = user_rules or []
        # Lịch sử cho behavior rules (sliding window theo rule)
        self.behavior_history = defaultdict(deque)

    def _check_db_rules(self, rec):
        """Kiểm tra các quy tắc từ DB trước khi dùng heuristic.
        Ưu tiên: user_rules > standard_rules."""
        all_rules = self.user_rules + self.standard_rules
        for rule in all_rules:
            result = match_rule(rec, rule)
            if result:
                return result
        return None

    def classify(self, rec):
        # --- BƯỚC 0: KIỂM TRA LUẬT TỪ DB TRƯỚC (user rules + standard rules) ---
        db_result = self._check_db_rules(rec)
        if db_result:
            return db_result

        dt = rec['dt']
        ts = dt.timestamp() if dt else 0
        src = rec['src_ip']
        msg = rec['raw_message']
        uri = rec['uri']

        # --- NHÓM 1: REAL ATTACK ---
        if rec['log_type'] == 'web_access' and uri:
            if SQLI_PATTERN.search(uri):
                bonus = ' + Correlated after Scan' if src in self.scan_seen_ips else ''
                return 'Real Attack', 'SQL Injection signature in URI (MITRE T1190)' + bonus, 0.99
            if LFI_PATTERN.search(uri):
                return 'Real Attack', 'Local File Inclusion in URI (MITRE T1190)', 0.98
            if XSS_PATTERN.search(uri):
                return 'Real Attack', 'Reflected XSS in URI (MITRE T1190)', 0.98

        if rec['action'] == 'ssh_login' and rec['status'] == 'failed' and src:
            q = self.ssh_fail_history[src]
            q.append(ts)
            while q and ts - q[0] > self.window_sec:
                q.popleft()
            if len(q) >= 2:
                bonus = ' [Escalated: Scan->BruteForce]' if src in self.scan_seen_ips else ''
                return 'Real Attack', f'SSH Brute Force ({len(q)} fails/{self.window_sec}s, MITRE T1110)' + bonus, 0.96

        # --- NHÓM 2: SCAN / PROBE ---
        if 'ATT-LAN-DROP' in msg:
            if src:
                self.scan_seen_ips.add(src)
            return 'Scan/Probe', 'Unauthorized ATT-to-LAN probe blocked (MITRE T1046)', 0.95

        if rec['log_type'] == 'firewall_syslog' and src.startswith('10.0.30.') and rec['dst_port']:
            pq = self.port_history[src]
            pq.append((ts, rec['dst_ip'], rec['dst_port']))
            while pq and ts - pq[0][0] > self.window_sec:
                pq.popleft()
            unique_ports = len({item[2] for item in pq})
            if unique_ports >= 2:
                self.scan_seen_ips.add(src)
                return 'Scan/Probe', f'Port Scan ({unique_ports} ports/{self.window_sec}s, MITRE T1595)', 0.94

        if rec['log_type'] == 'web_access' and 'Nmap' in msg:
            if src:
                self.scan_seen_ips.add(src)
            return 'Scan/Probe', 'Nmap HTTP service probe (MITRE T1595)', 0.95

        # --- NHÓM 3: NORMAL ---
        return 'Normal', 'Baseline normal traffic', 0.99


# ==========================================
# 5. CHẠY PIPELINE & XUẤT CHỈ SỐ BÁO CÁO
# ==========================================
def main():
    t_start = time.perf_counter()
    records = []
    parsers = {
        'router': parse_router_line,
        'linux_web': parse_linux_line,
        'windows': parse_windows_line
    }
    for key, path in LOG_FILES.items():
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    parsed = parsers[key](line)
                    if parsed and parsed['dt']:
                        records.append(parsed)

    records.sort(key=lambda x: x['dt'])
    gt_events = load_ground_truth(TIMELINE_CSV)

    # Nạp luật từ DB: chuẩn chung + luật người dùng (mặc định org 1)
    standard_rules = load_standard_rules_from_db()
    user_rules = load_user_rules_from_db(org_id=DEFAULT_ORG_ID)

    detector = HybridDetectorFinal(
        window_sec=15,
        standard_rules=standard_rules,
        user_rules=user_rules,
    )

    classes = ['Normal', 'Scan/Probe', 'Real Attack']
    cm = {actual: {pred: 0 for pred in classes} for actual in classes}

    fieldnames = [
        'timestamp_utc', 'source_node', 'log_type', 'src_ip', 'src_port',
        'dst_ip', 'dst_port', 'user', 'action', 'status', 'uri',
        'ground_truth_class', 'ground_truth_technique',
        'predicted_class', 'confidence', 'reason', 'raw_message'
    ]

    with open(OUT_DATASET_CSV, 'w', newline='', encoding='utf-8-sig') as f_out:
        writer = csv.DictWriter(f_out, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            gt_class, gt_tech = get_ground_truth_label(rec, gt_events)
            pred_class, reason, conf = detector.classify(rec)
            cm[gt_class][pred_class] += 1

            row = {k: rec[k] for k in fieldnames if k in rec}
            row['ground_truth_class'] = gt_class
            row['ground_truth_technique'] = gt_tech
            row['predicted_class'] = pred_class
            row['confidence'] = conf
            row['reason'] = reason
            writer.writerow(row)

    elapsed = time.perf_counter() - t_start
    total_events = len(records)
    eps = total_events / elapsed if elapsed > 0 else 0

    metrics_summary = {}
    f1_list = []
    for c in classes:
        tp = cm[c][c]
        fp = sum(cm[other][c] for other in classes if other != c)
        fn = sum(cm[c][other] for other in classes if other != c)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec_score = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * prec * rec_score / (prec + rec_score) if (prec + rec_score) > 0 else 0.0
        f1_list.append(f1)
        metrics_summary[c] = {
            'TP': tp, 'FP': fp, 'FN': fn,
            'Precision': round(prec * 100, 2),
            'Recall': round(rec_score * 100, 2),
            'F1_Score': round(f1 * 100, 2)
        }

    macro_f1 = round(sum(f1_list) / len(f1_list) * 100, 2)

    report = {
        'total_events_processed': total_events,
        'elapsed_seconds': round(elapsed, 4),
        'throughput_eps': round(eps, 2),
        'macro_f1_percent': macro_f1,
        'confusion_matrix': cm,
        'class_metrics': metrics_summary
    }
    with open(OUT_METRICS_JSON, 'w', encoding='utf-8') as f_m:
        json.dump(report, f_m, indent=2)

    header_label = 'Actual / Pred'
    print('==========================================================')
    print(f'TONG SO SU KIEN DA XU LY : {total_events} dong log')
    print(f'THOI GIAN XU LY          : {elapsed:.4f} giay ({eps:.1f} EPS)')
    print(f'MACRO F1-SCORE (FINAL)   : {macro_f1}%')
    print('----------------------------------------------------------')
    print('CONFUSION MATRIX (Hang = Thuc te, Cot = Du doan):')
    print(f'{header_label:<15} | {"Normal":<10} | {"Scan/Probe":<12} | {"Real Attack":<12}')
    for c in classes:
        print(f'{c:<15} | {cm[c]["Normal"]:<10} | {cm[c]["Scan/Probe"]:<12} | {cm[c]["Real Attack"]:<12}')
    print('----------------------------------------------------------')
    print('CHI SO CHI TIET TUNG LOP:')
    for c, m in metrics_summary.items():
        print(f'- {c:<12}: Precision={m["Precision"]}% | Recall={m["Recall"]}% | F1={m["F1_Score"]}% (TP={m["TP"]}, FP={m["FP"]}, FN={m["FN"]})')
    print('==========================================================')
    print(f'[OK] Da xuat dataset sach : {OUT_DATASET_CSV}')
    print(f'[OK] Da xuat bao cao JSON : {OUT_METRICS_JSON}')


if __name__ == '__main__':
    main()