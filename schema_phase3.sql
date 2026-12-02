-- =============================================================================
# schema_phase3.sql - Cơ sở dữ liệu SIEM Giai đoạn 3 (Multi-tenant)
# Chạy sau schema_phase2.sql
-- =============================================================================

-- =============================================================================
# 1. BẢNG TỔ CHỨC (Organization) - Multi-tenant isolation
-- =============================================================================
CREATE TABLE IF NOT EXISTS organizations (
    id SERIAL PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,          -- mã tổ chức, dùng trong URL/API
    plan VARCHAR(50) DEFAULT 'starter',         -- starter, pro, enterprise
    status VARCHAR(20) DEFAULT 'active',        -- active, suspended, expired
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =============================================================================
# 2. BẢNG NGƯỜI DÙNG (User) - thuộc về tổ chức
-- =============================================================================
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    email VARCHAR(200) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'viewer',          -- admin, analyst, viewer
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_org_username ON users(org_id, username);

-- =============================================================================
# 3. BẢNG QUOTA (Hạn mức log/ngày) - theo tổ chức
-- =============================================================================
CREATE TABLE IF NOT EXISTS quotas (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    daily_log_limit INTEGER DEFAULT 100000,     -- số log tối đa/ngày
    daily_alert_limit INTEGER DEFAULT 1000,     -- số cảnh báo tối đa/ngày
    retention_days INTEGER DEFAULT 30,          -- số ngày giữ raw log
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(org_id)
);

-- =============================================================================
# 4. BẢNG USAGE (Theo dõi sử dụng log/ngày)
-- =============================================================================
CREATE TABLE IF NOT EXISTS daily_usage (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    log_date DATE NOT NULL,
    total_logs INTEGER DEFAULT 0,
    alert_logs INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(org_id, log_date)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_org_date ON daily_usage(org_id, log_date);

-- =============================================================================
# 6. BẢNG API KEY (Cho tích hợp bên thứ 3)
-- =============================================================================
CREATE TABLE IF NOT EXISTS api_keys (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(100),
    key_hash VARCHAR(255) UNIQUE NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    last_used_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    UNIQUE(org_id, name)
);

-- =============================================================================
# 7. CẬP NHẬT BẢNG security_events - Thêm org_id cho multi-tenant
-- =============================================================================
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_security_events_org ON security_events(org_id);
CREATE INDEX IF NOT EXISTS idx_security_events_org_time ON security_events(org_id, timestamp_utc DESC);

-- =============================================================================
# 8. DỮ LIỆU MẪU (Organization mặc định)
-- =============================================================================
INSERT INTO organizations (name, slug, plan, status)
VALUES ('Công ty-demo', 'demo', 'starter', 'active')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO quotas (org_id, daily_log_limit, daily_alert_limit, retention_days)
SELECT id, 100000, 1000, 30 FROM organizations WHERE slug = 'demo'
ON CONFLICT (org_id) DO NOTHING;

-- =============================================================================
# 9. BẢNG THIẾT BỊ (Device Management)
-- =============================================================================
CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(200) NOT NULL,
    device_type VARCHAR(50) NOT NULL,           -- router, linux, windows, firewall, etc.
    ip_address INET NOT NULL,
    syslog_port INTEGER DEFAULT 514,            -- cổng syslog
    syslog_protocol VARCHAR(10) DEFAULT 'UDP',  -- UDP, TCP, TLS
    status VARCHAR(20) DEFAULT 'offline',       -- online, offline, warning
    last_heartbeat TIMESTAMP WITH TIME ZONE,
    total_events INTEGER DEFAULT 0,
    alert_events INTEGER DEFAULT 0,
    config JSONB DEFAULT '{}',                  -- cấu hình chi tiết thiết bị
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_org ON devices(org_id);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_org_ip ON devices(org_id, ip_address);

-- =============================================================================
# 10. BẢNG HEARTBEAT (Trạng thái thiết bị real-time)
-- =============================================================================
CREATE TABLE IF NOT EXISTS device_heartbeat (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    timestamp_utc TIMESTAMP WITH TIME ZONE NOT NULL,
    status VARCHAR(20) NOT NULL,
    message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_heartbeat_device ON device_heartbeat(device_id);
CREATE INDEX IF NOT EXISTS idx_heartbeat_time ON device_heartbeat(timestamp_utc DESC);

-- =============================================================================
# 11. BẢNG LUẬT CHUẨN (Standard Rules) - Chuẩn chung hệ thống
-- =============================================================================
CREATE TABLE IF NOT EXISTS standard_rules (
    id SERIAL PRIMARY KEY,
    rule_name VARCHAR(200) NOT NULL,
    rule_type VARCHAR(50) NOT NULL,           -- pattern, eventid, behavior, etc.
    pattern TEXT NOT NULL,                    -- regex pattern hoặc giá trị EventID
    technique VARCHAR(100),                   -- MITRE ATT&CK technique ID (T1190, T1110, etc.)
    predicted_class VARCHAR(20) NOT NULL CHECK (predicted_class IN ('Normal','Scan/Probe','Real Attack')),
    confidence FLOAT DEFAULT 0.90,
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_standard_rules_type ON standard_rules(rule_type);
CREATE INDEX IF NOT EXISTS idx_standard_rules_class ON standard_rules(predicted_class);
CREATE INDEX IF NOT EXISTS idx_standard_rules_active ON standard_rules(is_active);

-- =============================================================================
# 12. BẢNG LUẬT NGƯỜI DỤNG ĐẶT (User Detection Rules)
-- =============================================================================
CREATE TABLE IF NOT EXISTS user_detection_rules (
    id SERIAL PRIMARY KEY,
    org_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
    rule_name VARCHAR(200) NOT NULL,
    rule_type VARCHAR(50) NOT NULL,           -- pattern, eventid, behavior
    pattern TEXT NOT NULL,
    threshold_value INTEGER,                  -- số lần sự kiện (cho behavior)
    window_sec INTEGER DEFAULT 15,            -- cửa sổ thời gian giây (cho behavior)
    technique VARCHAR(100),                   -- MITRE ATT&CK technique ID
    predicted_class VARCHAR(20) NOT NULL CHECK (predicted_class IN ('Normal','Scan/Probe','Real Attack')),
    confidence FLOAT DEFAULT 0.85,
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_by INTEGER REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_rules_org ON user_detection_rules(org_id);
CREATE INDEX IF NOT EXISTS idx_user_rules_type ON user_detection_rules(rule_type);
CREATE INDEX IF NOT EXISTS idx_user_rules_class ON user_detection_rules(predicted_class);
CREATE INDEX IF NOT EXISTS idx_user_rules_active ON user_detection_rules(is_active);

-- =============================================================================
# 13. DỮ LIỆU MẪU LUẬT CHUẨN
-- =============================================================================
INSERT INTO standard_rules (rule_name, rule_type, pattern, technique, predicted_class, confidence, description)
VALUES 
    ('SQL Injection - UNION SELECT', 'pattern', '(?i)(union\s+select|union\s+all\s+select)', 'T1190', 'Real Attack', 0.99, 'Phát hiện SQL Injection qua UNION SELECT'),
    ('SQL Injection - OR 1=1', 'pattern', "(?i)(or\s+['\"]?1['\"]?\s*=\s*['\"]?1)", 'T1190', 'Real Attack', 0.98, 'Phát hiện SQL Injection qua OR 1=1'),
    ('Local File Inclusion', 'pattern', '(?i)(\.\./|\.\.%2f|/etc/passwd|boot\.ini|win\.ini)', 'T1190', 'Real Attack', 0.97, 'Phát hiện LFI (Local File Inclusion)'),
    ('Cross-Site Scripting', 'pattern', '(?i)(<script>|%3cscript%3e|javascript:|onerror=|alert\()', 'T1190', 'Real Attack', 0.96, 'Phát hiện XSS (Cross-Site Scripting)'),
    ('Windows Failed Login', 'eventid', '4625', 'T1110', 'Scan/Probe', 0.70, 'Windows EventID 4625 - Đăng nhập thất bại'),
    ('Windows Process Created', 'eventid', '4688', 'T1059', 'Normal', 0.50, 'Windows EventID 4688 - Tạo tiến trình mới'),
    ('Nmap Port Scan', 'pattern', '(?i)(nmap|port.scan|scanning)', 'T1595', 'Scan/Probe', 0.95, 'Phát hiện Nmap dò quét cổng'),
    ('SSH Failed Password', 'pattern', '(?i)(failed password|invalid user)', 'T1110', 'Scan/Probe', 0.60, 'Phát hiện SSH đăng nhập thất bại đơn lần'),
ON CONFLICT (rule_name) DO NOTHING;

-- =============================================================================
# 11. DỮ LIỆU MẪU THIẾT BỊ
-- =============================================================================
INSERT INTO devices (org_id, name, device_type, ip_address, syslog_port, syslog_protocol, status, total_events, alert_events, config)
SELECT id, 'MikroTik CHR Router', 'router', '10.0.10.1'::inet, 514, 'UDP', 'online', 1419, 12,
       '{"vendor": "MikroTik", "model": "CHR", "location": "Lab Router"}'::jsonb
FROM organizations WHERE slug = 'demo'
ON CONFLICT (org_id, ip_address) DO NOTHING;

INSERT INTO devices (org_id, name, device_type, ip_address, syslog_port, syslog_protocol, status, total_events, alert_events, config)
SELECT id, 'Ubuntu Web Server', 'linux_web', '10.0.20.10'::inet, 514, 'UDP', 'online', 36, 0,
       '{"vendor": "Canonical", "model": "Ubuntu 22.04", "location": "Lab Web"}'::jsonb
FROM organizations WHERE slug = 'demo'
ON CONFLICT (org_id, ip_address) DO NOTHING;

INSERT INTO devices (org_id, name, device_type, ip_address, syslog_port, syslog_protocol, status, total_events, alert_events, config)
SELECT id, 'Windows 10 Sysmon', 'windows', '10.0.10.20'::inet, 514, 'UDP', 'online', 5, 2,
       '{"vendor": "Microsoft", "model": "Windows 10", "location": "Lab Windows"}'::jsonb
FROM organizations WHERE slug = 'demo'
ON CONFLICT (org_id, ip_address) DO NOTHING;
