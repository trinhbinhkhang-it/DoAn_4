-- =============================================================================
# schema.sql - Cấu trúc cơ sở dữ liệu SIEM (PostgreSQL / TimescaleDB)
# Chạy: psql -U siem_user -d siem_db -f schema.sql
-- =============================================================================

-- Bảng sự kiện bảo mật (Hot storage)
CREATE TABLE IF NOT EXISTS security_events (
    id SERIAL PRIMARY KEY,
    timestamp_utc TIMESTAMP WITH TIME ZONE NOT NULL,
    source_node VARCHAR(100),
    log_type VARCHAR(50),
    src_ip INET,
    src_port INTEGER,
    dst_ip INET,
    dst_port INTEGER,
    user_name VARCHAR(100),
    action VARCHAR(100),
    status VARCHAR(100),
    uri TEXT,
    predicted_class VARCHAR(20) CHECK (predicted_class IN ('Normal','Scan/Probe','Real Attack')),
    confidence FLOAT,
    reason TEXT,
    raw_message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Index cho truy vấn nhanh
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_class ON security_events(predicted_class);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_node ON security_events(source_node);

-- Bảng cấu hình hệ thống (email, threshold, v.v.)
CREATE TABLE IF NOT EXISTS system_config (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Bảng log truy cập admin (audit trail)
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100),
    action VARCHAR(100),
    detail TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- (Tuỳ chọn) Chuyển sang hypertable nếu dùng TimescaleDB
-- SELECT create_hypertable('security_events', 'timestamp_utc', if_not_exists => TRUE);
