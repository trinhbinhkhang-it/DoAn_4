-- =============================================================================
# schema_phase2.sql - Cơ sở dữ liệu SIEM Giai đoạn 2 (PostgreSQL / TimescaleDB)
# Hot storage: Chỉ lưu CẢNH BÁO (Real Attack + Scan/Probe)
# Cold storage: Raw log nằm MinIO (ngoài DB)
-- =============================================================================

-- Bảng sự kiện cảnh báo (Hot storage - truy vấn nhanh, dữ liệu ít)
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
    minio_object_name VARCHAR(500),  -- Tham chiếu tới raw log trong cold storage
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Index cho truy vấn nhanh
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_class ON security_events(predicted_class);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_node ON security_events(source_node);
CREATE INDEX IF NOT EXISTS idx_events_minio ON security_events(minio_object_name);

-- Bảng cấu hình hệ thống
CREATE TABLE IF NOT EXISTS system_config (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Bảng audit log truy cập admin
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100),
    action VARCHAR(100),
    detail TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Bảng thống kê real-time (aggregated)
CREATE TABLE IF NOT EXISTS realtime_stats (
    id SERIAL PRIMARY KEY,
    window_start TIMESTAMP WITH TIME ZONE NOT NULL,
    window_end TIMESTAMP WITH TIME ZONE NOT NULL,
    total_events INTEGER DEFAULT 0,
    alert_events INTEGER DEFAULT 0,
    real_attack_count INTEGER DEFAULT 0,
    scan_probe_count INTEGER DEFAULT 0,
    normal_count INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_realtime_window ON realtime_stats(window_start DESC);

-- (Tuỳ chọn) Chuyển sang hypertable nếu dùng TimescaleDB
-- SELECT create_hypertable('security_events', 'timestamp_utc', if_not_exists => TRUE);
-- SELECT create_hypertable('realtime_stats', 'window_start', if_not_exists => TRUE);
