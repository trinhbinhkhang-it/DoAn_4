-- =============================================================================
-- schema_realtime.sql - Hot storage cho SIEM realtime pipeline
-- =============================================================================

CREATE TABLE IF NOT EXISTS events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(64) UNIQUE NOT NULL,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    source_ip VARCHAR(64),
    source_node VARCHAR(200),
    hostname VARCHAR(200),
    log_type VARCHAR(100),
    facility INTEGER,
    severity INTEGER,
    src_ip VARCHAR(64),
    src_port VARCHAR(16),
    dst_ip VARCHAR(64),
    dst_port VARCHAR(16),
    action VARCHAR(100),
    status VARCHAR(100),
    uri TEXT,
    predicted_class VARCHAR(20) NOT NULL DEFAULT 'Normal',
    confidence FLOAT DEFAULT 0.0,
    reason TEXT,
    raw_message TEXT,
    metadata JSONB DEFAULT '{}'::jsonb,
    device_id INTEGER,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_events_class ON events(predicted_class);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_node ON events(source_node);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);

-- Alias view cho code cu
CREATE OR REPLACE VIEW security_events AS SELECT * FROM events;

CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    device_type VARCHAR(50),
    ip_address VARCHAR(64),
    syslog_port INTEGER DEFAULT 1514,
    syslog_protocol VARCHAR(10) DEFAULT 'UDP',
    source_node VARCHAR(200),
    hostname VARCHAR(200),
    status VARCHAR(20) DEFAULT 'online',
    total_events INTEGER DEFAULT 0,
    alert_events INTEGER DEFAULT 0,
    last_seen TIMESTAMPTZ,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address);
CREATE INDEX IF NOT EXISTS idx_devices_node ON devices(source_node);
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_name ON devices(name);

CREATE TABLE IF NOT EXISTS standard_rules (
    id SERIAL PRIMARY KEY,
    rule_name VARCHAR(200) NOT NULL UNIQUE,
    rule_type VARCHAR(50) NOT NULL,
    pattern TEXT NOT NULL,
    technique VARCHAR(100),
    predicted_class VARCHAR(20) NOT NULL,
    confidence FLOAT DEFAULT 0.9,
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_detection_rules (
    id SERIAL PRIMARY KEY,
    org_id INTEGER DEFAULT 1,
    rule_name VARCHAR(200) NOT NULL,
    rule_type VARCHAR(50) NOT NULL,
    pattern TEXT NOT NULL,
    threshold_value INTEGER,
    window_sec INTEGER DEFAULT 15,
    technique VARCHAR(100),
    predicted_class VARCHAR(20) NOT NULL,
    confidence FLOAT DEFAULT 0.85,
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_by INTEGER,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Tu dong boc tach nguon tan cong (khong can them thu cong)
CREATE TABLE IF NOT EXISTS threat_intel (
    id SERIAL PRIMARY KEY,
    ip VARCHAR(64) UNIQUE NOT NULL,
    first_seen TIMESTAMPTZ DEFAULT NOW(),
    last_seen TIMESTAMPTZ DEFAULT NOW(),
    attack_count INTEGER DEFAULT 0,
    classes JSONB DEFAULT '[]'::jsonb,
    techniques JSONB DEFAULT '[]'::jsonb,
    source_nodes JSONB DEFAULT '[]'::jsonb,
    max_severity INTEGER DEFAULT 0,
    last_reason TEXT,
    last_raw_message TEXT,
    status VARCHAR(20) DEFAULT 'active',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_ip ON threat_intel(ip);
CREATE INDEX IF NOT EXISTS idx_threat_last ON threat_intel(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_threat_status ON threat_intel(status);

CREATE TABLE IF NOT EXISTS device_heartbeats (
    id BIGSERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    timestamp_utc TIMESTAMPTZ DEFAULT NOW(),
    status VARCHAR(20),
    message TEXT
);

CREATE INDEX IF NOT EXISTS idx_hb_device ON device_heartbeats(device_id);
CREATE INDEX IF NOT EXISTS idx_hb_time ON device_heartbeats(timestamp_utc DESC);
