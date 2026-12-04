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

CREATE TABLE IF NOT EXISTS device_heartbeats (
    id BIGSERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    timestamp_utc TIMESTAMPTZ DEFAULT NOW(),
    status VARCHAR(20),
    message TEXT
);

CREATE INDEX IF NOT EXISTS idx_hb_device ON device_heartbeats(device_id);
CREATE INDEX IF NOT EXISTS idx_hb_time ON device_heartbeats(timestamp_utc DESC);
