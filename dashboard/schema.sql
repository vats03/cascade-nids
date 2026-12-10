PRAGMA journal_mode = WAL;

-- One row per window-level alert.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id              TEXT PRIMARY KEY,
    window_id             TEXT NOT NULL,
    detected_at_utc       TEXT NOT NULL,
    window_start_utc      TEXT NOT NULL,
    pcap_source           TEXT NOT NULL,
    host_ip               TEXT NOT NULL,
    verdict               TEXT NOT NULL CHECK (verdict IN ('BENIGN','MALICIOUS')),
    severity              TEXT,
    attack_tier           TEXT,
    mitre_technique_id    TEXT,
    decided_by            TEXT NOT NULL CHECK (decided_by IN ('STAGE1','STAGE2')),
    stage1_prob           REAL NOT NULL,
    override_name         TEXT,
    stage2_json           TEXT,
    mitigation_action     TEXT NOT NULL DEFAULT 'SIMULATED_ALERT',
    latency_ms            REAL NOT NULL
);

-- Flows belonging to each alert (a window has many destinations).
CREATE TABLE IF NOT EXISTS alert_flows (
    alert_id     TEXT NOT NULL REFERENCES alerts(alert_id),
    flow_index   INTEGER NOT NULL,
    zeek_uid     TEXT NOT NULL,
    src_ip       TEXT, src_port INTEGER,
    dst_ip       TEXT, dst_port INTEGER,
    protocol     TEXT,
    service      TEXT,
    domain       TEXT,
    is_evidence  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (alert_id, flow_index)
);
