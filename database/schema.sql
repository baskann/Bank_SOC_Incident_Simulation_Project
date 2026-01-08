-- logs table - stores all generated logs
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    log_type TEXT NOT NULL,  -- atm, api, iam
    severity TEXT DEFAULT 'info',
    source TEXT,
    raw_data TEXT,  -- json blob with all fields
    processed INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- incidents table
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    incident_type TEXT NOT NULL,  -- atm_bruteforce, api_abuse, account_compromise
    severity TEXT NOT NULL,
    status TEXT DEFAULT 'open',
    assigned_to TEXT,
    related_logs TEXT,  -- comma separated log ids
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT,
    resolved_at TEXT,
    escalated INTEGER DEFAULT 0,
    kvkk_relevant INTEGER DEFAULT 0,
    notes TEXT
);

-- alerts table
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER,
    alert_type TEXT NOT NULL,
    message TEXT NOT NULL,
    triggered_by TEXT,  -- rule name
    acknowledged INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- playbook_runs table
CREATE TABLE IF NOT EXISTS playbook_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name TEXT NOT NULL,
    incident_id INTEGER,
    status TEXT DEFAULT 'running',  -- running, completed, failed
    steps_completed TEXT,  -- json array of completed steps
    started_at TEXT DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    result TEXT,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- notifications table
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_type TEXT NOT NULL,  -- email, slack
    recipient TEXT,
    subject TEXT,
    body TEXT NOT NULL,
    incident_id INTEGER,
    sent_at TEXT DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'sent',
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- compliance_checks table
CREATE TABLE IF NOT EXISTS compliance_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    framework TEXT NOT NULL,  -- kvkk, iso27001
    control_id TEXT,
    status TEXT DEFAULT 'pending',  -- pending, compliant, non_compliant
    notes TEXT,
    checked_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- timeline_events for incident tracking
CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    actor TEXT,  -- system, analyst, playbook
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- indexes for better query performance
CREATE INDEX IF NOT EXISTS idx_logs_type ON logs(log_type);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
