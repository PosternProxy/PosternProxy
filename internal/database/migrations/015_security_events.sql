CREATE TABLE IF NOT EXISTS security_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    proxy_host_id INTEGER REFERENCES proxy_hosts(id) ON DELETE SET NULL,
    category      TEXT    NOT NULL,
    outcome       TEXT    NOT NULL,
    domain        TEXT    NOT NULL DEFAULT '',
    path          TEXT    NOT NULL DEFAULT '',
    client_ip     TEXT    NOT NULL DEFAULT '',
    reason        TEXT    NOT NULL DEFAULT '',
    detail        TEXT    NOT NULL DEFAULT '',
    count         INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1),
    observed_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_observed ON security_events(observed_at, id);
CREATE INDEX IF NOT EXISTS idx_security_events_server ON security_events(server_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_security_events_host ON security_events(proxy_host_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_security_events_category ON security_events(category, observed_at);
