CREATE TABLE IF NOT EXISTS waf_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    proxy_host_id INTEGER REFERENCES proxy_hosts(id) ON DELETE SET NULL,
    domain        TEXT    NOT NULL DEFAULT '',
    path          TEXT    NOT NULL,
    rule_id       TEXT    NOT NULL,
    action        TEXT    NOT NULL CHECK (action IN ('logged', 'denied')),
    observed_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waf_events_server ON waf_events(server_id, id);
CREATE INDEX IF NOT EXISTS idx_waf_events_host ON waf_events(proxy_host_id, id);
