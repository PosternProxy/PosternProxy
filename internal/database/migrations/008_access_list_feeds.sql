-- Access-list match mode and external IP feeds.
--
-- match_mode is 'client' (the trusted visitor IP, the historical behavior) or
-- 'peer' (the socket address, for locking an origin to a CDN/WAF edge).
-- A feed is a provider preset or https URL whose ranges are stored as
-- access_list_clients rows tagged with feed_id. Manual rows stay untagged.

ALTER TABLE access_lists ADD COLUMN match_mode TEXT NOT NULL DEFAULT 'client';

CREATE TABLE IF NOT EXISTS access_list_feeds (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
    kind           TEXT    NOT NULL CHECK (kind IN ('provider', 'url')),
    ref            TEXT    NOT NULL,
    directive      TEXT    NOT NULL CHECK (directive IN ('allow', 'deny')),
    as_of          TEXT    NOT NULL DEFAULT '',
    created_at     TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at     TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Nullable: NULL marks a hand-entered rule. Feed rows are deleted with the
-- feed by the service; deleting the access list cascades the clients via
-- access_list_id regardless.
ALTER TABLE access_list_clients ADD COLUMN feed_id INTEGER;

CREATE INDEX IF NOT EXISTS idx_access_list_clients_feed ON access_list_clients(feed_id);
CREATE INDEX IF NOT EXISTS idx_access_list_feeds_list ON access_list_feeds(access_list_id);
