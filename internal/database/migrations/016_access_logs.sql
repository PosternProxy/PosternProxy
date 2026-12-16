-- Security events slice 2: per-host access logging and per-server access-log
-- retention and masking (ADR 0020; owner decisions D1 and D4).

-- Access logging is off by default, so an upgraded node's generated Caddy
-- configuration is unchanged until an admin opts a host in. Stream hosts
-- have no access log (decision D3). Host update triggers from 003 already
-- queue a configuration revision when these change.
ALTER TABLE proxy_hosts ADD COLUMN access_log_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE redirection_hosts ADD COLUMN access_log_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dead_hosts ADD COLUMN access_log_enabled INTEGER NOT NULL DEFAULT 0;

-- One access log per server across all its hosts: size and age limits set by
-- an admin (10 MB to 10 GB, 1 to 90 days) and masking of client addresses as
-- rows are written. The service validates the ranges; the checks here guard
-- the stored values.
ALTER TABLE servers ADD COLUMN access_log_max_mb INTEGER NOT NULL DEFAULT 100
    CHECK (access_log_max_mb BETWEEN 10 AND 10240);
ALTER TABLE servers ADD COLUMN access_log_max_days INTEGER NOT NULL DEFAULT 7
    CHECK (access_log_max_days BETWEEN 1 AND 90);
ALTER TABLE servers ADD COLUMN access_log_mask_ip INTEGER NOT NULL DEFAULT 0
    CHECK (access_log_mask_ip IN (0, 1));

CREATE TRIGGER IF NOT EXISTS server_config_access_log
AFTER UPDATE OF access_log_max_mb, access_log_max_days, access_log_mask_ip ON servers
WHEN OLD.access_log_max_mb != NEW.access_log_max_mb
  OR OLD.access_log_max_days != NEW.access_log_max_days
  OR OLD.access_log_mask_ip != NEW.access_log_mask_ip
BEGIN
    UPDATE server_config_state
    SET desired_revision = desired_revision + 1,
        status = 'queued',
        error = '',
        updated_at = datetime('now')
    WHERE server_id = NEW.id;
END;
