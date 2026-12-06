-- Distributed certificate management: per-server TLS validation mode,
-- certificate grouping (per-domain or per-host SAN), controller ACME account
-- storage, and centrally-orchestrated managed certificates (keys remain on the
-- serving node; only public chains are tracked here).

-- TLS validation mode: 'self' (this server validates its own domains, the
-- existing per-node behaviour) or 'remote' (a selected validator node answers
-- the ACME HTTP-01 challenge on this server's behalf). Existing rows default
-- to 'self'.
ALTER TABLE servers ADD COLUMN tls_validation_mode TEXT NOT NULL DEFAULT 'self';

-- When tls_validation_mode = 'remote', the servers.id of the validator node;
-- NULL in 'self' mode.
ALTER TABLE servers ADD COLUMN validator_server_id INTEGER;

-- Certificate grouping for remote validation mode: 'per_domain' (default,
-- isolated blast radius) or 'per_host' (shared SAN certificate per host).
ALTER TABLE servers ADD COLUMN tls_cert_grouping TEXT NOT NULL DEFAULT 'per_domain';

CREATE TRIGGER IF NOT EXISTS server_config_tls_validation
AFTER UPDATE OF tls_validation_mode, validator_server_id, tls_cert_grouping ON servers
WHEN OLD.tls_validation_mode != NEW.tls_validation_mode
  OR COALESCE(OLD.validator_server_id, 0) != COALESCE(NEW.validator_server_id, 0)
  OR OLD.tls_cert_grouping != NEW.tls_cert_grouping
BEGIN
    UPDATE server_config_state
    SET desired_revision = desired_revision + 1,
        status = 'queued',
        error = '',
        updated_at = datetime('now')
    WHERE server_id = NEW.id;
END;

-- Controller-owned ACME accounts, keyed by directory URL. Private account keys
-- are encrypted at rest with AES-256-GCM.
CREATE TABLE IF NOT EXISTS acme_accounts (
    directory_url TEXT PRIMARY KEY,
    account_url   TEXT NOT NULL DEFAULT '',
    key_encrypted TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Centrally-orchestrated ACME certificates for servers in 'remote' validation
-- mode. The private key stays on server_id (identified by key_id); cert_path
-- points to the public signed chain stored on the controller. subject_key is
-- 'domain:<fqdn>' in per_domain mode or '<resource_type>:<id>' in per_host
-- mode. domain_names holds the desired SAN list; issued_domains holds the SAN
-- list covered by the currently stored cert_path. pending_key_id and
-- pending_csr_pem hold an in-progress public CSR so retries reuse the same
-- node-local key instead of generating a new key on every failed attempt.
CREATE TABLE IF NOT EXISTS managed_certificates (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id            INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    subject_key          TEXT    NOT NULL,
    domain               TEXT    NOT NULL,
    domain_names         TEXT    NOT NULL DEFAULT '[]',
    issued_domains       TEXT    NOT NULL DEFAULT '[]',
    key_id               TEXT    NOT NULL DEFAULT '',
    cert_path            TEXT,
    expires_at           TEXT,
    renew_after          TEXT,
    status               TEXT    NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'issuing', 'active', 'renewal_pending', 'error')),
    last_error           TEXT    NOT NULL DEFAULT '',
    last_attempt_at      TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_retry_at        TEXT,
    pending_key_id       TEXT    NOT NULL DEFAULT '',
    pending_csr_pem      TEXT    NOT NULL DEFAULT '',
    pending_domains      TEXT    NOT NULL DEFAULT '[]',
    ari_cert_id          TEXT    NOT NULL DEFAULT '',
    ari_next_check_at    TEXT,
    created_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at           TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE(server_id, subject_key)
);

CREATE INDEX IF NOT EXISTS idx_managed_certificates_server ON managed_certificates(server_id);

CREATE TRIGGER IF NOT EXISTS managed_certificates_config_insert
AFTER INSERT ON managed_certificates
WHEN NEW.cert_path IS NOT NULL
BEGIN
    UPDATE server_config_state
    SET desired_revision = desired_revision + 1,
        status = 'queued',
        error = '',
        updated_at = datetime('now')
    WHERE server_id = NEW.server_id;
END;

CREATE TRIGGER IF NOT EXISTS managed_certificates_config_update
AFTER UPDATE OF key_id, cert_path, issued_domains ON managed_certificates
WHEN COALESCE(OLD.key_id, '') != COALESCE(NEW.key_id, '')
  OR COALESCE(OLD.cert_path, '') != COALESCE(NEW.cert_path, '')
  OR COALESCE(OLD.issued_domains, '[]') != COALESCE(NEW.issued_domains, '[]')
BEGIN
    UPDATE server_config_state
    SET desired_revision = desired_revision + 1,
        status = 'queued',
        error = '',
        updated_at = datetime('now')
    WHERE server_id = NEW.server_id;
END;

CREATE TRIGGER IF NOT EXISTS managed_certificates_config_delete
AFTER DELETE ON managed_certificates
WHEN OLD.cert_path IS NOT NULL
BEGIN
    UPDATE server_config_state
    SET desired_revision = desired_revision + 1,
        status = 'queued',
        error = '',
        updated_at = datetime('now')
    WHERE server_id = OLD.server_id;
END;
