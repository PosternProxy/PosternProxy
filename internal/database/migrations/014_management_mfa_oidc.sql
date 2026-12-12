ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'
    CHECK (auth_source IN ('local', 'oidc'));
ALTER TABLE users ADD COLUMN totp_secret_encrypted TEXT;      -- NULL = not enrolled
ALTER TABLE users ADD COLUMN totp_enabled_at TEXT;            -- NULL until confirmed
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;  -- replay guard

CREATE TABLE user_recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,   -- SHA-256 hex of the normalized code
    used_at    TEXT,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX user_recovery_codes_user ON user_recovery_codes(user_id);

CREATE TABLE auth_mfa_challenges (
    id_hash    TEXT    PRIMARY KEY, -- SHA-256 of the challenge token
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT    NOT NULL
);

CREATE TABLE oidc_provider (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),  -- singleton in v1
    enabled                  INTEGER NOT NULL DEFAULT 0,
    display_name             TEXT    NOT NULL DEFAULT 'Single sign-on',
    issuer_url               TEXT    NOT NULL DEFAULT '',
    client_id                TEXT    NOT NULL DEFAULT '',
    client_secret_encrypted  TEXT    NOT NULL DEFAULT '',
    scopes                   TEXT    NOT NULL DEFAULT 'openid profile email',
    role_claim               TEXT    NOT NULL DEFAULT 'groups',
    email_claim              TEXT    NOT NULL DEFAULT 'email',
    allowed_email_domains    TEXT    NOT NULL DEFAULT '',  -- comma-separated; empty = any
    auto_provision           INTEGER NOT NULL DEFAULT 1,
    updated_at               TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE oidc_role_mappings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_value TEXT NOT NULL UNIQUE,
    role        TEXT NOT NULL CHECK (role IN ('admin', 'viewer'))
);

CREATE TABLE user_identities (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer     TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now')),
    last_login TEXT,
    UNIQUE (issuer, subject)
);

ALTER TABLE auth_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password';

CREATE TRIGGER users_revoke_mfa_sessions AFTER UPDATE OF totp_enabled_at ON users
WHEN OLD.totp_enabled_at IS NOT NULL AND NEW.totp_enabled_at IS NULL
BEGIN
    DELETE FROM auth_sessions WHERE user_id = NEW.id;
END;

CREATE TRIGGER users_revoke_mfa_challenges AFTER UPDATE OF password_hash, role, is_active, totp_enabled_at ON users
BEGIN
    DELETE FROM auth_mfa_challenges WHERE user_id = NEW.id;
END;
