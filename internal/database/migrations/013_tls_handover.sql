-- Domains already hosted when a server switches to remote TLS validation. Caddy
-- keeps managing its own certificate for each until a managed one is issued, so
-- the switch does not interrupt HTTPS. Entries are removed as issuance succeeds.
ALTER TABLE servers ADD COLUMN tls_handover_domains TEXT NOT NULL DEFAULT '[]';
