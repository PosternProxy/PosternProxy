-- Per-server trusted-proxy configuration. Replaces the controller-wide
-- POSTERNPROXY_CADDY_TRUSTED_PROXIES env blob as the source of truth; the env
-- value is migrated into these columns once at startup and then deprecated.

-- JSON array of trusted upstream proxy CIDRs. Empty array = edge-facing.
ALTER TABLE servers ADD COLUMN trusted_proxies TEXT NOT NULL DEFAULT '[]';

-- Where the current ranges came from: 'custom' (hand-typed), 'custom-url'
-- (admin-supplied list URL), or a built-in provider id (cloudflare, etc.).
ALTER TABLE servers ADD COLUMN trusted_proxy_source TEXT NOT NULL DEFAULT 'custom';

-- The admin-supplied URL when the source is 'custom-url'; empty otherwise.
ALTER TABLE servers ADD COLUMN trusted_proxy_source_url TEXT NOT NULL DEFAULT '';

-- Snapshot/refresh timestamp the ranges came from; NULL for hand-typed ranges.
ALTER TABLE servers ADD COLUMN trusted_proxy_as_of TEXT;

-- Header Caddy reads the real client IP from when trusted proxies are set.
ALTER TABLE servers ADD COLUMN client_ip_header TEXT NOT NULL DEFAULT 'X-Forwarded-For';
