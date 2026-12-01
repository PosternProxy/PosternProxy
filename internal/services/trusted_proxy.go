package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/trustedproxy"
)

// ErrUnknownTrustedProxySource is returned when an update or refresh names a
// source that is neither "custom" nor a known provider.
var ErrUnknownTrustedProxySource = errors.New("unknown trusted-proxy source")

// ListTrustedProxies returns every server's trusted-proxy configuration for the
// Security UI, ordered by id.
func (s *ServerService) ListTrustedProxies(ctx context.Context) ([]models.TrustedProxyConfig, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, is_local, trusted_proxies, trusted_proxy_source,
		       trusted_proxy_source_url, trusted_proxy_as_of, client_ip_header
		FROM servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []models.TrustedProxyConfig
	for rows.Next() {
		cfg, err := scanTrustedProxyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *cfg)
	}
	return out, rows.Err()
}

// GetTrustedProxies returns one server's trusted-proxy configuration.
func (s *ServerService) GetTrustedProxies(ctx context.Context, id int64) (*models.TrustedProxyConfig, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, is_local, trusted_proxies, trusted_proxy_source,
		       trusted_proxy_source_url, trusted_proxy_as_of, client_ip_header
		FROM servers WHERE id = ?`, id)
	cfg, err := scanTrustedProxyRow(row)
	if err == sql.ErrNoRows {
		return nil, ErrServerNotFound
	}
	return cfg, err
}

// SetTrustedProxies validates and stores a server's hand-entered trusted-proxy
// ranges and client-IP header. It records the change for audit; the caller
// re-syncs the server's Caddy config.
func (s *ServerService) SetTrustedProxies(ctx context.Context, callerID *int64, id int64, upd models.TrustedProxyUpdate, ip string) error {
	ranges, err := caddy.ValidateProxyRanges(upd.Ranges)
	if err != nil {
		return err
	}
	header := strings.TrimSpace(upd.ClientIPHeader)
	if header == "" {
		header = "X-Forwarded-For"
	}
	if !validHeaderName(header) {
		return fmt.Errorf("client IP header must be a valid header name")
	}
	source := strings.TrimSpace(upd.Source)
	if source == "" {
		source = "custom"
	}
	sourceURL := ""
	switch source {
	case "custom":
	case "custom-url":
		u, err := trustedproxy.ValidateCustomURL(upd.SourceURL)
		if err != nil {
			return err
		}
		sourceURL = u.String()
	default:
		if _, ok := trustedproxy.Lookup(source); !ok {
			return ErrUnknownTrustedProxySource
		}
	}
	var asOf any
	if source != "custom" && strings.TrimSpace(upd.AsOf) != "" {
		asOf = strings.TrimSpace(upd.AsOf)
	}
	blob, err := json.Marshal(ranges)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE servers
		SET trusted_proxies = ?, trusted_proxy_source = ?,
		    trusted_proxy_source_url = ?, trusted_proxy_as_of = ?,
		    client_ip_header = ?, updated_at = datetime('now')
		WHERE id = ?`, string(blob), source, sourceURL, asOf, header, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServerNotFound
	}
	s.audit.Log(ctx, callerID, "update", "server", &id,
		map[string]any{"trusted_proxies": ranges, "client_ip_header": header, "source": source}, ip)
	return nil
}

// TrustedProxyProviders returns the built-in preset sources for the Security UI.
func (s *ServerService) TrustedProxyProviders() []models.TrustedProxyProvider {
	providers := trustedproxy.Providers()
	out := make([]models.TrustedProxyProvider, 0, len(providers))
	for _, p := range providers {
		ranges := p.Snapshot
		if ranges == nil {
			ranges = []string{}
		}
		out = append(out, models.TrustedProxyProvider{
			ID:             p.ID,
			Name:           p.Name,
			DefaultHeader:  p.DefaultHeader,
			SnapshotRanges: ranges,
			SnapshotAsOf:   p.SnapshotAsOf,
		})
	}
	return out
}

// RefreshTrustedProxyProvider fetches a provider's current list from its
// authoritative source, validates the ranges, and returns them as a preview for
// the admin to review. It persists nothing.
func (s *ServerService) RefreshTrustedProxyProvider(ctx context.Context, providerID string) (*models.TrustedProxyPreview, error) {
	provider, ok := trustedproxy.Lookup(providerID)
	if !ok {
		return nil, ErrUnknownTrustedProxySource
	}
	client := &http.Client{Timeout: time.Duration(trustedproxy.FetchTimeoutSeconds()) * time.Second}
	raw, err := provider.Fetch(ctx, client)
	if err != nil {
		return nil, err
	}
	ranges, err := caddy.ValidateProxyRanges(raw)
	if err != nil {
		return nil, fmt.Errorf("%s list rejected: %w", provider.Name, err)
	}
	return &models.TrustedProxyPreview{
		Ranges:         ranges,
		ClientIPHeader: provider.DefaultHeader,
		AsOf:           time.Now().UTC().Format("2006-01-02"),
	}, nil
}

// RefreshTrustedProxyCustomURL fetches an admin-supplied list URL under SSRF
// controls, validates the ranges, and returns them as a preview. It persists
// nothing.
func (s *ServerService) RefreshTrustedProxyCustomURL(ctx context.Context, rawURL string) (*models.TrustedProxyPreview, error) {
	raw, err := trustedproxy.FetchCustom(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	ranges, err := caddy.ValidateProxyRanges(raw)
	if err != nil {
		return nil, fmt.Errorf("custom list rejected: %w", err)
	}
	return &models.TrustedProxyPreview{
		Ranges:         ranges,
		ClientIPHeader: "X-Forwarded-For",
		AsOf:           time.Now().UTC().Format("2006-01-02"),
	}, nil
}

// SeedTrustedProxiesFromEnv migrates the deprecated
// POSTERNPROXY_CADDY_TRUSTED_PROXIES env policies into per-server columns exactly
// once, so an upgrade preserves existing trust before the env var is ignored.
func (s *ServerService) SeedTrustedProxiesFromEnv(ctx context.Context, policies map[int64][]string) error {
	const marker = "trusted_proxies_env_migrated"
	var done int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key = ?`, marker).Scan(&done); err != nil {
		return fmt.Errorf("check trusted-proxy migration marker: %w", err)
	}
	if done > 0 {
		return nil
	}
	for serverID, values := range policies {
		ranges, err := caddy.ValidateProxyRanges(values)
		if err != nil {
			return fmt.Errorf("migrate trusted proxies for server %d: %w", serverID, err)
		}
		blob, err := json.Marshal(ranges)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE servers SET trusted_proxies = ?, updated_at = datetime('now') WHERE id = ?`,
			string(blob), serverID); err != nil {
			return fmt.Errorf("seed trusted proxies for server %d: %w", serverID, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, '1')`, marker); err != nil {
		return fmt.Errorf("record trusted-proxy migration: %w", err)
	}
	return nil
}

func scanTrustedProxyRow(row serverScanner) (*models.TrustedProxyConfig, error) {
	var cfg models.TrustedProxyConfig
	var rangesJSON string
	if err := row.Scan(&cfg.ServerID, &cfg.ServerName, &cfg.IsLocal, &rangesJSON,
		&cfg.Source, &cfg.SourceURL, &cfg.AsOf, &cfg.ClientIPHeader); err != nil {
		return nil, err
	}
	cfg.Ranges = []string{}
	if rangesJSON != "" {
		if err := json.Unmarshal([]byte(rangesJSON), &cfg.Ranges); err != nil {
			return nil, fmt.Errorf("parse trusted proxies for server %d: %w", cfg.ServerID, err)
		}
	}
	return &cfg, nil
}

// validHeaderName reports whether name is a plausible HTTP header field name
// (RFC 7230 token characters, limited to the subset client-IP headers use).
func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}
