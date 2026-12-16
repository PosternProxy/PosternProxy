package services

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/rs/zerolog/log"
)

// SetChallengeProvider registers a callback supplying active transient HTTP-01
// challenges for a validator server so reconciliation always preserves in-flight
// challenges and removes retired ones.
func (s *CaddySyncService) SetChallengeProvider(fn func(serverID int64) []caddy.ACMEChallenge) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challengeProvider = fn
}

// SetRemoteSyncHook registers a non-blocking callback invoked when a server in
// remote TLS validation mode syncs, so new host domains trigger issuance promptly.
func (s *CaddySyncService) SetRemoteSyncHook(fn func(serverID int64)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onRemoteSync = fn
}

// SetMissingManagedKeysHook registers a callback invoked when a serving agent
// reports missing node-local managed keys during ConfigFullSync.
func (s *CaddySyncService) SetMissingManagedKeysHook(fn func(serverID int64, keyIDs []string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onMissingManagedKeys = fn
}

// collectRemoteManagedDomains returns the lowercase set of domains hosted on a
// remote-validation server that require managed TLS (enabled HTTPS hosts with
// no explicitly assigned custom certificate).
func collectRemoteManagedDomains(input *caddy.BuildInput) map[string]bool {
	domains := make(map[string]bool)
	add := func(raw json.RawMessage) {
		var names []string
		if err := json.Unmarshal(raw, &names); err != nil {
			return
		}
		for _, n := range names {
			if d := strings.ToLower(strings.TrimSpace(n)); d != "" {
				domains[d] = true
			}
		}
	}
	for _, h := range input.ProxyHosts {
		if h.Enabled && !h.HTTPOnly && !h.TLSPassthrough && h.SSLForced && h.CertificateID == nil {
			add(h.DomainNames)
		}
	}
	for _, h := range input.RedirectionHosts {
		if h.Enabled && h.SSLForced && h.CertificateID == nil {
			add(h.DomainNames)
		}
	}
	for _, h := range input.DeadHosts {
		if h.Enabled && !h.HTTPOnly && h.CertificateID == nil {
			add(h.DomainNames)
		}
	}
	return domains
}

// loadActiveManagedCerts selects issued, non-expired managed certificates for
// serverID with at least one issued SAN still hosted by an ACME-needing host
// on that server. Existing certificates in renewal_pending keep serving until
// expiry even when newly added SANs are still pending issuance.
func (s *CaddySyncService) loadActiveManagedCerts(ctx context.Context, serverID int64, input *caddy.BuildInput) ([]*models.ManagedCertificate, error) {
	hosted := collectRemoteManagedDomains(input)
	if len(hosted) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, subject_key, domain, domain_names, issued_domains,
		       key_id, cert_path, expires_at, renew_after,
		       status, last_error, last_attempt_at, created_at, updated_at
		FROM managed_certificates
		WHERE server_id = ? AND cert_path IS NOT NULL AND key_id != ''
		ORDER BY id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now().UTC()
	var out []*models.ManagedCertificate
	for rows.Next() {
		var mc models.ManagedCertificate
		var domainsRaw, issuedRaw string
		if err := rows.Scan(
			&mc.ID, &mc.ServerID, &mc.SubjectKey, &mc.Domain, &domainsRaw, &issuedRaw,
			&mc.KeyID, &mc.CertPath, &mc.ExpiresAt, &mc.RenewAfter, &mc.Status, &mc.LastError,
			&mc.LastAttemptAt, &mc.CreatedAt, &mc.UpdatedAt,
		); err != nil {
			return nil, err
		}
		mc.DomainNames = parseManagedDomains(domainsRaw, mc.Domain)
		mc.IssuedDomains = parseManagedDomains(issuedRaw, mc.Domain)
		if !anyDomainHosted(mc.IssuedDomains, hosted) {
			continue
		}
		if mc.ExpiresAt != nil {
			exp, err := time.Parse(time.RFC3339, *mc.ExpiresAt)
			if err == nil && !now.Before(exp) {
				continue
			}
		}
		out = append(out, &mc)
	}
	return out, rows.Err()
}

func hostedHandoverDomains(raw string, input *caddy.BuildInput) []string {
	hosted := collectRemoteManagedDomains(input)
	var out []string
	for _, d := range normalizeDomainList(raw) {
		if hosted[d] {
			out = append(out, d)
		}
	}
	return out
}

func parseManagedDomains(raw, fallback string) []string {
	var domains []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &domains)
	}
	if len(domains) == 0 && fallback != "" {
		return []string{strings.ToLower(strings.TrimSpace(fallback))}
	}
	return domains
}

func anyDomainHosted(domains []string, hosted map[string]bool) bool {
	for _, d := range domains {
		if hosted[strings.ToLower(d)] {
			return true
		}
	}
	return false
}

func (s *CaddySyncService) loadPendingManagedKeyIDs(ctx context.Context, serverID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT pending_key_id FROM managed_certificates WHERE server_id = ? AND pending_key_id != ''`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

func (s *CaddySyncService) prepareManagedCertificates(input *caddy.BuildInput, runtimeDir string, local bool, keep map[string]bool) ([]agent.CertFile, error) {
	if len(input.ManagedCertificates) == 0 {
		return nil, nil
	}
	files := make([]agent.CertFile, 0, len(input.ManagedCertificates))
	for i, mc := range input.ManagedCertificates {
		if s.certStore == nil || runtimeDir == "" || mc.CertPath == nil || mc.KeyID == "" {
			return nil, fmt.Errorf("managed certificate storage is unavailable")
		}
		certPEM, err := s.certStore.LoadManagedCert(*mc.CertPath)
		if err != nil {
			return nil, fmt.Errorf("read managed certificate %d: %w", mc.ID, err)
		}
		// Validate against IssuedDomains so an active cert keeps serving while
		// newly added SANs await issuance.
		checkDomains := mc.IssuedDomains
		if len(checkDomains) == 0 {
			checkDomains = []string{mc.Domain}
		}
		if _, err := certstore.ValidateCertChain(certPEM, checkDomains); err != nil {
			return nil, fmt.Errorf("managed certificate %d is invalid: %w", mc.ID, err)
		}
		name := certstore.ManagedName(mc.ID, certPEM, mc.KeyID)
		dir := filepath.Join(runtimeDir, name)
		if local {
			keyPEM, err := s.certStore.LoadManagedKey(mc.KeyID)
			if err != nil {
				return nil, fmt.Errorf("read local managed key for certificate %d: %w", mc.ID, err)
			}
			if _, err := certstore.StageRuntimeManaged(runtimeDir, mc.ID, mc.KeyID, certstore.Pair{Certificate: certPEM, Key: keyPEM}); err != nil {
				return nil, err
			}
		}
		keep[name] = true
		cp := *mc
		certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		cp.CertPath, cp.KeyPath = &certPath, &keyPath
		input.ManagedCertificates[i] = &cp
		files = append(files, agent.CertFile{
			CertID:       mc.ID,
			CertPEM:      certPEM,
			ManagedKeyID: mc.KeyID,
			Provenance:   certstore.ProvenanceManaged,
		})
	}
	return files, nil
}

func (s *CaddySyncService) applyLocalServer(ctx context.Context, serverID, revision int64, input *caddy.BuildInput, keep map[string]bool) error {
	cfg, err := caddy.BuildFullConfig(input)
	if err != nil {
		return fmt.Errorf("build caddy config: %w", err)
	}
	logsOff, err := s.caddy.LoadWithoutUnwritableLogs(ctx, cfg)
	if err != nil {
		return fmt.Errorf("push caddy config: %w", err)
	}
	if len(logsOff) > 0 {
		log.Warn().Strs("logs", logsOff).Msg("Caddy cannot open these log files; configuration applied without them")
	}
	if s.certRuntimeDir != "" {
		if err := certstore.PruneRuntime(s.certRuntimeDir, keep); err != nil {
			return fmt.Errorf("retire inactive certificate files: %w", err)
		}
	}
	if s.certStore != nil {
		allCerts, err := s.loadCertificates(ctx)
		if err != nil {
			return err
		}
		retained := make(map[string]bool)
		for _, cert := range allCerts {
			for _, path := range []*string{cert.CertPath, cert.KeyPath} {
				if path != nil {
					retained[filepath.Base(filepath.Dir(*path))] = true
				}
			}
		}
		if err := certstore.PruneLegacy(s.certStore.Root, retained); err != nil {
			return fmt.Errorf("retire legacy plaintext sources: %w", err)
		}
	}
	return s.applied(ctx, serverID, revision, logsOff)
}

func selectRequiredCertificates(
	certificates []*models.Certificate,
	proxyHosts []models.ProxyHost,
	redirectionHosts []models.RedirectionHost,
	deadHosts []models.DeadHost,
) ([]*models.Certificate, error) {
	required := make(map[int64]bool)
	for _, host := range proxyHosts {
		if host.CertificateID != nil && !host.HTTPOnly && !host.TLSPassthrough {
			required[*host.CertificateID] = true
		}
	}
	for _, host := range redirectionHosts {
		if host.CertificateID != nil {
			required[*host.CertificateID] = true
		}
	}
	for _, host := range deadHosts {
		if !host.HTTPOnly && host.CertificateID != nil {
			required[*host.CertificateID] = true
		}
	}
	selected := make([]*models.Certificate, 0, len(required))
	for _, cert := range certificates {
		if required[cert.ID] {
			selected = append(selected, cert)
			delete(required, cert.ID)
		}
	}
	if len(required) != 0 {
		return nil, fmt.Errorf("required certificate metadata is missing")
	}
	return selected, nil
}
