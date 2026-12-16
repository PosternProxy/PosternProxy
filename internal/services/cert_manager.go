package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/posternproxy/posternproxy/internal/acmeclient"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/rs/zerolog/log"
)

// ErrManagedCertNotFound is returned when a requested managed certificate id
// does not exist.
var ErrManagedCertNotFound = errors.New("managed certificate not found")

// ACMEEnvironment describes the controller's active ACME directory so operators
// can confirm staging vs production before issuing certificates.
type ACMEEnvironment struct {
	DirectoryURL string `json:"directory_url"`
	Environment  string `json:"environment"`
}

const (
	defaultRenewLead    = 30 * 24 * time.Hour
	defaultRetryBackoff = 5 * time.Minute
	defaultPruneGrace   = time.Hour
	agentRPCTimeout     = 20 * time.Second
)

// CertManagerService orchestrates controller-driven ACME HTTP-01 issuance and
// renewal for servers in "remote" TLS validation mode. Private keys stay on the
// serving node (BYO-CSR); the validator only serves transient HTTP-01 tokens.
type CertManagerService struct {
	db           *sql.DB
	hub          *agent.Hub
	syncSvc      *CaddySyncService
	caddyClient  *caddy.Client
	audit        *AuditService
	store        certstore.Store
	acmeDir      string
	httpClient   *http.Client
	retryBackoff time.Duration
	pruneGrace   time.Duration
	now          func() time.Time

	challengesMu     sync.RWMutex
	activeChallenges map[int64]map[string]caddy.ACMEChallenge

	reconcileMu    sync.Mutex
	acmeMu         sync.Mutex
	cachedACME     *acmeclient.Client
	rateLimitMu    sync.RWMutex
	rateLimitUntil time.Time
	ariUnsupported bool
	lifeMu         sync.Mutex
	cancel         context.CancelFunc
	done           chan struct{}
	notifyCh       chan struct{}
}

// NewCertManagerService constructs a CertManagerService and registers its
// active challenge provider on syncSvc so reconciliation never drops an active
// challenge or leaves a stale one behind.
func NewCertManagerService(
	db *sql.DB,
	hub *agent.Hub,
	syncSvc *CaddySyncService,
	caddyClient *caddy.Client,
	audit *AuditService,
	store certstore.Store,
	acmeDir string,
) *CertManagerService {
	if strings.TrimSpace(acmeDir) == "" {
		acmeDir = acmeclient.DefaultDirectoryURL
	}
	svc := &CertManagerService{
		db:               db,
		hub:              hub,
		syncSvc:          syncSvc,
		caddyClient:      caddyClient,
		audit:            audit,
		store:            store,
		acmeDir:          acmeDir,
		retryBackoff:     defaultRetryBackoff,
		pruneGrace:       defaultPruneGrace,
		now:              func() time.Time { return time.Now().UTC() },
		activeChallenges: make(map[int64]map[string]caddy.ACMEChallenge),
		notifyCh:         make(chan struct{}, 1),
	}
	if syncSvc != nil {
		syncSvc.SetChallengeProvider(svc.ActiveChallenges)
		syncSvc.SetRemoteSyncHook(func(int64) { svc.Notify() })
		syncSvc.SetMissingManagedKeysHook(func(serverID int64, keyIDs []string) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := svc.HandleMissingManagedKeys(ctx, serverID, keyIDs); err != nil {
				log.Warn().Err(err).Int64("server_id", serverID).Strs("key_ids", keyIDs).Msg("failed to schedule re-issuance for missing managed keys")
			}
		})
	}
	return svc
}

// ACMEEnvironment reports the controller's configured ACME directory and
// whether it targets Let's Encrypt production, staging, or a custom endpoint.
func (s *CertManagerService) ACMEEnvironment() ACMEEnvironment {
	lower := strings.ToLower(s.acmeDir)
	env := "custom"
	switch {
	case strings.Contains(lower, "staging"):
		env = "staging"
	case strings.Contains(lower, "acme-v02.api.letsencrypt.org"):
		env = "production"
	}
	return ACMEEnvironment{
		DirectoryURL: s.acmeDir,
		Environment:  env,
	}
}

// ConfigureTesting overrides the HTTP client, retry backoff, and clock for tests.
func (s *CertManagerService) ConfigureTesting(httpClient *http.Client, retryBackoff time.Duration, nowFn func() time.Time) {
	s.httpClient = httpClient
	s.retryBackoff = retryBackoff
	if nowFn != nil {
		s.now = nowFn
	}
}

// ActiveChallenges returns the currently active transient HTTP-01 challenges
// for validatorServerID in deterministic order.
func (s *CertManagerService) ActiveChallenges(validatorServerID int64) []caddy.ACMEChallenge {
	s.challengesMu.RLock()
	defer s.challengesMu.RUnlock()
	byToken := s.activeChallenges[validatorServerID]
	if len(byToken) == 0 {
		return nil
	}
	out := make([]caddy.ACMEChallenge, 0, len(byToken))
	for _, ch := range byToken {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Token < out[j].Token
	})
	return out
}

// Start launches the background issuance and renewal loop. When no server is in
// remote validation mode each tick is a quick DB check with zero ACME traffic.
func (s *CertManagerService) Start(ctx context.Context, interval time.Duration) {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.cancel != nil {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	workerCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if err := s.ReconcileAll(workerCtx, false); err != nil && workerCtx.Err() == nil {
				log.Warn().Err(err).Msg("managed certificate reconciliation pass reported errors")
			}
			select {
			case <-workerCtx.Done():
				return
			case <-s.notifyCh:
			case <-ticker.C:
			}
		}
	}()
}

// Close stops the background worker and waits for it to finish.
func (s *CertManagerService) Close() {
	s.lifeMu.Lock()
	cancel, done := s.cancel, s.done
	s.lifeMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Notify wakes the background worker to inspect remote-mode servers right away.
func (s *CertManagerService) Notify() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

// ListManaged returns managed certificate records enriched with server names
// and live validator reachability. Pass serverID == nil to list all servers.
func (s *CertManagerService) ListManaged(ctx context.Context, serverID *int64) ([]*models.ManagedCertificate, error) {
	query := `
		SELECT mc.id, mc.server_id, srv.name, srv.validator_server_id, COALESCE(val.name, ''),
		       mc.subject_key, mc.domain, mc.domain_names, mc.issued_domains,
		       mc.key_id, mc.cert_path, mc.expires_at, mc.renew_after,
		       mc.status, mc.last_error, mc.last_attempt_at, mc.consecutive_failures, mc.next_retry_at,
		       mc.created_at, mc.updated_at
		FROM managed_certificates mc
		JOIN servers srv ON srv.id = mc.server_id
		LEFT JOIN servers val ON val.id = srv.validator_server_id`
	var args []any
	if serverID != nil {
		query += ` WHERE mc.server_id = ?`
		args = append(args, *serverID)
	}
	query += ` ORDER BY mc.server_id, mc.domain, mc.id`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*models.ManagedCertificate
	for rows.Next() {
		var mc models.ManagedCertificate
		var domainsRaw, issuedRaw string
		if err := rows.Scan(
			&mc.ID, &mc.ServerID, &mc.ServerName, &mc.ValidatorServerID, &mc.ValidatorServerName,
			&mc.SubjectKey, &mc.Domain, &domainsRaw, &issuedRaw,
			&mc.KeyID, &mc.CertPath, &mc.ExpiresAt, &mc.RenewAfter,
			&mc.Status, &mc.LastError, &mc.LastAttemptAt, &mc.ConsecutiveFailures, &mc.NextRetryAt,
			&mc.CreatedAt, &mc.UpdatedAt,
		); err != nil {
			return nil, err
		}
		mc.DomainNames = parseManagedDomains(domainsRaw, mc.Domain)
		mc.IssuedDomains = parseIssuedDomains(issuedRaw)
		if mc.ValidatorServerID != nil {
			mc.ValidatorOnline = s.isNodeOnline(*mc.ValidatorServerID)
		}
		out = append(out, &mc)
	}
	return out, rows.Err()
}

// TriggerSync runs an immediate reconciliation pass (bypassing retry backoff)
// for one server or all remote-mode servers and records an audit entry.
func (s *CertManagerService) TriggerSync(ctx context.Context, callerID *int64, serverID *int64, ip string) error {
	var err error
	if serverID != nil && *serverID > 0 {
		err = s.ReconcileServer(ctx, *serverID, true)
	} else {
		err = s.ReconcileAll(ctx, true)
	}
	if s.audit != nil {
		details := map[string]any{"scope": "all"}
		if serverID != nil {
			details["server_id"] = *serverID
		}
		_ = s.audit.Log(ctx, callerID, "sync", "managed_certificate", serverID, details, ip)
	}
	return err
}

// ReconcileAll inspects every server in remote TLS validation mode, issuing
// missing certificates and renewing expiring ones. Servers in self mode trigger
// zero ACME activity.
func (s *CertManagerService) ReconcileAll(ctx context.Context, force bool) error {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()

	if err := s.pruneNonRemoteServers(ctx); err != nil {
		return err
	}
	remotes, err := s.loadRemoteServers(ctx)
	if err != nil {
		return err
	}
	if len(remotes) == 0 {
		s.pruneControllerManagedStorage(ctx)
		return nil
	}
	var firstErr error
	for _, srv := range remotes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.reconcileRemoteServer(ctx, srv, force); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.pruneControllerManagedStorage(ctx)
	return firstErr
}

// ReconcileServer inspects one server if it is in remote TLS validation mode.
func (s *CertManagerService) ReconcileServer(ctx context.Context, serverID int64, force bool) error {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()

	srv, err := s.loadServerInfo(ctx, serverID)
	if err != nil {
		return err
	}
	if srv == nil {
		return ErrServerNotFound
	}
	if srv.tlsMode != models.TLSValidationModeRemote {
		_, err := s.db.ExecContext(ctx, `DELETE FROM managed_certificates WHERE server_id = ?`, serverID)
		return err
	}
	return s.reconcileRemoteServer(ctx, *srv, force)
}

type managedServerInfo struct {
	id           int64
	name         string
	isLocal      bool
	tlsMode      string
	validatorID  *int64
	certGrouping string
}

type managedTarget struct {
	subjectKey string
	domains    []string
}

func (s *CertManagerService) loadRemoteServers(ctx context.Context) ([]managedServerInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, is_local, tls_validation_mode, validator_server_id, tls_cert_grouping
		FROM servers WHERE tls_validation_mode = ? ORDER BY id`, models.TLSValidationModeRemote)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []managedServerInfo
	for rows.Next() {
		var info managedServerInfo
		if err := rows.Scan(&info.id, &info.name, &info.isLocal, &info.tlsMode, &info.validatorID, &info.certGrouping); err != nil {
			return nil, err
		}
		if info.certGrouping == "" {
			info.certGrouping = models.TLSCertGroupingPerDomain
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

func (s *CertManagerService) loadServerInfo(ctx context.Context, id int64) (*managedServerInfo, error) {
	var info managedServerInfo
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, is_local, tls_validation_mode, validator_server_id, tls_cert_grouping
		FROM servers WHERE id = ?`, id).Scan(&info.id, &info.name, &info.isLocal, &info.tlsMode, &info.validatorID, &info.certGrouping)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.certGrouping == "" {
		info.certGrouping = models.TLSCertGroupingPerDomain
	}
	return &info, nil
}

func (s *CertManagerService) pruneNonRemoteServers(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM managed_certificates
		WHERE server_id NOT IN (SELECT id FROM servers WHERE tls_validation_mode = ?)`,
		models.TLSValidationModeRemote)
	return err
}

func (s *CertManagerService) reconcileRemoteServer(ctx context.Context, srv managedServerInfo, force bool) error {
	targets, err := s.loadServerManagedTargets(ctx, srv)
	if err != nil {
		return err
	}
	if err := s.syncManagedRows(ctx, srv.id, targets); err != nil {
		return err
	}
	if len(targets) == 0 {
		return nil
	}
	rows, err := s.loadServerManagedRows(ctx, srv.id)
	if err != nil {
		return err
	}
	var validator *managedServerInfo
	if srv.validatorID != nil {
		validator, err = s.loadServerInfo(ctx, *srv.validatorID)
		if err != nil {
			return err
		}
	}

	current := make(map[string]bool, len(targets))
	for _, t := range targets {
		current[t.subjectKey] = true
	}
	var firstErr error
	for _, mc := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !current[mc.SubjectKey] {
			continue
		}
		if !s.needsAction(mc, force) {
			s.refreshARIIfDue(ctx, mc)
			if !s.needsAction(mc, force) {
				continue
			}
		}
		if !force && s.isGloballyRateLimited() {
			break
		}
		if err := s.processManagedCert(ctx, srv, validator, mc, false); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// acmeHostsQuery selects the hosts on one server that need an ACME certificate.
const acmeHostsQuery = `
		SELECT 'proxy_host', id, domain_names FROM proxy_hosts
		WHERE (enabled=1 OR disabled_503=1) AND server_id=? AND tls_passthrough=0 AND http_only=0 AND ssl_forced=1 AND certificate_id IS NULL
		UNION ALL
		SELECT 'redirection_host', id, domain_names FROM redirection_hosts
		WHERE enabled=1 AND server_id=? AND ssl_forced=1 AND certificate_id IS NULL
		UNION ALL
		SELECT 'dead_host', id, domain_names FROM dead_hosts
		WHERE enabled=1 AND server_id=? AND http_only=0 AND certificate_id IS NULL`

func (s *CertManagerService) loadServerManagedTargets(ctx context.Context, srv managedServerInfo) ([]managedTarget, error) {
	rows, err := s.db.QueryContext(ctx, acmeHostsQuery, srv.id, srv.id, srv.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	if srv.certGrouping == models.TLSCertGroupingPerHost {
		var targets []managedTarget
		for rows.Next() {
			var kind, raw string
			var hostID int64
			if err := rows.Scan(&kind, &hostID, &raw); err != nil {
				return nil, err
			}
			domains := normalizeDomainList(raw)
			if len(domains) == 0 {
				continue
			}
			targets = append(targets, managedTarget{
				subjectKey: fmt.Sprintf("%s:%d", kind, hostID),
				domains:    domains,
			})
		}
		return targets, rows.Err()
	}

	seen := make(map[string]bool)
	for rows.Next() {
		var kind, raw string
		var hostID int64
		if err := rows.Scan(&kind, &hostID, &raw); err != nil {
			return nil, err
		}
		for _, d := range normalizeDomainList(raw) {
			seen[d] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	domains := make([]string, 0, len(seen))
	for d := range seen {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	targets := make([]managedTarget, 0, len(domains))
	for _, d := range domains {
		targets = append(targets, managedTarget{subjectKey: "domain:" + d, domains: []string{d}})
	}
	return targets, nil
}

func normalizeDomainList(raw string) []string {
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return nil
	}
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		if d := strings.ToLower(strings.TrimSpace(n)); d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func parseIssuedDomains(raw string) []string {
	var domains []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &domains)
	}
	if domains == nil {
		return []string{}
	}
	return domains
}

func (s *CertManagerService) syncManagedRows(ctx context.Context, serverID int64, targets []managedTarget) error {
	keep := make(map[string]bool, len(targets))
	for _, t := range targets {
		keep[t.subjectKey] = true
		blob, err := json.Marshal(t.domains)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO managed_certificates (server_id, subject_key, domain, domain_names, status)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(server_id, subject_key) DO UPDATE SET
				domain = excluded.domain,
				domain_names = excluded.domain_names,
				updated_at = CASE WHEN managed_certificates.domain_names != excluded.domain_names THEN datetime('now') ELSE managed_certificates.updated_at END`,
			serverID, t.subjectKey, t.domains[0], string(blob), models.ManagedCertPending); err != nil {
			return fmt.Errorf("ensure managed certificate row: %w", err)
		}
	}
	existing, err := s.loadServerManagedRows(ctx, serverID)
	if err != nil {
		return err
	}
	for _, mc := range existing {
		if !keep[mc.SubjectKey] && !s.stillNeeded(mc, existing, targets) {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM managed_certificates WHERE id = ?`, mc.ID); err != nil {
				return fmt.Errorf("retire managed certificate row: %w", err)
			}
		}
	}
	return nil
}

// stillNeeded reports whether a certificate whose subject is gone (a grouping
// change or a recreated host) is the only valid one covering a hosted domain.
// Such rows keep serving, unrenewed, until a replacement has been issued.
func (s *CertManagerService) stillNeeded(mc *models.ManagedCertificate, rows []*models.ManagedCertificate, targets []managedTarget) bool {
	if !s.hasValidExistingCert(mc) {
		return false
	}
	uncovered := make(map[string]bool)
	current := make(map[string]bool, len(targets))
	for _, t := range targets {
		current[t.subjectKey] = true
		for _, d := range t.domains {
			uncovered[d] = true
		}
	}
	for _, row := range rows {
		if current[row.SubjectKey] && s.hasValidExistingCert(row) {
			for _, d := range row.IssuedDomains {
				delete(uncovered, d)
			}
		}
	}
	return anyDomainHosted(mc.IssuedDomains, uncovered)
}

func (s *CertManagerService) loadServerManagedRows(ctx context.Context, serverID int64) ([]*models.ManagedCertificate, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, subject_key, domain, domain_names, issued_domains,
		       key_id, cert_path, expires_at, renew_after,
		       status, last_error, last_attempt_at, consecutive_failures, next_retry_at,
		       pending_key_id, pending_csr_pem, pending_domains, ari_cert_id, ari_next_check_at,
		       created_at, updated_at
		FROM managed_certificates WHERE server_id = ? ORDER BY domain, id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*models.ManagedCertificate
	for rows.Next() {
		var mc models.ManagedCertificate
		var domainsRaw, issuedRaw, pendingRaw string
		if err := rows.Scan(
			&mc.ID, &mc.ServerID, &mc.SubjectKey, &mc.Domain, &domainsRaw, &issuedRaw,
			&mc.KeyID, &mc.CertPath, &mc.ExpiresAt, &mc.RenewAfter, &mc.Status, &mc.LastError,
			&mc.LastAttemptAt, &mc.ConsecutiveFailures, &mc.NextRetryAt,
			&mc.PendingKeyID, &mc.PendingCSRPEM, &pendingRaw, &mc.ARICertID, &mc.ARINextCheckAt,
			&mc.CreatedAt, &mc.UpdatedAt,
		); err != nil {
			return nil, err
		}
		mc.DomainNames = parseManagedDomains(domainsRaw, mc.Domain)
		mc.IssuedDomains = parseIssuedDomains(issuedRaw)
		mc.PendingDomains = parseIssuedDomains(pendingRaw)
		out = append(out, &mc)
	}
	return out, rows.Err()
}

func (s *CertManagerService) needsAction(mc *models.ManagedCertificate, force bool) bool {
	now := s.now()
	due := mc.CertPath == nil || mc.KeyID == "" || mc.ExpiresAt == nil
	if !due && !slices.Equal(mc.DomainNames, mc.IssuedDomains) {
		due = true
	}
	if !due && mc.RenewAfter != nil {
		if renewAt, err := time.Parse(time.RFC3339, *mc.RenewAfter); err == nil && !now.Before(renewAt) {
			due = true
		}
	}
	if !due && mc.ExpiresAt != nil {
		if exp, err := time.Parse(time.RFC3339, *mc.ExpiresAt); err == nil && !now.Before(exp) {
			due = true
		}
	}
	if !due {
		return false
	}
	if !force {
		if mc.NextRetryAt != nil {
			if nextAt, err := time.Parse(time.RFC3339, *mc.NextRetryAt); err == nil && now.Before(nextAt) {
				return false
			}
		} else if s.retryBackoff > 0 && mc.LastAttemptAt != nil {
			if last, err := time.Parse(time.RFC3339, *mc.LastAttemptAt); err == nil && now.Sub(last) < s.retryBackoff {
				return false
			}
		}
	}
	return true
}

func (s *CertManagerService) hasValidExistingCert(mc *models.ManagedCertificate) bool {
	if mc.CertPath == nil || mc.KeyID == "" || mc.ExpiresAt == nil {
		return false
	}
	exp, err := time.Parse(time.RFC3339, *mc.ExpiresAt)
	return err == nil && s.now().Before(exp)
}

func (s *CertManagerService) isNodeOnline(serverID int64) bool {
	if serverID == 1 {
		return s.caddyClient != nil && s.caddyClient.Ping() == nil
	}
	return s.hub != nil && s.hub.IsOnline(serverID)
}

func (s *CertManagerService) recordDegraded(ctx context.Context, mc *models.ManagedCertificate, msg string, cause error) error {
	status := models.ManagedCertError
	if s.hasValidExistingCert(mc) {
		status = models.ManagedCertRenewalPending
	}
	now := s.now()
	failures := mc.ConsecutiveFailures + 1
	delay, globalRL := s.computeRetryDelay(failures, cause)
	var nextRetry *string
	if delay > 0 {
		t := now.Add(delay).UTC().Format(time.RFC3339)
		nextRetry = &t
		if globalRL {
			s.setGlobalRateLimit(now.Add(delay))
		}
	}
	nowStr := now.Format(time.RFC3339)
	mc.ConsecutiveFailures = failures
	mc.NextRetryAt = nextRetry
	_, err := s.db.ExecContext(ctx, `
		UPDATE managed_certificates
		SET status = ?, last_error = ?, last_attempt_at = ?,
		    consecutive_failures = ?, next_retry_at = ?, updated_at = datetime('now')
		WHERE id = ?`, status, msg, nowStr, failures, nextRetry, mc.ID)
	return err
}
