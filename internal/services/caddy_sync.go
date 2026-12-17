package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// agentCertDir is the directory where the agent stores custom certificate files.
const agentCertDir = waf.RemoteRuntimeRoot

// CaddySyncService rebuilds and pushes the full Caddy configuration from the DB.
// It is called once on startup and can be triggered manually after bulk changes.
type CaddySyncService struct {
	mu                   sync.Mutex
	locks                map[int64]*sync.Mutex
	pending              map[int64]configAttempt
	cancel               context.CancelFunc
	done                 chan struct{}
	db                   *sql.DB
	caddy                *caddy.Client
	hub                  *agent.Hub
	version              string
	certStore            *certstore.Store
	certRuntimeDir       string
	dataDir              string
	challengeProvider    func(serverID int64) []caddy.ACMEChallenge
	onRemoteSync         func(serverID int64)
	onMissingManagedKeys func(serverID int64, keyIDs []string)
}

func (s *CaddySyncService) ConfigureCertificates(store certstore.Store, runtimeDir string) {
	s.certStore = &store
	s.certRuntimeDir = runtimeDir
}

func (s *CaddySyncService) ConfigureDataDir(dataDir string) {
	s.dataDir = dataDir
}

func NewCaddySyncService(db *sql.DB, caddyClient *caddy.Client, hub *agent.Hub, version string) *CaddySyncService {
	s := &CaddySyncService{db: db, caddy: caddyClient, hub: hub, version: version, locks: make(map[int64]*sync.Mutex), pending: make(map[int64]configAttempt)}
	if hub != nil {
		hub.SetCommandResultHandler(s.commandResult)
	}
	return s
}

// FullSync reads all enabled entities for the local server (server_id=1), builds
// the complete Caddy JSON config, and pushes it via POST /load.
func (s *CaddySyncService) FullSync(ctx context.Context) error {
	return s.SyncServer(ctx, 1)
}

// SyncServer pushes the full Caddy config for the given server.
// For the local server (id=1) it calls the local Caddy admin API directly.
// For remote servers it sends a KindConfigFullSync message via the agent hub;
// if the agent is offline the message is queued and delivered on reconnect.
func (s *CaddySyncService) SyncServer(ctx context.Context, serverID int64) error {
	if serverID == 0 {
		serverID = 1
	}
	lock := s.serverLock(serverID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.State(ctx, serverID)
	if err != nil {
		return err
	}
	if s.attemptActive(serverID) {
		return nil
	}
	revision := state.DesiredRevision
	if serverID != 1 && (s.hub == nil || !s.hub.IsOnline(serverID)) {
		return s.mark(ctx, serverID, revision, "queued", "")
	}
	if err := s.mark(ctx, serverID, revision, "applying", ""); err != nil {
		return err
	}
	if err := s.applyServer(ctx, serverID, revision); err != nil {
		if markErr := s.noteApplyFailure(ctx, serverID, revision, err.Error(), localApplyFailure); markErr != nil {
			return markErr
		}
		return &ConfigApplyError{ServerID: serverID, cause: err}
	}
	return nil
}

func (s *CaddySyncService) applyServer(ctx context.Context, serverID, revision int64) error {
	input, err := s.buildInput(ctx, serverID)
	if err != nil {
		return fmt.Errorf("build caddy input for server %d: %w", serverID, err)
	}
	if input.DisableAutoHTTPSCerts && s.onRemoteSync != nil {
		s.onRemoteSync(serverID)
	}
	runtimeDir := s.certRuntimeDir
	if serverID != 1 {
		runtimeDir = agentCertDir
	}
	certFiles, keep, err := s.prepareCertificates(input, runtimeDir, serverID == 1)
	if err != nil {
		return err
	}
	if err := s.stageRuleset(serverID, input); err != nil {
		return err
	}

	if serverID == 1 {
		return s.applyLocalServer(ctx, serverID, revision, input, keep)
	}
	return s.pushRemote(ctx, serverID, revision, input, certFiles)
}

func (s *CaddySyncService) pushRemote(ctx context.Context, serverID, revision int64, input *caddy.BuildInput, certFiles []agent.CertFile) error {
	cfg, err := caddy.BuildFullConfig(input)
	if err != nil {
		return fmt.Errorf("build caddy config: %w", err)
	}
	configJSON, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal caddy config: %w", err)
	}
	targets, err := tlsTargetsForServer(ctx, s.db, serverID)
	if err != nil {
		return fmt.Errorf("load tls probe targets for server %d: %w", serverID, err)
	}
	probeTargets := make([]agent.ProbeTarget, 0, len(targets))
	for _, t := range targets {
		probeTargets = append(probeTargets, agent.ProbeTarget{ResourceType: t.ResourceType, HostID: t.ID, Domains: t.Domains})
	}
	// Only ship the ruleset when a host on this server enables the WAF. Sending
	// it unconditionally made every agent create the ruleset directory under the
	// certificate runtime root even with no WAF in use, which fails where that
	// privileged path is not provisioned.
	var ruleset []agent.RulesetFile
	if inputUsesWAF(input) {
		if ruleset, err = rulesetPayload(); err != nil {
			return err
		}
	}

	retainKeyIDs, err := s.loadPendingManagedKeyIDs(ctx, serverID)
	if err != nil {
		return fmt.Errorf("load pending managed key ids for server %d: %w", serverID, err)
	}

	syncPayload := agent.ConfigFullSyncPayload{
		Config:              json.RawMessage(configJSON),
		Certs:               certFiles,
		Ruleset:             ruleset,
		Targets:             probeTargets,
		RetainManagedKeyIDs: retainKeyIDs,
	}
	msg, err := agent.NewMessage(agent.KindConfigFullSync, syncPayload)
	if err != nil {
		return fmt.Errorf("build agent message: %w", err)
	}
	msg.ID, err = newCommandID()
	if err != nil {
		return err
	}
	msg.Revision = revision
	s.mu.Lock()
	s.pending[serverID] = configAttempt{ID: msg.ID, Revision: revision, Deadline: time.Now().Add(30 * time.Second)}
	s.mu.Unlock()
	if s.hub == nil || !s.hub.Send(serverID, msg) {
		s.clearAttempt(serverID, msg.ID)
		return s.mark(ctx, serverID, revision, "queued", "")
	}
	return nil
}

func (s *CaddySyncService) stageRuleset(serverID int64, input *caddy.BuildInput) error {
	input.CorazaDir = s.rulesetDir(serverID)
	input.WAFLogPath = s.wafLogPath(serverID)
	input.SecurityLogPath = s.securityLogPath(serverID)
	// Lay the local ruleset down only when a host actually enables the WAF, so a
	// server with no WAF in use never creates the directory or writes the rules.
	if serverID != 1 || input.CorazaDir == "" || !inputUsesWAF(input) {
		return nil
	}
	if err := waf.Write(input.CorazaDir); err != nil {
		return fmt.Errorf("write waf ruleset: %w", err)
	}
	return nil
}

// inputUsesWAF reports whether any proxy host in the build enables the WAF.
// The ruleset is distributed and staged only then; the generated config
// references the ruleset and log paths only for those hosts.
func inputUsesWAF(input *caddy.BuildInput) bool {
	for i := range input.ProxyHosts {
		if input.ProxyHosts[i].WAFEnabled {
			return true
		}
	}
	return false
}

func (s *CaddySyncService) wafLogPath(serverID int64) string {
	if serverID != 1 {
		return waf.RemoteLogPath
	}
	return waf.ControllerLogPath(s.dataDir)
}

func (s *CaddySyncService) accessLogPath(serverID int64) string {
	if serverID != 1 {
		return accesslog.RemoteLogPath
	}
	return accesslog.ControllerLogPath(s.dataDir)
}

func (s *CaddySyncService) securityLogPath(serverID int64) string {
	if serverID != 1 {
		return seclog.RemoteLogPath
	}
	return seclog.ControllerLogPath(s.dataDir)
}

func (s *CaddySyncService) rulesetDir(serverID int64) string {
	if serverID != 1 {
		return waf.Dir(agentCertDir)
	}
	if s.certRuntimeDir == "" {
		return ""
	}
	return waf.Dir(s.certRuntimeDir)
}

func rulesetPayload() ([]agent.RulesetFile, error) {
	files, err := waf.Files()
	if err != nil {
		return nil, fmt.Errorf("load waf ruleset: %w", err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]agent.RulesetFile, 0, len(names))
	for _, name := range names {
		out = append(out, agent.RulesetFile{Name: name, Data: files[name]})
	}
	return out, nil
}

func (s *CaddySyncService) prepareCertificates(input *caddy.BuildInput, runtimeDir string, local bool) ([]agent.CertFile, map[string]bool, error) {
	files := make([]agent.CertFile, 0, len(input.Certificates))
	keep := make(map[string]bool)
	for n, cert := range input.Certificates {
		if cert.Provider != "custom" {
			continue
		}
		if s.certStore == nil || runtimeDir == "" || cert.CertPath == nil || cert.KeyPath == nil {
			return nil, nil, fmt.Errorf("required certificate storage is unavailable")
		}
		pair, err := s.certStore.Load(*cert.CertPath, *cert.KeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read required certificate %d: %w", cert.ID, err)
		}
		domains, err := collectCertDomains(input, cert.ID)
		if err != nil {
			return nil, nil, err
		}
		if _, err := certstore.Validate(pair, domains); err != nil {
			return nil, nil, fmt.Errorf("required certificate %d is invalid: %w", cert.ID, err)
		}
		name := certstore.Name(cert.ID, pair)
		dir := filepath.Join(runtimeDir, name)
		if local {
			if _, err := certstore.StageRuntime(runtimeDir, cert.ID, pair); err != nil {
				return nil, nil, err
			}
		}
		keep[name] = true
		copy := *cert
		certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		copy.CertPath, copy.KeyPath = &certPath, &keyPath
		input.Certificates[n] = &copy
		files = append(files, agent.CertFile{CertID: cert.ID, CertPEM: pair.Certificate, KeyPEM: pair.Key})
	}
	managedFiles, err := s.prepareManagedCertificates(input, runtimeDir, local, keep)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, managedFiles...)
	return files, keep, nil
}

// collectCertDomains gathers the domain names served by every host that uses the
// given certificate and would present it over TLS (HTTP-only and passthrough
// proxy hosts, and HTTP-only dead hosts, are excluded).
func collectCertDomains(input *caddy.BuildInput, certID int64) ([]string, error) {
	var domains []string
	addDomains := func(raw json.RawMessage) error {
		var names []string
		if err := json.Unmarshal(raw, &names); err != nil {
			return err
		}
		domains = append(domains, names...)
		return nil
	}
	for _, host := range input.ProxyHosts {
		if host.CertificateID != nil && *host.CertificateID == certID && !host.HTTPOnly && !host.TLSPassthrough {
			if err := addDomains(host.DomainNames); err != nil {
				return nil, err
			}
		}
	}
	for _, host := range input.RedirectionHosts {
		if host.CertificateID != nil && *host.CertificateID == certID {
			if err := addDomains(host.DomainNames); err != nil {
				return nil, err
			}
		}
	}
	for _, host := range input.DeadHosts {
		if !host.HTTPOnly && host.CertificateID != nil && *host.CertificateID == certID {
			if err := addDomains(host.DomainNames); err != nil {
				return nil, err
			}
		}
	}
	return domains, nil
}

// Reachable reports whether the local Caddy admin API is responding.
func (s *CaddySyncService) Reachable() bool {
	return s.caddy.Ping() == nil
}

func (s *CaddySyncService) buildInput(ctx context.Context, serverID int64) (*caddy.BuildInput, error) {
	proxyHosts, err := s.loadProxyHosts(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load proxy hosts: %w", err)
	}

	redirectionHosts, err := s.loadRedirectionHosts(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load redirection hosts: %w", err)
	}

	streamHosts, err := s.loadStreamHosts(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load stream hosts: %w", err)
	}

	deadHosts, err := s.loadDeadHosts(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("load dead hosts: %w", err)
	}

	certificates, err := s.loadCertificates(ctx)
	if err != nil {
		return nil, fmt.Errorf("load certificates: %w", err)
	}
	certificates, err = selectRequiredCertificates(certificates, proxyHosts, redirectionHosts, deadHosts)
	if err != nil {
		return nil, err
	}

	accessLists, err := s.loadAccessLists(ctx)
	if err != nil {
		return nil, fmt.Errorf("load access lists: %w", err)
	}

	http2Enabled, accessMask := 1, 0
	var trustedProxiesJSON, clientIPHeader, tlsValidationMode, handoverJSON string
	access := caddy.AccessLogSettings{Path: s.accessLogPath(serverID)}
	if err := s.db.QueryRowContext(ctx,
		`SELECT http2_enabled, trusted_proxies, client_ip_header, tls_validation_mode, tls_handover_domains,
		        access_log_max_mb, access_log_max_days, access_log_mask_ip FROM servers WHERE id = ?`, serverID,
	).Scan(&http2Enabled, &trustedProxiesJSON, &clientIPHeader, &tlsValidationMode, &handoverJSON,
		&access.MaxSizeMB, &access.MaxAgeDays, &accessMask); err != nil {
		return nil, fmt.Errorf("load server settings: %w", err)
	}
	var trustedProxies []string
	if trustedProxiesJSON != "" {
		if err := json.Unmarshal([]byte(trustedProxiesJSON), &trustedProxies); err != nil {
			return nil, fmt.Errorf("parse trusted proxies for server %d: %w", serverID, err)
		}
	}

	access.MaskClientIP = accessMask == 1
	pages, err := loadSystemErrorPages(ctx, s.db)
	if err != nil {
		return nil, err
	}
	input := &caddy.BuildInput{
		ErrorPages:            pages,
		TrustedProxies:        trustedProxies,
		ClientIPHeader:        clientIPHeader,
		ProxyHosts:            proxyHosts,
		RedirectionHosts:      redirectionHosts,
		StreamHosts:           streamHosts,
		DeadHosts:             deadHosts,
		Certificates:          certificates,
		AccessLists:           accessLists,
		HTTP2Disabled:         http2Enabled == 0,
		AccessLog:             &access,
		DisableAutoHTTPSCerts: tlsValidationMode == models.TLSValidationModeRemote,
		ControllerVersion:     s.version,
	}
	if s.challengeProvider != nil {
		input.ACMEChallenges = s.challengeProvider(serverID)
	}
	if tlsValidationMode == models.TLSValidationModeRemote {
		managed, err := s.loadActiveManagedCerts(ctx, serverID, input)
		if err != nil {
			return nil, fmt.Errorf("load managed certificates: %w", err)
		}
		input.ManagedCertificates = managed
		input.HandoverDomains = hostedHandoverDomains(handoverJSON, input)
	}
	return input, nil
}

func (s *CaddySyncService) loadProxyHosts(ctx context.Context, serverID int64) ([]models.ProxyHost, error) {
	// Uses the canonical column list from proxy_host.go (proxyHostColumns).
	rows, err := s.db.QueryContext(ctx, `SELECT`+proxyHostColumns+`FROM proxy_hosts WHERE (enabled = 1 OR disabled_503 = 1) AND server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyHosts(rows)
}

func (s *CaddySyncService) loadRedirectionHosts(ctx context.Context, serverID int64) ([]models.RedirectionHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, domain_names, forward_scheme, forward_domain_name, forward_path,
		       preserve_path, status_code, certificate_id, ssl_forced, access_list_id, enabled, caddy_id,
		       created_at, updated_at
		FROM redirection_hosts WHERE enabled = 1 AND server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []models.RedirectionHost
	for rows.Next() {
		var h models.RedirectionHost
		var preservePath, sslForced int
		var domainNames string
		if err := rows.Scan(
			&h.ID, &h.ServerID, &domainNames, &h.ForwardScheme, &h.ForwardDomainName, &h.ForwardPath,
			&preservePath, &h.StatusCode, &h.CertificateID, &sslForced, &h.AccessListID, &h.Enabled, &h.CaddyID,
			&h.CreatedAt, &h.UpdatedAt,
		); err != nil {
			return nil, err
		}
		h.DomainNames = json.RawMessage(domainNames)
		h.PreservePath = preservePath == 1
		h.SSLForced = sslForced == 1
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

func (s *CaddySyncService) loadStreamHosts(ctx context.Context, serverID int64) ([]models.StreamHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, incoming_port, forward_host, forward_port, protocol,
		       tcp_sni_match, enabled, caddy_id, created_at, updated_at
		FROM stream_hosts WHERE enabled = 1 AND server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []models.StreamHost
	for rows.Next() {
		var h models.StreamHost
		var enabled int
		if err := rows.Scan(
			&h.ID, &h.ServerID, &h.IncomingPort, &h.ForwardHost, &h.ForwardPort, &h.Protocol,
			&h.TCPSNIMatch, &enabled, &h.CaddyID, &h.CreatedAt, &h.UpdatedAt,
		); err != nil {
			return nil, err
		}
		h.Enabled = enabled == 1
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

func (s *CaddySyncService) loadDeadHosts(ctx context.Context, serverID int64) ([]models.DeadHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, domain_names, status_code, custom_body, certificate_id, access_list_id, http_only, enabled, caddy_id, created_at, updated_at
		FROM dead_hosts WHERE enabled = 1 AND server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []models.DeadHost
	for rows.Next() {
		var h models.DeadHost
		var domainNames string
		var enabled, httpOnly int
		if err := rows.Scan(
			&h.ID, &h.ServerID, &domainNames, &h.StatusCode, &h.CustomBody, &h.CertificateID, &h.AccessListID, &httpOnly, &enabled, &h.CaddyID,
			&h.CreatedAt, &h.UpdatedAt,
		); err != nil {
			return nil, err
		}
		h.DomainNames = json.RawMessage(domainNames)
		h.Enabled = enabled == 1
		h.HTTPOnly = httpOnly == 1
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}

func (s *CaddySyncService) loadCertificates(ctx context.Context) ([]*models.Certificate, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, provider, domain_names, cert_path, key_path,
		       expires_at, status, created_at, updated_at
		FROM certificates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var certs []*models.Certificate
	for rows.Next() {
		var c models.Certificate
		var domainNames string
		if err := rows.Scan(
			&c.ID, &c.Name, &c.Provider, &domainNames,
			&c.CertPath, &c.KeyPath,
			&c.ExpiresAt, &c.Status,
			&c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, err
		}
		c.DomainNames = json.RawMessage(domainNames)
		certs = append(certs, &c)
	}
	return certs, rows.Err()
}

func (s *CaddySyncService) loadAccessLists(ctx context.Context) ([]models.AccessList, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, match_mode, created_at, updated_at FROM access_lists`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var lists []models.AccessList
	for rows.Next() {
		var al models.AccessList
		if err := rows.Scan(&al.ID, &al.Name, &al.MatchMode, &al.CreatedAt, &al.UpdatedAt); err != nil {
			return nil, err
		}
		lists = append(lists, al)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range lists {
		al := &lists[i]

		clientRows, err := s.db.QueryContext(ctx, `
			SELECT id, access_list_id, address, directive, sort_order
			FROM access_list_clients WHERE access_list_id = ? ORDER BY sort_order`, al.ID)
		if err != nil {
			return nil, err
		}
		for clientRows.Next() {
			var c models.AccessListClient
			if err := clientRows.Scan(&c.ID, &c.AccessListID, &c.Address, &c.Directive, &c.SortOrder); err != nil {
				clientRows.Close()
				return nil, err
			}
			al.Clients = append(al.Clients, c)
		}
		if err := clientRows.Err(); err != nil {
			clientRows.Close()
			return nil, err
		}
		if err := clientRows.Close(); err != nil {
			return nil, err
		}
	}
	return lists, nil
}
