package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/posternproxy/posternproxy/internal/probe"
)

// Probe states describe observed TLS readiness. A mismatch uses "pending" for
// API compatibility; it does not establish that an ACME order is in progress.
// "unknown" marks a remote host whose agent has not reported recently.
const (
	TLSProbeValid   = probe.TLSValid
	TLSProbePending = probe.TLSPending
	TLSProbeFailed  = probe.TLSFailed
	TLSProbeUnknown = probe.TLSUnknown
)

// TLSProbeStatus and TLSProbeDomain are the API response shapes, shared with the
// agent wire protocol so a remote host reports in exactly the form the UI reads.
type TLSProbeStatus = probe.TLSStatus
type TLSProbeDomain = probe.TLSDomain

// defaultStaleAfter is how long a remote server's last report stays trusted.
// Past it the server's hosts report "unknown" rather than a stale healthy state.
const defaultStaleAfter = 90 * time.Second

// TLSProbeService checks serving certificates for proxy, redirect and parked
// hosts. The controller probes its own hosts locally; remote agents report their
// hosts via the hub. Results describe TLS readiness, not ACME order state.
type TLSProbeService struct {
	db            *sql.DB
	addr          string // local Caddy HTTPS listener, e.g. "127.0.0.1:443"
	localServerID int64
	staleAfter    time.Duration

	mu       sync.RWMutex
	byServer map[int64]map[string]TLSProbeStatus // serverID → "type:id" → status
}

func NewTLSProbeService(db *sql.DB, addr string) *TLSProbeService {
	if addr == "" {
		addr = "127.0.0.1:443"
	}
	return &TLSProbeService{
		db:            db,
		addr:          addr,
		localServerID: 1,
		staleAfter:    defaultStaleAfter,
		byServer:      make(map[int64]map[string]TLSProbeStatus),
	}
}

// Start launches the background polling loop for local hosts: probe immediately,
// then every interval. Remote hosts arrive via Report, not this loop.
func (s *TLSProbeService) Start(interval time.Duration) {
	go func() {
		s.poll()
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			s.poll()
		}
	}()
}

// Report records the TLS statuses an agent observed for its own server. The
// caller passes the authenticated server id; any id carried in the payload is
// ignored so one agent cannot report for another server.
func (s *TLSProbeService) Report(serverID int64, statuses []TLSProbeStatus) {
	now := time.Now()
	next := make(map[string]TLSProbeStatus, len(statuses))
	for _, st := range statuses {
		st.ServerID = serverID
		if st.CheckedAt.IsZero() {
			st.CheckedAt = now
		}
		next[fmt.Sprintf("%s:%d", st.ResourceType, st.HostID)] = st
	}
	s.replaceServer(serverID, next)
}

// Statuses returns the latest cached probe results across all servers. A remote
// server whose last report is older than the staleness window has its hosts
// reported as "unknown" so a disconnected agent never shows a stale healthy state.
func (s *TLSProbeService) Statuses() []TLSProbeStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	var out []TLSProbeStatus
	for serverID, hosts := range s.byServer {
		stale := serverID != s.localServerID && s.staleAfter > 0
		for _, st := range hosts {
			if stale && now.Sub(st.CheckedAt) > s.staleAfter {
				st.Status = TLSProbeUnknown
				st.Detail = "No recent report from this server's agent."
			}
			out = append(out, st)
		}
	}
	return out
}

func (s *TLSProbeService) replaceServer(serverID int64, next map[string]TLSProbeStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byServer[serverID] = next
}

type tlsTarget struct {
	ID           int64
	ResourceType string
	Domains      []string
}

func (s *TLSProbeService) poll() {
	hosts, err := tlsTargetsForServer(context.Background(), s.db, s.localServerID)
	if err != nil {
		log.Warn().Err(err).Msg("tls probe: failed to load hosts")
		return
	}
	next := make(map[string]TLSProbeStatus, len(hosts))
	var mu sync.Mutex
	var workers sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, host := range hosts {
		slots <- struct{}{}
		workers.Add(1)
		go func(host tlsTarget) {
			defer workers.Done()
			defer func() { <-slots }()
			status, detail, domains, expires := probe.HostTLS(s.addr, host.Domains, 5*time.Second)
			st := TLSProbeStatus{
				HostID:       host.ID,
				ResourceType: host.ResourceType,
				ServerID:     s.localServerID,
				Domain:       host.Domains[0],
				Domains:      domains,
				Status:       status,
				Detail:       detail,
				ExpiresAt:    expires,
				CheckedAt:    time.Now(),
			}
			mu.Lock()
			next[fmt.Sprintf("%s:%d", host.ResourceType, host.ID)] = st
			mu.Unlock()
		}(host)
	}
	workers.Wait()
	s.replaceServer(s.localServerID, next)
}

// tlsTargetsForServer lists the HTTPS-serving hosts for one server. It is the
// single definition of which hosts are TLS-checked, used both by the local probe
// loop and by the sync service when it tells an agent what to report.
func tlsTargetsForServer(ctx context.Context, db *sql.DB, serverID int64) ([]tlsTarget, error) {
	rows, err := db.QueryContext(ctx, `
 SELECT 'proxy_host',id,domain_names FROM proxy_hosts
 WHERE (enabled=1 OR disabled_503=1) AND server_id=? AND tls_passthrough=0 AND http_only=0 AND (ssl_forced=1 OR certificate_id IS NOT NULL)
 UNION ALL
 SELECT 'redirection_host',id,domain_names FROM redirection_hosts
 WHERE enabled=1 AND server_id=? AND (ssl_forced=1 OR certificate_id IS NOT NULL)
 UNION ALL
 SELECT 'dead_host',id,domain_names FROM dead_hosts
 WHERE enabled=1 AND server_id=? AND http_only=0`, serverID, serverID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []tlsTarget
	for rows.Next() {
		var target tlsTarget
		var raw string
		if err := rows.Scan(&target.ResourceType, &target.ID, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &target.Domains); err != nil || len(target.Domains) == 0 {
			continue
		}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}
