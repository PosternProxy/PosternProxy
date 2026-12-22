package services

import (
	"sync"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/probe"
)

// UpstreamHealth is the API response shape, shared with the agent wire protocol
// so a remote server reports upstream health in the form the UI already reads.
type UpstreamHealth = probe.UpstreamHealth

// HealthService keeps the latest upstream health per server. The controller
// polls Caddy's /reverse_proxy/upstreams for its own upstreams; remote agents
// report theirs via the hub. The API handler reads this in-memory cache so a
// dashboard request never hits Caddy directly.
type HealthService struct {
	caddyClient   *caddy.Client
	localServerID int64
	staleAfter    time.Duration

	mu       sync.RWMutex
	byServer map[int64][]UpstreamHealth
	lastErr  error
}

func NewHealthService(caddyClient *caddy.Client) *HealthService {
	return &HealthService{
		caddyClient:   caddyClient,
		localServerID: 1,
		staleAfter:    defaultStaleAfter,
		byServer:      make(map[int64][]UpstreamHealth),
	}
}

// Start launches the background polling loop for local upstreams. It polls
// immediately, then every interval. Remote upstreams arrive via Report.
func (s *HealthService) Start(interval time.Duration) {
	go func() {
		s.poll()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			s.poll()
		}
	}()
}

// Report records the upstream health an agent observed for its own server. The
// caller passes the authenticated server id; any id in the payload is ignored.
func (s *HealthService) Report(serverID int64, upstreams []UpstreamHealth) {
	now := time.Now()
	next := make([]UpstreamHealth, 0, len(upstreams))
	for _, u := range upstreams {
		u.ServerID = serverID
		if u.CheckedAt.IsZero() {
			u.CheckedAt = now
		}
		next = append(next, u)
	}
	s.mu.Lock()
	s.byServer[serverID] = next
	s.mu.Unlock()
}

// Statuses returns the latest cached upstream statuses across all servers. A
// remote server whose last report is stale has its upstreams reported as
// "unknown" so a disconnected agent never shows a stale healthy state. The error
// is returned only when the local poll has failed and nothing is cached.
func (s *HealthService) Statuses() ([]UpstreamHealth, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.lastErr != nil && len(s.byServer) == 0 {
		return nil, s.lastErr
	}
	now := time.Now()
	var out []UpstreamHealth
	for serverID, ups := range s.byServer {
		stale := serverID != s.localServerID && s.staleAfter > 0
		for _, u := range ups {
			if stale && now.Sub(u.CheckedAt) > s.staleAfter {
				u.Status = probe.UpstreamUnknown
			}
			out = append(out, u)
		}
	}
	return out, nil
}

// poll fetches the local upstream list from Caddy and updates the cache.
func (s *HealthService) poll() {
	raw, err := s.caddyClient.GetUpstreams()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.lastErr = err
	if err != nil {
		return
	}

	now := time.Now()
	statuses := make([]UpstreamHealth, 0, len(raw))
	for _, u := range raw {
		statuses = append(statuses, UpstreamHealth{
			ServerID:    s.localServerID,
			Address:     u.Address,
			Status:      probe.CheckUpstream(u.Address, u.NumRequests, u.Fails),
			NumRequests: u.NumRequests,
			Fails:       u.Fails,
			CheckedAt:   now,
		})
	}
	s.byServer[s.localServerID] = statuses
}
