package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

// ErrHostNotOnServer: a requested host is not one of this server's hosts.
var ErrHostNotOnServer = errors.New("host is not on this server")

// AccessLogService fetches access-log pages from the server that handled the
// traffic: the controller's own server reads its local file, an edge answers
// over its agent connection. Callers never branch on which it is (AC 24–25).
type AccessLogService struct {
	db      *sql.DB
	hub     *agent.Hub
	dataDir string
	// Timeout bounds one request to an agent.
	Timeout time.Duration

	mu       sync.Mutex
	inFlight map[int64]int
	refused  map[int64]uint64
}

// NewAccessLogService returns a service for the controller's own server
// (log under dataDir) and the edges connected to hub.
func NewAccessLogService(db *sql.DB, hub *agent.Hub, dataDir string) *AccessLogService {
	return &AccessLogService{db: db, hub: hub, dataDir: dataDir, Timeout: 10 * time.Second}
}

// Page returns one page of serverID's access log. Hosts default to every
// domain on that server; a requested host must belong to it. The server's
// age limit is applied whatever the request says. Rows naming a host that is
// not on the server are dropped.
func (s *AccessLogService) Page(ctx context.Context, serverID int64, req accesslog.Request) (accesslog.Page, error) {
	var isLocal bool
	var maxDays int
	err := s.db.QueryRowContext(ctx,
		`SELECT is_local, access_log_max_days FROM servers WHERE id = ?`, serverID,
	).Scan(&isLocal, &maxDays)
	if errors.Is(err, sql.ErrNoRows) {
		return accesslog.Page{}, ErrServerNotFound
	}
	if err != nil {
		return accesslog.Page{}, err
	}
	hosts, err := s.requestHosts(ctx, serverID, req.Hosts)
	if err != nil {
		return accesslog.Page{}, err
	}
	if len(hosts) == 0 {
		return accesslog.Page{Rows: []accesslog.Row{}}, nil
	}
	req.Hosts, req.MaxAgeDays = hosts, maxDays
	if !isLocal {
		if s.hub == nil || !s.hub.IsOnline(serverID) {
			return accesslog.Page{}, accesslog.ErrServerOffline
		}
		if !s.hub.HasCapability(serverID, agent.CapabilityAccessLog) {
			return accesslog.Page{}, accesslog.ErrAgentTooOld
		}
	}
	if !s.acquire(serverID) {
		return accesslog.Page{}, accesslog.ErrBusy
	}
	defer s.release(serverID)
	if isLocal {
		page, err := accesslog.Answer(accesslog.ControllerLogPath(s.dataDir), req, time.Now())
		if err != nil && !errors.Is(err, accesslog.ErrInvalidCursor) && !errors.Is(err, accesslog.ErrInvalidQuery) {
			// Reported as unavailable, as an edge's read_failed reply is;
			// the cause stays in the controller's own log.
			log.Warn().Err(err).Msg("read controller access log")
			return accesslog.Page{}, fmt.Errorf("%w: read failed", accesslog.ErrUnavailable)
		}
		return page, err
	}
	return s.remote(ctx, serverID, req)
}

func (s *AccessLogService) acquire(serverID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight == nil {
		s.inFlight = map[int64]int{}
	}
	if s.inFlight[serverID] >= accesslog.MaxOutstanding {
		if s.refused == nil {
			s.refused = map[int64]uint64{}
		}
		s.refused[serverID]++
		return false
	}
	s.inFlight[serverID]++
	return true
}

func (s *AccessLogService) release(serverID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight[serverID]--; s.inFlight[serverID] <= 0 {
		delete(s.inFlight, serverID)
	}
}

// requestHosts resolves the hosts to ask for: every domain on the server, or
// the requested ones, each of which must be a domain on the server.
func (s *AccessLogService) requestHosts(ctx context.Context, serverID int64, requested []string) ([]string, error) {
	domains, err := s.serverDomains(ctx, serverID)
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		return domains, nil
	}
	known := make(map[string]bool, len(domains))
	for _, d := range domains {
		known[d] = true
	}
	out := make([]string, 0, len(requested))
	for _, h := range requested {
		h = strings.ToLower(strings.TrimSpace(h))
		if !known[h] {
			return nil, ErrHostNotOnServer
		}
		out = append(out, h)
	}
	return out, nil
}

func (s *AccessLogService) serverDomains(ctx context.Context, serverID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT domain_names FROM proxy_hosts WHERE server_id = ?
		UNION ALL SELECT domain_names FROM redirection_hosts WHERE server_id = ?
		UNION ALL SELECT domain_names FROM dead_hosts WHERE server_id = ?`, serverID, serverID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var names []string
		if json.Unmarshal([]byte(raw), &names) != nil {
			continue
		}
		for _, n := range names {
			if n = strings.ToLower(strings.TrimSpace(n)); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, rows.Err()
}

// remote asks an edge's agent and re-validates its answer: rows are checked
// again and any row for a host that was not asked for is dropped.
func (s *AccessLogService) remote(ctx context.Context, serverID int64, req accesslog.Request) (accesslog.Page, error) {
	msg, err := agent.NewMessage(agent.KindAccessLogRequest, req)
	if err != nil {
		return accesslog.Page{}, err
	}
	if msg.ID, err = newCommandID(); err != nil {
		return accesslog.Page{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	reply, err := s.hub.SendAndWait(ctx, serverID, msg)
	switch {
	case errors.Is(err, agent.ErrAgentOffline):
		return accesslog.Page{}, accesslog.ErrServerOffline
	case errors.Is(err, agent.ErrLogQueueFull):
		return accesslog.Page{}, accesslog.ErrBusy
	case err != nil:
		return accesslog.Page{}, fmt.Errorf("%w: %v", accesslog.ErrUnavailable, err)
	}
	var p agent.AccessLogPagePayload
	if reply.Kind != agent.KindAccessLogPage || json.Unmarshal(reply.Payload, &p) != nil {
		return accesslog.Page{}, accesslog.ErrUnavailable
	}
	switch p.Error {
	case "":
	case agent.AccessLogErrBusy:
		return accesslog.Page{}, accesslog.ErrBusy
	case agent.AccessLogErrInvalidCursor:
		return accesslog.Page{}, accesslog.ErrInvalidCursor
	case agent.AccessLogErrInvalidQuery:
		return accesslog.Page{}, accesslog.ErrInvalidQuery
	default:
		return accesslog.Page{}, accesslog.ErrUnavailable
	}
	if !accesslog.SafeCursor(p.Older) || !accesslog.SafeCursor(p.Newer) {
		return accesslog.Page{}, accesslog.ErrUnavailable
	}
	rows := accesslog.ValidateRows(p.Rows, req.Hosts, req.Limit)
	return accesslog.Page{Rows: rows, Older: p.Older, Newer: p.Newer}, nil
}
