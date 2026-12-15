package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

// Access-log view states. Only "ok" carries fresh rows; every other state
// says why there are none, the same way for the controller's own server and
// edges (AC 15, 24).
const (
	AccessLogStateOK          = "ok"
	AccessLogStateOffline     = "offline"
	AccessLogStateBusy        = "busy"
	AccessLogStateAgentTooOld = "agent_too_old"
	AccessLogStateUnavailable = "unavailable"
)

// Host types with an access log (stream hosts have none, decision D3).
const (
	AccessLogHostProxy       = "proxy_host"
	AccessLogHostRedirection = "redirection_host"
	AccessLogHostDead        = "dead_host"
)

var (
	// ErrAccessLogHostNotFound: no host of that type and id.
	ErrAccessLogHostNotFound = errors.New("host not found")
	// ErrAccessLogNotAvailable: the host cannot have an access log (TLS
	// passthrough).
	ErrAccessLogNotAvailable = errors.New("access logging is not available for this host")
)

// AccessLogView is one page as the API returns it.
type AccessLogView struct {
	State    string           `json:"state"`
	Rows     []accesslog.Row  `json:"rows"`
	Older    accesslog.Cursor `json:"older,omitempty"`
	Newer    accesslog.Cursor `json:"newer,omitempty"`
	ServerID int64            `json:"server_id"`
	// LoggingEnabled is the host's own setting; nil on the per-server view.
	LoggingEnabled *bool `json:"logging_enabled,omitempty"`
	// MaskClientIP is the server's masking setting, shown with the rows (AC 22).
	MaskClientIP  bool                `json:"mask_client_ip"`
	LogQueueStats agent.LogQueueStats `json:"log_queue_stats"`
}

// ServerView returns one page of a server's access log across its hosts, or
// only req.Hosts (each a domain on that server).
func (s *AccessLogService) ServerView(ctx context.Context, serverID int64, req accesslog.Request) (AccessLogView, error) {
	return s.view(ctx, serverID, req, nil)
}

// HostView returns one page of one host's access log from the server it is
// on. hostType is one of the AccessLogHost constants.
func (s *AccessLogService) HostView(ctx context.Context, hostType string, hostID int64, req accesslog.Request) (AccessLogView, error) {
	query, ok := accessLogHostQueries[hostType]
	if !ok {
		return AccessLogView{}, ErrAccessLogHostNotFound
	}
	var serverID int64
	var raw string
	var enabled, passthrough bool
	err := s.db.QueryRowContext(ctx, query, hostID).Scan(&serverID, &raw, &enabled, &passthrough)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessLogView{}, ErrAccessLogHostNotFound
	}
	if err != nil {
		return AccessLogView{}, err
	}
	if passthrough {
		return AccessLogView{}, ErrAccessLogNotAvailable
	}
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil {
		return AccessLogView{}, ErrAccessLogHostNotFound
	}
	req.Hosts = req.Hosts[:0]
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			req.Hosts = append(req.Hosts, n)
		}
	}
	if len(req.Hosts) == 0 {
		return AccessLogView{State: AccessLogStateOK, Rows: []accesslog.Row{}, ServerID: serverID, LoggingEnabled: &enabled}, nil
	}
	return s.view(ctx, serverID, req, &enabled)
}

// Only proxy hosts can be TLS passthrough; the other types report false.
var accessLogHostQueries = map[string]string{
	AccessLogHostProxy:       `SELECT server_id, domain_names, access_log_enabled, tls_passthrough FROM proxy_hosts WHERE id = ?`,
	AccessLogHostRedirection: `SELECT server_id, domain_names, access_log_enabled, 0 FROM redirection_hosts WHERE id = ?`,
	AccessLogHostDead:        `SELECT server_id, domain_names, access_log_enabled, 0 FROM dead_hosts WHERE id = ?`,
}

// view maps Page's source results to view states; validation errors are
// returned. An unanswered request never shows rows.
func (s *AccessLogService) view(ctx context.Context, serverID int64, req accesslog.Request, enabled *bool) (AccessLogView, error) {
	v := AccessLogView{State: AccessLogStateOK, Rows: []accesslog.Row{}, ServerID: serverID, LoggingEnabled: enabled}
	page, err := s.Page(ctx, serverID, req)
	switch {
	case err == nil:
		if page.Rows != nil {
			v.Rows = page.Rows
		}
		v.Older, v.Newer = page.Older, page.Newer
	case errors.Is(err, accesslog.ErrServerOffline):
		v.State = AccessLogStateOffline
	case errors.Is(err, accesslog.ErrBusy):
		v.State = AccessLogStateBusy
	case errors.Is(err, accesslog.ErrAgentTooOld):
		v.State = AccessLogStateAgentTooOld
	case errors.Is(err, accesslog.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		v.State = AccessLogStateUnavailable
	default:
		return AccessLogView{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT access_log_mask_ip FROM servers WHERE id = ?`, serverID).Scan(&v.MaskClientIP); err != nil {
		return AccessLogView{}, err
	}
	if s.hub != nil {
		v.LogQueueStats = s.hub.LogQueueStats(serverID)
	}
	s.mu.Lock()
	v.LogQueueStats.RequestsRefused += s.refused[serverID]
	s.mu.Unlock()
	return v, nil
}
