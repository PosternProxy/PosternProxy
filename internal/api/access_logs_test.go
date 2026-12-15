package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/api"
	"github.com/posternproxy/posternproxy/internal/database/dbtest"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
)

// accessLogsFixture is a router over a controller whose own server (id 1)
// reads localLog and an edge whose fake agent reads edgeLog. Both servers
// have the same hosts.
type accessLogsFixture struct {
	*authFixture
	db       *sql.DB
	hub      *agent.Hub
	svc      *services.AccessLogService
	wsURL    string
	dataDir  string
	localLog string
	edgeLog  string
	edgeID   int64
	// hosts[serverID] holds that server's proxy, redirection and dead host ids.
	hosts map[int64]accessLogHostIDs
	start time.Time
}

type accessLogHostIDs struct{ proxy, redirection, dead int64 }

// accessLogLabels are the hosts each log line is written for, in order;
// foreign.example.test is on no server.
var accessLogLabels = []string{"same", "r", "d", "foreign"}

func newAccessLogsFixture(t *testing.T) *accessLogsFixture {
	t.Helper()
	db := dbtest.Open(t)
	t.Cleanup(func() { db.Close() })
	audit := services.NewAuditService(db)
	users := services.NewUserService(db, audit)
	admin, err := users.Create(context.Background(), nil, models.CreateUserInput{Email: "admin@test.invalid", Name: "Admin", Password: "test-password", Role: "admin"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	hub := agent.NewHub(nil, nil)
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("server"), 10, 64)
		if err != nil {
			http.Error(w, "bad server", http.StatusBadRequest)
			return
		}
		hub.ServeWS(id, w, r, nil)
	}))
	t.Cleanup(ws.Close)
	dataDir := t.TempDir()
	svc := services.NewAccessLogService(db, hub, dataDir)
	svc.Timeout = 2 * time.Second
	tokens := services.NewAPITokenService(db)
	sessions := services.NewSessionService(db, "test-secret")
	router := api.NewRouter(api.RouterConfig{
		DB: db, JWTSecret: "test-secret", UserService: users, AuditService: audit, APITokenService: tokens,
		SessionService: sessions, Hub: hub, AccessLogService: svc, APIRateLimit: 100000,
	})
	f := &accessLogsFixture{
		authFixture: &authFixture{router: router, users: users, tokens: tokens, sessions: sessions, admin: admin},
		db:          db, hub: hub, svc: svc, dataDir: dataDir,
		wsURL:    "ws" + strings.TrimPrefix(ws.URL, "http"),
		localLog: filepath.Join(t.TempDir(), accesslog.LogFileName),
		edgeLog:  filepath.Join(t.TempDir(), accesslog.LogFileName),
		hosts:    map[int64]accessLogHostIDs{},
		start:    time.Now().Add(-time.Hour).Truncate(time.Second),
	}
	t.Setenv(accesslog.EnvLog, f.localLog)
	f.edgeID = f.insert(t, `INSERT INTO servers (name, hostname, is_local, status) VALUES ('Edge', 'edge.example.com', 0, 'online')`)
	for _, id := range []int64{1, f.edgeID} {
		f.hosts[id] = f.addHosts(t, id)
	}
	f.writeLines(t, 0, 10)
	return f
}

func (f *accessLogsFixture) insert(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	res, err := f.db.Exec(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *accessLogsFixture) addHosts(t *testing.T, serverID int64) accessLogHostIDs {
	t.Helper()
	return accessLogHostIDs{
		proxy:       f.insert(t, `INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, access_log_enabled) VALUES (?, '["same.example.test"]', '10.0.0.9', 8080, 1)`, serverID),
		redirection: f.insert(t, `INSERT INTO redirection_hosts (server_id, domain_names, forward_domain_name, access_log_enabled) VALUES (?, '["r.example.test"]', 'new.example.test', 1)`, serverID),
		dead:        f.insert(t, `INSERT INTO dead_hosts (server_id, domain_names, access_log_enabled) VALUES (?, '["d.example.test"]', 1)`, serverID),
	}
}

// writeLines appends, to both logs, lines from..to-1 for each label; line
// paths are /<label>/<i>, one second apart in write order.
func (f *accessLogsFixture) writeLines(t *testing.T, from, to int) {
	t.Helper()
	for _, path := range []string{f.localLog, f.edgeLog} {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for i := from; i < to; i++ {
			for n, label := range accessLogLabels {
				line, err := json.Marshal(map[string]any{
					"level": "info", "ts": float64(f.start.Unix() + int64(i*len(accessLogLabels)+n)), "logger": accesslog.LoggerName, "msg": "handled request",
					"request":  map[string]any{"client_ip": "203.0.113.10", "method": "GET", "host": label + ".example.test", "uri": fmt.Sprintf("/%s/%d?q=1", label, i)},
					"duration": 0.0004, "size": 9, "status": 200,
				})
				if err == nil {
					_, err = file.Write(append(line, '\n'))
				}
				if err != nil {
					file.Close()
					t.Fatal(err)
				}
			}
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeLogAgent is an edge's agent that answers access-log requests from a
// file, as the real agent does, and counts them.
type fakeLogAgent struct {
	conn  *websocket.Conn
	mu    sync.Mutex
	count chan struct{}
}

func (f *accessLogsFixture) connectAgent(t *testing.T, serverID int64, capable bool, logPath string) *fakeLogAgent {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(f.wsURL+"?server="+strconv.FormatInt(serverID, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	a := &fakeLogAgent{conn: conn, count: make(chan struct{}, 64)}
	go a.serve(logPath)
	waitFor(t, "agent online", func() bool { return f.hub.IsOnline(serverID) })
	status := agent.StatusPayload{ServerID: serverID}
	if capable {
		status.Capabilities = []string{agent.CapabilityAccessLog}
	}
	a.send(t, agent.KindStatus, status)
	if capable {
		waitFor(t, "access-log capability", func() bool { return f.hub.HasCapability(serverID, agent.CapabilityAccessLog) })
	} else {
		time.Sleep(200 * time.Millisecond)
	}
	return a
}

func (a *fakeLogAgent) serve(logPath string) {
	for {
		var msg agent.Message
		if err := a.conn.ReadJSON(&msg); err != nil {
			return
		}
		if msg.Kind != agent.KindAccessLogRequest {
			continue
		}
		a.count <- struct{}{}
		var req accesslog.Request
		payload := agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
		if json.Unmarshal(msg.Payload, &req) == nil {
			page, err := accesslog.Answer(logPath, req, time.Now())
			switch {
			case errors.Is(err, accesslog.ErrInvalidCursor):
				payload.Error = agent.AccessLogErrInvalidCursor
			case errors.Is(err, accesslog.ErrInvalidQuery):
			case err != nil:
				payload.Error = agent.AccessLogErrRead
			default:
				payload = agent.AccessLogPagePayload{Rows: page.Rows, Older: page.Older, Newer: page.Newer}
			}
		}
		payload.CommandID = msg.ID
		a.send(nil, agent.KindAccessLogPage, payload)
	}
}

func (a *fakeLogAgent) send(t *testing.T, kind string, payload any) {
	msg, err := agent.NewMessage(kind, payload)
	if err == nil {
		a.mu.Lock()
		err = a.conn.WriteJSON(msg)
		a.mu.Unlock()
	}
	if err != nil && t != nil {
		t.Fatal(err)
	}
}

// requests drains and returns how many access-log requests arrived.
func (a *fakeLogAgent) requests() int {
	n := 0
	for {
		select {
		case <-a.count:
			n++
		default:
			return n
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (f *accessLogsFixture) adminToken(t *testing.T) string {
	t.Helper()
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	return pair.AccessToken
}

func serverLogsPath(id int64) string {
	return "/api/servers/" + strconv.FormatInt(id, 10) + "/access-logs"
}

func hostLogsPath(prefix string, id int64) string {
	return "/api/" + prefix + "/" + strconv.FormatInt(id, 10) + "/access-logs"
}

type accessLogBody struct {
	State          string          `json:"state"`
	Rows           []accesslog.Row `json:"rows"`
	Older          string          `json:"older"`
	Newer          string          `json:"newer"`
	ServerID       int64           `json:"server_id"`
	MaskClientIP   bool            `json:"mask_client_ip"`
	LoggingEnabled *bool           `json:"logging_enabled"`
	raw            map[string]json.RawMessage
}

func (f *accessLogsFixture) get(t *testing.T, path string, query url.Values) accessLogBody {
	t.Helper()
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	rr := f.request("GET", path, f.adminToken(t), "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rr.Code, rr.Body)
	}
	var body accessLogBody
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("GET %s: body is not an access-log view: %v %s", path, err, rr.Body)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body.raw); err != nil {
		t.Fatal(err)
	}
	return body
}

func rowPathsOf(rows []accesslog.Row) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Path)
	}
	return out
}

func assertView(t *testing.T, step string, got accessLogBody, serverID int64, hostView bool, want []string) {
	t.Helper()
	keys := []string{"state", "rows", "older", "newer", "server_id", "mask_client_ip"}
	if hostView {
		keys = append(keys, "logging_enabled")
	}
	for _, key := range keys {
		if _, ok := got.raw[key]; !ok && !(key == "older" && got.Older == "") {
			t.Fatalf("%s: view lacks %q: %v", step, key, got.raw)
		}
	}
	if got.State != services.AccessLogStateOK || got.ServerID != serverID || got.Newer == "" {
		t.Fatalf("%s: state %q server %d newer %q", step, got.State, got.ServerID, got.Newer)
	}
	if string(got.raw["rows"]) == "null" {
		t.Fatalf("%s: rows is null, want a list", step)
	}
	if hostView != (got.LoggingEnabled != nil) || (hostView && !*got.LoggingEnabled) {
		t.Fatalf("%s: logging_enabled %v on host view %v", step, got.LoggingEnabled, hostView)
	}
	if p := rowPathsOf(got.Rows); !slices.Equal(p, want) {
		t.Fatalf("%s: rows %v, want %v", step, p, want)
	}
}

func limitQuery(n int) url.Values { return url.Values{"limit": {strconv.Itoa(n)}} }

func TestAccessLogsPageThroughEveryRouteOnControllerAndEdge(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	for _, server := range []int64{1, f.edgeID} {
		ids := f.hosts[server]
		for _, tc := range []struct {
			name              string
			path              string
			query             url.Values
			host              bool
			newest, olderPage []string
		}{
			{"server", serverLogsPath(server), limitQuery(3), false, []string{"/d/9", "/r/9", "/same/9"}, []string{"/d/8", "/r/8", "/same/8"}},
			{"server one host", serverLogsPath(server), url.Values{"host": {"r.example.test"}, "limit": {"3"}}, false, []string{"/r/9", "/r/8", "/r/7"}, []string{"/r/6", "/r/5", "/r/4"}},
			{"proxy host", hostLogsPath("proxy-hosts", ids.proxy), limitQuery(3), true, []string{"/same/9", "/same/8", "/same/7"}, []string{"/same/6", "/same/5", "/same/4"}},
			{"redirection host", hostLogsPath("redirection-hosts", ids.redirection), limitQuery(2), true, []string{"/r/9", "/r/8"}, []string{"/r/7", "/r/6"}},
			{"dead host", hostLogsPath("dead-hosts", ids.dead), limitQuery(2), true, []string{"/d/9", "/d/8"}, []string{"/d/7", "/d/6"}},
		} {
			step := fmt.Sprintf("server %d %s", server, tc.name)
			first := f.get(t, tc.path, tc.query)
			assertView(t, step+" newest", first, server, tc.host, tc.newest)
			if first.Older == "" {
				t.Fatalf("%s: no older cursor", step)
			}
			next := url.Values{"before": {first.Older}}
			for k, v := range tc.query {
				next[k] = v
			}
			assertView(t, step+" older", f.get(t, tc.path, next), server, tc.host, tc.olderPage)
		}
	}
}

func TestAccessLogsTailReturnsOnlyNewRows(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	type tail struct {
		step, path string
		server     int64
		host       bool
		want       []string
		newer      string
	}
	var tails []*tail
	for _, server := range []int64{1, f.edgeID} {
		tails = append(tails,
			&tail{step: fmt.Sprintf("server %d view", server), path: serverLogsPath(server), server: server,
				want: []string{"/same/10", "/r/10", "/d/10", "/same/11", "/r/11", "/d/11"}},
			&tail{step: fmt.Sprintf("server %d proxy host", server), path: hostLogsPath("proxy-hosts", f.hosts[server].proxy), server: server, host: true,
				want: []string{"/same/10", "/same/11"}},
		)
	}
	for _, tl := range tails {
		tl.newer = f.get(t, tl.path, nil).Newer
		if tl.newer == "" {
			t.Fatalf("%s: newest page has no newer cursor", tl.step)
		}
	}
	f.writeLines(t, 10, 12)
	for _, tl := range tails {
		got := f.get(t, tl.path, url.Values{"after": {tl.newer}})
		assertView(t, tl.step+" poll", got, tl.server, tl.host, tl.want)
		again := f.get(t, tl.path, url.Values{"after": {got.Newer}})
		assertView(t, tl.step+" second poll", again, tl.server, tl.host, []string{})
	}
}

// Live tail is polling (decision D2): once a poll is answered nothing is left
// running or reserved at the source, so polls never pile up as busy and the
// agent hears nothing between them.
func TestAccessLogsTailLeavesNothingAtTheSource(t *testing.T) {
	f := newAccessLogsFixture(t)
	a := f.connectAgent(t, f.edgeID, true, f.edgeLog)
	for _, path := range []string{serverLogsPath(f.edgeID), hostLogsPath("proxy-hosts", f.hosts[f.edgeID].proxy)} {
		newer := f.get(t, path, nil).Newer
		polls := 3 * (accesslog.MaxOutstanding + 1)
		for i := 0; i < polls; i++ {
			got := f.get(t, path, url.Values{"after": {newer}})
			if got.State != services.AccessLogStateOK {
				t.Fatalf("%s poll %d: state %q", path, i, got.State)
			}
			newer = got.Newer
		}
		time.Sleep(300 * time.Millisecond)
		if n := a.requests(); n != polls+1 {
			t.Fatalf("%s: agent received %d requests for %d page requests", path, n, polls+1)
		}
	}
}

func assertEmptyState(t *testing.T, step string, got accessLogBody, state string, serverID int64) {
	t.Helper()
	if got.State != state || len(got.Rows) != 0 || got.ServerID != serverID {
		t.Fatalf("%s: state %q, %d rows, server %d; want %q, none, %d", step, got.State, len(got.Rows), got.ServerID, state, serverID)
	}
}

func TestAccessLogsOfOfflineEdgeShowNothingStale(t *testing.T) {
	f := newAccessLogsFixture(t)
	a := f.connectAgent(t, f.edgeID, true, f.edgeLog)
	routes := []string{
		serverLogsPath(f.edgeID),
		hostLogsPath("proxy-hosts", f.hosts[f.edgeID].proxy),
		hostLogsPath("redirection-hosts", f.hosts[f.edgeID].redirection),
		hostLogsPath("dead-hosts", f.hosts[f.edgeID].dead),
	}
	newer := map[string]string{}
	for _, path := range routes {
		got := f.get(t, path, nil)
		if got.State != services.AccessLogStateOK || len(got.Rows) == 0 {
			t.Fatalf("%s online: state %q with %d rows", path, got.State, len(got.Rows))
		}
		newer[path] = got.Newer
	}
	a.conn.Close()
	waitFor(t, "edge offline", func() bool { return !f.hub.IsOnline(f.edgeID) })
	f.writeLines(t, 10, 12)
	for _, path := range routes {
		assertEmptyState(t, path+" newest", f.get(t, path, nil), services.AccessLogStateOffline, f.edgeID)
		assertEmptyState(t, path+" tail", f.get(t, path, url.Values{"after": {newer[path]}}), services.AccessLogStateOffline, f.edgeID)
	}
}

func TestAccessLogsOfAgentTooOld(t *testing.T) {
	f := newAccessLogsFixture(t)
	a := f.connectAgent(t, f.edgeID, false, f.edgeLog)
	for _, path := range []string{serverLogsPath(f.edgeID), hostLogsPath("proxy-hosts", f.hosts[f.edgeID].proxy)} {
		assertEmptyState(t, path, f.get(t, path, nil), services.AccessLogStateAgentTooOld, f.edgeID)
	}
	if n := a.requests(); n != 0 {
		t.Fatalf("an agent without the capability was asked %d times", n)
	}
}

func TestAccessLogsReportMasking(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	if _, err := f.db.Exec(`UPDATE servers SET access_log_mask_ip = 1 WHERE id = ?`, f.edgeID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE proxy_hosts SET access_log_enabled = 0 WHERE server_id = 1`); err != nil {
		t.Fatal(err)
	}
	for server, mask := range map[int64]bool{1: false, f.edgeID: true} {
		for _, path := range []string{serverLogsPath(server), hostLogsPath("proxy-hosts", f.hosts[server].proxy)} {
			got := f.get(t, path, limitQuery(1))
			if got.State != services.AccessLogStateOK || got.MaskClientIP != mask || len(got.Rows) != 1 {
				t.Fatalf("%s: state %q mask %v rows %d; want ok, mask %v, one row", path, got.State, got.MaskClientIP, len(got.Rows), mask)
			}
		}
	}
	got := f.get(t, hostLogsPath("proxy-hosts", f.hosts[1].proxy), nil)
	if got.LoggingEnabled == nil || *got.LoggingEnabled || len(got.Rows) == 0 {
		t.Fatalf("host with logging off: logging_enabled %v, %d rows; want false with earlier rows", got.LoggingEnabled, len(got.Rows))
	}
}
