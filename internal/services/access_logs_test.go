package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

// accessLogFixture is a controller with a real hub; each edge is a fake agent
// dialing it over WebSocket.
type accessLogFixture struct {
	svc      *AccessLogService
	hub      *agent.Hub
	url      string
	statuses chan int64
}

// logAgent answers access-log requests with answer, each on its own
// goroutine so an answer that blocks holds only its own request.
type logAgent struct {
	conn     *websocket.Conn
	mu       sync.Mutex
	requests chan agent.Message
	others   chan agent.Message
}

type answerFunc func(agent.Message, accesslog.Request) agent.AccessLogPagePayload

func newAccessLogFixture(t *testing.T) *accessLogFixture {
	t.Helper()
	f := &accessLogFixture{statuses: make(chan int64, 16)}
	f.hub = agent.NewHub(func(id int64, _ agent.StatusPayload) {
		select {
		case f.statuses <- id:
		default:
		}
	}, nil)
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("server"), 10, 64)
		if err != nil {
			http.Error(w, "bad server", http.StatusBadRequest)
			return
		}
		f.hub.ServeWS(id, w, r, nil)
	}))
	t.Cleanup(ws.Close)
	f.url = "ws" + strings.TrimPrefix(ws.URL, "http")
	db := testDB(t)
	f.svc = NewAccessLogService(db, f.hub, t.TempDir())
	f.svc.Timeout = 2 * time.Second
	return f
}

func (f *accessLogFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.svc.db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *accessLogFixture) addProxyHost(t *testing.T, serverID int64, domains string) {
	t.Helper()
	f.exec(t, `INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, access_log_enabled) VALUES (?, ?, '10.0.0.9', 8080, 1)`, serverID, domains)
}

// connect dials an agent for serverID; capable agents list the access-log
// capability in their status.
func (f *accessLogFixture) connect(t *testing.T, serverID int64, capable bool, answer answerFunc) *logAgent {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(f.url+"?server="+strconv.FormatInt(serverID, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	a := &logAgent{conn: conn, requests: make(chan agent.Message, 16), others: make(chan agent.Message, 16)}
	go a.serve(answer)
	waitUntil(t, "agent online", func() bool { return f.hub.IsOnline(serverID) })
	status := agent.StatusPayload{ServerID: serverID}
	if capable {
		status.Capabilities = []string{agent.CapabilityAccessLog}
	}
	a.write(t, agent.KindStatus, status)
	if capable {
		waitUntil(t, "access-log capability", func() bool { return f.hub.HasCapability(serverID, agent.CapabilityAccessLog) })
		return a
	}
	select {
	case <-f.statuses:
	case <-time.After(3 * time.Second):
		t.Fatal("status not received")
	}
	return a
}

func (a *logAgent) serve(answer answerFunc) {
	for {
		var msg agent.Message
		if err := a.conn.ReadJSON(&msg); err != nil {
			return
		}
		if msg.Kind != agent.KindAccessLogRequest {
			a.others <- msg
			continue
		}
		a.requests <- msg
		go func() {
			var req accesslog.Request
			payload := agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
			if json.Unmarshal(msg.Payload, &req) == nil {
				payload = answer(msg, req)
			}
			payload.CommandID = msg.ID
			a.write(nil, agent.KindAccessLogPage, payload)
		}()
	}
}

func (a *logAgent) write(t *testing.T, kind string, payload any) {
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

func (a *logAgent) nextRequest(t *testing.T) accesslog.Request {
	t.Helper()
	select {
	case msg := <-a.requests:
		var req accesslog.Request
		if err := json.Unmarshal(msg.Payload, &req); err != nil {
			t.Fatal(err)
		}
		return req
	case <-time.After(3 * time.Second):
		t.Fatal("agent received no access-log request")
		return accesslog.Request{}
	}
}

func (a *logAgent) assertNoRequest(t *testing.T) {
	t.Helper()
	select {
	case msg := <-a.requests:
		t.Fatalf("agent was sent %s", msg.Payload)
	case <-time.After(200 * time.Millisecond):
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func emptyAnswer(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
	return agent.AccessLogPagePayload{Newer: "newer"}
}

// holdingAnswer blocks each request until release yields or is closed.
func holdingAnswer(t *testing.T) (answerFunc, chan struct{}) {
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	return func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		<-release
		return agent.AccessLogPagePayload{Newer: "newer"}
	}, release
}

func TestAccessLogPageForUnknownServer(t *testing.T) {
	f := newAccessLogFixture(t)
	if _, err := f.svc.Page(context.Background(), 999, accesslog.Request{}); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("err = %v, want ErrServerNotFound", err)
	}
}

func TestAccessLogPageForOfflineEdgeAnswersAtOnce(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "offline")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	f.svc.Timeout = 5 * time.Second
	start := time.Now()
	_, err := f.svc.Page(context.Background(), edge, accesslog.Request{})
	if !errors.Is(err, accesslog.ErrServerOffline) {
		t.Fatalf("err = %v, want ErrServerOffline", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("offline answer took %v", elapsed)
	}
}

func TestAccessLogPageForAgentWithoutCapabilityIsTooOld(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	old := f.connect(t, edge, false, emptyAnswer)
	if _, err := f.svc.Page(context.Background(), edge, accesslog.Request{}); !errors.Is(err, accesslog.ErrAgentTooOld) {
		t.Fatalf("err = %v, want ErrAgentTooOld", err)
	}
	old.assertNoRequest(t)
}

func TestAccessLogPageResolvesHostsAndTheServerAgeLimit(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	other := insertServer(t, f.svc.db, "other", "online")
	f.exec(t, `UPDATE servers SET access_log_max_days = 3 WHERE id = ?`, edge)
	f.addProxyHost(t, edge, `["a.edge.test","*.wild.edge.test"]`)
	f.exec(t, `INSERT INTO redirection_hosts (server_id, domain_names, forward_domain_name) VALUES (?, '["r.edge.test"]', 'new.example.test')`, edge)
	f.exec(t, `INSERT INTO dead_hosts (server_id, domain_names) VALUES (?, '["d.edge.test"]')`, edge)
	f.addProxyHost(t, other, `["other.test"]`)
	f.addProxyHost(t, 1, `["local.test"]`)
	a := f.connect(t, edge, true, emptyAnswer)
	ctx := context.Background()

	if _, err := f.svc.Page(ctx, edge, accesslog.Request{MaxAgeDays: 30}); err != nil {
		t.Fatalf("Page: %v", err)
	}
	sent := a.nextRequest(t)
	slices.Sort(sent.Hosts)
	want := []string{"*.wild.edge.test", "a.edge.test", "d.edge.test", "r.edge.test"}
	if !slices.Equal(sent.Hosts, want) || sent.MaxAgeDays != 3 {
		t.Fatalf("sent hosts %v, max age %d; want %v and the server's 3 days", sent.Hosts, sent.MaxAgeDays, want)
	}

	if _, err := f.svc.Page(ctx, edge, accesslog.Request{Hosts: []string{"r.edge.test"}, Limit: 50}); err != nil {
		t.Fatalf("Page(one host): %v", err)
	}
	sent = a.nextRequest(t)
	if !slices.Equal(sent.Hosts, []string{"r.edge.test"}) || sent.Limit != 50 || sent.MaxAgeDays != 3 {
		t.Fatalf("sent %+v, want r.edge.test, limit 50, 3 days", sent)
	}

	for _, hosts := range [][]string{{"other.test"}, {"a.edge.test", "local.test"}, {"unknown.test"}} {
		if _, err := f.svc.Page(ctx, edge, accesslog.Request{Hosts: hosts}); !errors.Is(err, ErrHostNotOnServer) {
			t.Fatalf("hosts %v: err = %v, want ErrHostNotOnServer", hosts, err)
		}
	}
	a.assertNoRequest(t)
}

func wireRows() []accesslog.Row {
	base := accesslog.Row{
		Time: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), Host: "a.edge.test", Method: "GET",
		Path: "/ok", Status: 200, DurationMS: 0.4, Bytes: 9, ClientIP: "203.0.113.10",
	}
	with := func(mutate func(*accesslog.Row)) accesslog.Row {
		r := base
		mutate(&r)
		return r
	}
	return []accesslog.Row{
		base,
		with(func(r *accesslog.Row) { r.Host, r.Path = "x.wild.edge.test", "/x-wild" }),
		with(func(r *accesslog.Row) { r.Host, r.Path = "a.b.wild.edge.test", "/two-labels" }),
		with(func(r *accesslog.Row) { r.Host, r.Path = "other.test", "/other-server" }),
		with(func(r *accesslog.Row) { r.Method, r.Path = "get", "/bad-method" }),
		with(func(r *accesslog.Row) { r.Time, r.Path = time.Time{}, "/zero-time" }),
		with(func(r *accesslog.Row) { r.ClientIP, r.Path = "not-an-ip", "/bad-client" }),
		with(func(r *accesslog.Row) { r.Path = "/reset/Zx8Kq2Lm9Pn4Rt7Vw1Ys5Ab3" }),
	}
}

func rowPaths(rows []accesslog.Row) []string {
	var paths []string
	for _, row := range rows {
		paths = append(paths, row.Path)
	}
	return paths
}

func TestAccessLogPageKeepsOnlyValidRowsForRequestedHosts(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	other := insertServer(t, f.svc.db, "other", "online")
	f.addProxyHost(t, edge, `["a.edge.test","*.wild.edge.test"]`)
	f.addProxyHost(t, other, `["other.test"]`)
	f.connect(t, edge, true, func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		return agent.AccessLogPagePayload{Rows: wireRows(), Older: "older-cursor", Newer: "newer-cursor"}
	})
	ctx := context.Background()

	page, err := f.svc.Page(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if got, want := rowPaths(page.Rows), []string{"/ok", "/x-wild", "/reset/[redacted]"}; !slices.Equal(got, want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	if page.Older != "older-cursor" || page.Newer != "newer-cursor" {
		t.Fatalf("cursors %q/%q not passed through", page.Older, page.Newer)
	}

	page, err = f.svc.Page(ctx, edge, accesslog.Request{Hosts: []string{"a.edge.test"}})
	if err != nil {
		t.Fatalf("Page(a.edge.test): %v", err)
	}
	if got, want := rowPaths(page.Rows), []string{"/ok", "/reset/[redacted]"}; !slices.Equal(got, want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
}

func TestAccessLogPageMapsAgentErrors(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	codes := make(chan string, 1)
	f.connect(t, edge, true, func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		return agent.AccessLogPagePayload{Error: <-codes, Rows: wireRows()[:1]}
	})
	for code, want := range map[string]error{
		agent.AccessLogErrBusy:          accesslog.ErrBusy,
		agent.AccessLogErrInvalidCursor: accesslog.ErrInvalidCursor,
		agent.AccessLogErrInvalidQuery:  accesslog.ErrInvalidQuery,
		agent.AccessLogErrRead:          accesslog.ErrUnavailable,
		"something new":                 accesslog.ErrUnavailable,
	} {
		codes <- code
		page, err := f.svc.Page(context.Background(), edge, accesslog.Request{})
		if !errors.Is(err, want) || len(page.Rows) != 0 {
			t.Fatalf("agent error %q: page %+v, err = %v, want %v", code, page, err, want)
		}
	}
}

func TestAccessLogPageFromSilentAgentIsUnavailable(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	hold, _ := holdingAnswer(t)
	f.connect(t, edge, true, hold)
	f.svc.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, err := f.svc.Page(context.Background(), edge, accesslog.Request{})
	if !errors.Is(err, accesslog.ErrUnavailable) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("silent agent held the request for %v", elapsed)
	}
}

// holdMaxOutstanding starts MaxOutstanding requests to serverID that the
// agent holds; results receives each one's error once released.
func holdMaxOutstanding(t *testing.T, f *accessLogFixture, serverID int64, a *logAgent) chan error {
	t.Helper()
	results := make(chan error, accesslog.MaxOutstanding+1)
	for i := 0; i < accesslog.MaxOutstanding; i++ {
		go func() {
			_, err := f.svc.Page(context.Background(), serverID, accesslog.Request{})
			results <- err
		}()
		a.nextRequest(t)
	}
	return results
}

func TestAccessLogRequestsPerServerAreBounded(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	second := insertServer(t, f.svc.db, "second", "online")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	f.addProxyHost(t, second, `["b.edge.test"]`)
	f.svc.Timeout = 10 * time.Second
	hold, release := holdingAnswer(t)
	held := f.connect(t, edge, true, hold)
	f.connect(t, second, true, emptyAnswer)
	results := holdMaxOutstanding(t, f, edge, held)

	start := time.Now()
	if _, err := f.svc.Page(context.Background(), edge, accesslog.Request{}); !errors.Is(err, accesslog.ErrBusy) {
		t.Fatalf("request over the limit: err = %v, want ErrBusy", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("busy answer took %v", elapsed)
	}
	held.assertNoRequest(t)
	if _, err := f.svc.Page(context.Background(), second, accesslog.Request{}); err != nil {
		t.Fatalf("another server was refused: %v", err)
	}

	release <- struct{}{}
	select {
	case err := <-results:
		if err != nil {
			t.Fatalf("released request: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("released request did not finish")
	}
	go func() {
		_, err := f.svc.Page(context.Background(), edge, accesslog.Request{})
		results <- err
	}()
	held.nextRequest(t)
}

func TestConfigurationReachesEdgeWhileLogRequestsAreOutstanding(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.addProxyHost(t, edge, `["a.edge.test"]`)
	f.svc.Timeout = 10 * time.Second
	hold, _ := holdingAnswer(t)
	a := f.connect(t, edge, true, hold)
	holdMaxOutstanding(t, f, edge, a)

	config, err := agent.NewMessage(agent.KindConfigFullSync, agent.ConfigFullSyncPayload{Config: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	config.ID = "config-1"
	if !f.hub.Send(edge, config) {
		t.Fatal("configuration send refused while log requests are outstanding")
	}
	select {
	case msg := <-a.others:
		if msg.Kind != agent.KindConfigFullSync || msg.ID != "config-1" {
			t.Fatalf("agent received %s %q", msg.Kind, msg.ID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("configuration did not reach the agent")
	}
}
