package services

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

var _ SecurityEventRecorder = (*SecurityEventService)(nil)

func TestWAFMatchesAlsoBecomeSecurityEvents(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	localHost := createHostOn(t, db, 1, `["app.example.com"]`)
	edgeHost := createHostOn(t, db, edgeID, `["edge.example.com"]`)
	events := NewSecurityEventService(db)
	matches := NewWAFEventService(db, t.TempDir())
	matches.SetSecurityEvents(events)
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	if err := matches.Record(ctx, 1, []waf.Match{
		{ObservedAt: when, Domain: "app.example.com", Path: "/search", RuleID: "942100", Action: waf.ActionLogged},
		{ObservedAt: when, Domain: "app.example.com", Path: "/search", RuleID: "not-a-rule", Action: waf.ActionLogged},
	}); err != nil {
		t.Fatal(err)
	}
	if err := matches.RecordReports(ctx, edgeID, []agent.WAFEventReport{
		{ObservedAt: when, Domain: "edge.example.com", Path: "/admin", RuleID: "949110", Action: waf.ActionDenied},
	}); err != nil {
		t.Fatal(err)
	}

	wafRows, total, err := matches.List(ctx, 0, 0, 1, 50)
	if err != nil || total != 2 || len(wafRows) != 2 {
		t.Fatalf("WAF Matches changed: total=%d rows=%+v err=%v", total, wafRows, err)
	}
	stored := listSecurityEvents(t, events, SecurityEventFilter{Category: secevent.CategoryWAF})
	if len(stored) != 2 {
		t.Fatalf("security events = %+v, want the two valid WAF matches", stored)
	}
	byServer := map[int64]SecurityEvent{}
	for _, event := range stored {
		byServer[event.ServerID] = event
	}
	for _, tc := range []struct {
		serverID int64
		hostID   int64
		outcome  string
		domain   string
		path     string
		rule     string
	}{
		{1, localHost.ID, secevent.OutcomeLogged, "app.example.com", "/search", "942100"},
		{edgeID, edgeHost.ID, secevent.OutcomeDenied, "edge.example.com", "/admin", "949110"},
	} {
		event, ok := byServer[tc.serverID]
		if !ok {
			t.Fatalf("no WAF security event for server %d: %+v", tc.serverID, stored)
		}
		if event.Outcome != tc.outcome || event.Domain != tc.domain || event.Path != tc.path {
			t.Fatalf("server %d event = %+v", tc.serverID, event)
		}
		if event.ProxyHostID == nil || *event.ProxyHostID != tc.hostID {
			t.Fatalf("server %d event host = %v, want %d", tc.serverID, event.ProxyHostID, tc.hostID)
		}
		if event.Reason != "WAF" || !strings.Contains(event.Detail, tc.rule) {
			t.Fatalf("server %d reason=%q detail=%q, want reason WAF and rule %s", tc.serverID, event.Reason, event.Detail, tc.rule)
		}
		if !event.ObservedAt.Equal(when) {
			t.Fatalf("server %d observed = %s, want %s", tc.serverID, event.ObservedAt, when)
		}
	}
}

func TestAgentConnectionEventsAreSummarizedPerMinute(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	otherID := insertServer(t, db, "Other", "online")
	events := NewSecurityEventService(db)
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Minute)
	clock := start
	recorder := NewConnectionEventRecorder(events, func() time.Time { return clock })

	recorder.Connected(ctx, edgeID)
	first := connectionEvents(t, events, edgeID)
	if len(first[secevent.OutcomeConnected]) != 1 || first[secevent.OutcomeConnected][0].Count != 1 {
		t.Fatalf("first connect = %+v, want one event recorded at once", first)
	}
	if got := first[secevent.OutcomeConnected][0]; !got.ObservedAt.Equal(start) || got.Domain != "" || got.ClientIP != "" {
		t.Fatalf("connect event = %+v", got)
	}

	for i := 1; i <= 4; i++ {
		clock = start.Add(time.Duration(i) * 10 * time.Second)
		recorder.Disconnected(ctx, edgeID)
		recorder.Connected(ctx, edgeID)
	}
	recorder.Connected(ctx, otherID)
	recorder.Flush(ctx)
	flapping := connectionEvents(t, events, edgeID)
	if len(flapping[secevent.OutcomeConnected]) != 1 || len(flapping[secevent.OutcomeDisconnected]) != 1 {
		t.Fatalf("flapping within one minute recorded %d connected and %d disconnected events, want one each",
			len(flapping[secevent.OutcomeConnected]), len(flapping[secevent.OutcomeDisconnected]))
	}
	if other := connectionEvents(t, events, otherID); len(other[secevent.OutcomeConnected]) != 1 {
		t.Fatalf("another server's connect was held back by edge flapping: %+v", other)
	}

	clock = start.Add(2 * time.Minute)
	recorder.Flush(ctx)
	recorder.Flush(ctx)
	summarized := connectionEvents(t, events, edgeID)
	for outcome, want := range map[string]int{secevent.OutcomeConnected: 5, secevent.OutcomeDisconnected: 4} {
		got := summarized[outcome]
		if len(got) != 2 || totalCount(got) != want {
			t.Fatalf("%s events = %+v, want the first event plus one summary covering %d in total", outcome, got, want)
		}
	}

	clock = start.Add(3 * time.Minute)
	recorder.Disconnected(ctx, edgeID)
	later := connectionEvents(t, events, edgeID)
	if len(later[secevent.OutcomeDisconnected]) != 3 {
		t.Fatalf("a disconnect in a new minute was not recorded at once: %+v", later[secevent.OutcomeDisconnected])
	}
}

func connectionEvents(t *testing.T, svc *SecurityEventService, serverID int64) map[string][]SecurityEvent {
	t.Helper()
	out := map[string][]SecurityEvent{}
	for _, event := range listSecurityEvents(t, svc, SecurityEventFilter{ServerID: serverID, Category: secevent.CategoryAgentConnection}) {
		out[event.Outcome] = append(out[event.Outcome], event)
	}
	return out
}

func totalCount(events []SecurityEvent) int {
	total := 0
	for _, event := range events {
		total += event.Count
	}
	return total
}

type recordedBatch struct {
	serverID int64
	events   []secevent.Event
}

type fakeSecurityRecorder struct {
	mu      sync.Mutex
	batches []recordedBatch
}

func (f *fakeSecurityRecorder) Record(_ context.Context, serverID int64, events []secevent.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, recordedBatch{serverID: serverID, events: append([]secevent.Event(nil), events...)})
	return nil
}

func (f *fakeSecurityRecorder) take() []recordedBatch {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.batches
	f.batches = nil
	return out
}

func certificateEvents(t *testing.T, batches []recordedBatch, serverID int64) []secevent.Event {
	t.Helper()
	var out []secevent.Event
	for _, batch := range batches {
		for _, event := range batch.events {
			if event.Category != secevent.CategoryCertificate {
				continue
			}
			if batch.serverID != serverID {
				t.Fatalf("certificate event attributed to server %d, want serving server %d: %+v", batch.serverID, serverID, event)
			}
			if _, ok := secevent.Sanitize(event); !ok {
				t.Fatalf("certificate event does not pass validation: %+v", event)
			}
			out = append(out, event)
		}
	}
	return out
}

func assertAttempts(t *testing.T, events []secevent.Event, outcome string, at time.Time, domains ...string) {
	t.Helper()
	if len(events) != len(domains) {
		t.Fatalf("certificate events = %+v, want one %s event for each of %v", events, outcome, domains)
	}
	seen := map[string]bool{}
	for _, event := range events {
		if event.Outcome != outcome || !event.ObservedAt.Equal(at) {
			t.Fatalf("event = %+v, want %s at %s", event, outcome, at)
		}
		if outcome == secevent.OutcomeFailed &&
			(event.Reason == "" || len(event.Reason) > secevent.MaxReasonLength || strings.ContainsAny(event.Reason, "\r\n\t")) {
			t.Fatalf("failure reason not sanitized: %q", event.Reason)
		}
		seen[event.Domain] = true
	}
	for _, domain := range domains {
		if !seen[domain] {
			t.Fatalf("no event for %s: %+v", domain, events)
		}
	}
}

// TestControllerRunCertificateAttemptsAreEvents covers remote-mode orders: an
// event per attempt, none for a poll that the backoff skips.
func TestControllerRunCertificateAttemptsAreEvents(t *testing.T) {
	cm, acmeSrv, _, now, _ := setupRemoteLocalFixture(t, models.TLSCertGroupingPerDomain)
	// The clock advances past wall time below; start it in the past so every
	// event stays within secevent.MaxClockSkew of the real clock.
	*now = now.Add(-time.Hour)
	recorder := &fakeSecurityRecorder{}
	cm.SetSecurityEvents(recorder)
	var servingID int64
	if err := cm.db.QueryRow(`SELECT id FROM servers WHERE tls_validation_mode = 'remote'`).Scan(&servingID); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["a.example.com","b.example.com"]', '10.20.30.80', 8080, 1, 1, 'proxy_events')`, servingID); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	acmeSrv.mu.Lock()
	acmeSrv.failValidation = true
	acmeSrv.mu.Unlock()

	_ = cm.ReconcileAll(ctx, false)
	assertAttempts(t, certificateEvents(t, recorder.take(), servingID), secevent.OutcomeFailed, *now, "a.example.com", "b.example.com")

	_ = cm.ReconcileAll(ctx, false)
	if polled := certificateEvents(t, recorder.take(), servingID); len(polled) != 0 {
		t.Fatalf("a poll inside the backoff recorded events: %+v", polled)
	}

	*now = now.Add(6 * time.Minute)
	_ = cm.ReconcileAll(ctx, false)
	assertAttempts(t, certificateEvents(t, recorder.take(), servingID), secevent.OutcomeFailed, *now, "a.example.com", "b.example.com")

	*now = now.Add(time.Minute)
	_ = cm.ReconcileAll(ctx, false)
	if polled := certificateEvents(t, recorder.take(), servingID); len(polled) != 0 {
		t.Fatalf("a poll inside the second backoff recorded events: %+v", polled)
	}

	acmeSrv.mu.Lock()
	acmeSrv.failValidation = false
	acmeSrv.mu.Unlock()
	*now = now.Add(16 * time.Minute)
	if err := cm.ReconcileAll(ctx, false); err != nil {
		t.Fatal(err)
	}
	assertAttempts(t, certificateEvents(t, recorder.take(), servingID), secevent.OutcomeSucceeded, *now, "a.example.com", "b.example.com")

	if err := cm.ReconcileAll(ctx, false); err != nil {
		t.Fatal(err)
	}
	if polled := certificateEvents(t, recorder.take(), servingID); len(polled) != 0 {
		t.Fatalf("a poll with valid certificates recorded events: %+v", polled)
	}
}

func securityLogRecord(t *testing.T, msg string, status int, trace, host, uri, clientIP string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"level": "debug", "ts": float64(time.Now().Add(-time.Minute).Unix()), "logger": "http.log.error", "msg": msg,
		"request": map[string]any{
			"remote_ip": "127.0.0.1", "client_ip": clientIP, "method": "GET", "host": host, "uri": uri,
			"headers": map[string][]string{"X-Forwarded-For": {clientIP}},
		},
		"status": status, "err_id": "q2w3e4r5t", "err_trace": trace,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// TestControllerSecurityLogUsesTheAgentPath reads the controller's own security
// log and stores it for server 1 through the same validation and Record path
// an agent report takes, so both servers produce identical events.
func TestControllerSecurityLogUsesTheAgentPath(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	localHost := createHostOn(t, db, 1, `["app.example.com"]`)
	edgeHost := createHostOn(t, db, edgeID, `["edge.example.com"]`)
	events := NewSecurityEventService(db)

	lines := func(host string) []string {
		return []string{
			securityLogRecord(t, "posternproxy access_list 42", 403, "caddyhttp.StaticError.ServeHTTP (staticerror.go:108)", host, "/admin?token=secret", "203.0.113.10"),
			securityLogRecord(t, "dial tcp 192.0.2.9:8080: connect: connection refused", 502, "reverseproxy.statusError (reverseproxy.go:1390)", host, "/", "203.0.113.10"),
			securityLogRecord(t, "{id=q2w3e4r5t} caddy-ratelimit.(*Handler).rateLimitExceeded (handler.go:241): HTTP 429", 429,
				"caddy-ratelimit.(*Handler).rateLimitExceeded (handler.go:241)", host, "/api", "198.51.100.20"),
		}
	}
	path := filepath.Join(t.TempDir(), seclog.LogFileName)
	content := strings.Join(lines("app.example.com"), "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := events.ConsumeLocalLog(ctx, path); err != nil {
		t.Fatal(err)
	}
	if err := events.ConsumeLocalLog(ctx, path); err != nil {
		t.Fatal(err)
	}
	if offset, err := seclog.ReadOffset(path); err != nil || offset != int64(len(content)) {
		t.Fatalf("stored offset = %d err=%v, want %d", offset, err, len(content))
	}

	var reported []secevent.Event
	for _, line := range lines("edge.example.com") {
		if event, ok := seclog.ParseLine(line, time.Now()); ok {
			reported = append(reported, event)
		}
	}
	if err := events.Record(ctx, edgeID, reported); err != nil {
		t.Fatal(err)
	}

	local := listSecurityEvents(t, events, SecurityEventFilter{ServerID: 1})
	edge := listSecurityEvents(t, events, SecurityEventFilter{ServerID: edgeID})
	if len(local) != 2 || len(edge) != 2 {
		t.Fatalf("controller events = %+v, edge events = %+v; want an access-list and a rate-limit event each, once", local, edge)
	}
	shape := func(e SecurityEvent) [6]string {
		return [6]string{e.Category, e.Outcome, e.Path, e.ClientIP, e.Reason, e.Detail}
	}
	for i := range local {
		if shape(local[i]) != shape(edge[i]) {
			t.Fatalf("controller and edge events differ:\n%+v\n%+v", local[i], edge[i])
		}
	}
	if local[0].ProxyHostID == nil || *local[0].ProxyHostID != localHost.ID || edge[0].ProxyHostID == nil || *edge[0].ProxyHostID != edgeHost.ID {
		t.Fatalf("host attribution local=%v edge=%v", local[0].ProxyHostID, edge[0].ProxyHostID)
	}
}

// TestSecuritySinkParityBetweenControllerAndEdge compares the security sink in
// the config the controller loads into its own Caddy with the one pushed to an
// edge for the same host settings. Only the file path may differ.
func TestSecuritySinkParityBetweenControllerAndEdge(t *testing.T) {
	t.Setenv(seclog.EnvLog, "")
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	hosts := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil)
	for serverID, domain := range map[int64]string{1: "local.example.com", edgeID: "edge.example.com"} {
		input := baseProxyHostInput()
		input.ServerID = serverID
		input.DomainNames = json.RawMessage(`["` + domain + `"]`)
		input.RateLimitEnabled = true
		input.RateLimitRequests = 10
		input.RateLimitWindow = "1m"
		if _, err := hosts.Create(ctx, nil, input, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}

	var loadMu sync.Mutex
	var loaded []byte
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/load" {
			loadMu.Lock()
			loaded = body
			loadMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer admin.Close()
	hub := agent.NewHub(nil, nil)
	syncSvc := NewCaddySyncService(db, caddy.NewClient(admin.URL), hub, "test")
	syncSvc.ConfigureCertificates(certstore.Store{Root: t.TempDir(), Key: [32]byte{5}}, t.TempDir())
	dataDir := t.TempDir()
	syncSvc.ConfigureDataDir(dataDir)

	pushed := make(chan json.RawMessage, 1)
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(edgeID, w, r, nil)
	}))
	defer wsServer.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(wsServer.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		for {
			var msg agent.Message
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind != agent.KindConfigFullSync {
				continue
			}
			var payload agent.ConfigFullSyncPayload
			if json.Unmarshal(msg.Payload, &payload) == nil {
				select {
				case pushed <- payload.Config:
				default:
				}
			}
			reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
				CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
			})
			_ = conn.WriteJSON(reply)
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); !hub.IsOnline(edgeID); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("edge agent did not connect")
		}
	}

	if err := syncSvc.FullSync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := syncSvc.SyncServer(ctx, edgeID); err != nil {
		t.Fatal(err)
	}
	var remoteConfig json.RawMessage
	select {
	case remoteConfig = <-pushed:
	case <-time.After(5 * time.Second):
		t.Fatal("edge config was not pushed")
	}
	loadMu.Lock()
	localConfig := append([]byte(nil), loaded...)
	loadMu.Unlock()

	localSink := securitySinkOf(t, localConfig)
	remoteSink := securitySinkOf(t, remoteConfig)
	if got := sinkFilename(localSink); got != seclog.ControllerLogPath(dataDir) {
		t.Fatalf("controller security log = %q, want %q", got, seclog.ControllerLogPath(dataDir))
	}
	if got := sinkFilename(remoteSink); got != seclog.RemoteLogPath {
		t.Fatalf("edge security log = %q, want %q", got, seclog.RemoteLogPath)
	}
	setSinkFilename(localSink, "")
	setSinkFilename(remoteSink, "")
	if !reflect.DeepEqual(localSink, remoteSink) {
		t.Fatalf("security sinks differ beyond the file path:\ncontroller %v\nedge %v", localSink, remoteSink)
	}
}

func securitySinkOf(t *testing.T, config []byte) map[string]any {
	t.Helper()
	var cfg struct {
		Logging struct {
			Logs map[string]map[string]any `json:"logs"`
		} `json:"logging"`
	}
	if err := json.Unmarshal(config, &cfg); err != nil {
		t.Fatalf("config is not JSON: %v", err)
	}
	sink, ok := cfg.Logging.Logs["security"]
	if !ok {
		t.Fatalf("config has no security sink: %s", config)
	}
	return sink
}

func sinkFilename(sink map[string]any) string {
	writer, _ := sink["writer"].(map[string]any)
	name, _ := writer["filename"].(string)
	return name
}

func setSinkFilename(sink map[string]any, name string) {
	if writer, ok := sink["writer"].(map[string]any); ok {
		writer["filename"] = name
	}
}
