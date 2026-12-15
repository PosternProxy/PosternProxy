package services

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
)

// accessLogSyncFixture captures the configuration the sync service applies to
// the controller's own Caddy and pushes to one edge agent.
type accessLogSyncFixture struct {
	sync    *CaddySyncService
	servers *ServerService
	hosts   *ProxyHostService
	dataDir string
	edgeID  int64

	mu     sync.Mutex
	loaded []byte
	pushed chan json.RawMessage
}

func newAccessLogSyncFixture(t *testing.T) *accessLogSyncFixture {
	t.Helper()
	db := testDB(t)
	res, err := db.Exec(`INSERT INTO servers(name,hostname,is_local,status) VALUES('edge','edge.example.com',0,'offline')`)
	if err != nil {
		t.Fatal(err)
	}
	f := &accessLogSyncFixture{pushed: make(chan json.RawMessage, 4), dataDir: t.TempDir()}
	if f.edgeID, err = res.LastInsertId(); err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/load" {
			f.mu.Lock()
			f.loaded = body
			f.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(admin.Close)
	hub := agent.NewHub(nil, nil)
	f.sync = NewCaddySyncService(db, caddy.NewClient(admin.URL), hub, "test")
	f.sync.ConfigureCertificates(certstore.Store{Root: t.TempDir(), Key: [32]byte{7}}, t.TempDir())
	f.sync.ConfigureDataDir(f.dataDir)
	audit := NewAuditService(db)
	f.servers = &ServerService{db: db, audit: audit}
	f.hosts = NewProxyHostService(db, nullCaddy(), audit, nil, nil)

	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(f.edgeID, w, r, nil)
	}))
	t.Cleanup(wsServer.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(wsServer.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go f.answerAgent(conn)
	for deadline := time.Now().Add(5 * time.Second); !hub.IsOnline(f.edgeID); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("edge agent did not connect")
		}
	}
	return f
}

func (f *accessLogSyncFixture) answerAgent(conn *websocket.Conn) {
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
			case f.pushed <- payload.Config:
			default:
			}
		}
		reply, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
			CommandID: msg.ID, Revision: msg.Revision, CommandKind: msg.Kind, Success: true,
		})
		_ = conn.WriteJSON(reply)
	}
}

func (f *accessLogSyncFixture) localConfig(t *testing.T) []byte {
	t.Helper()
	if err := f.sync.FullSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.loaded...)
}

func (f *accessLogSyncFixture) edgeConfig(t *testing.T) []byte {
	t.Helper()
	for drained := false; !drained; {
		select {
		case <-f.pushed:
		default:
			drained = true
		}
	}
	// A sync while the previous push is still unacknowledged is skipped, so
	// retry until a push arrives.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if err := f.sync.SyncServer(context.Background(), f.edgeID); err != nil {
			t.Fatal(err)
		}
		select {
		case config := <-f.pushed:
			return config
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("edge config was not pushed")
	return nil
}

func (f *accessLogSyncFixture) addHost(t *testing.T, serverID int64, domain string, logged bool) {
	t.Helper()
	input := baseProxyHostInput()
	input.ServerID = serverID
	input.DomainNames = json.RawMessage(`["` + domain + `"]`)
	input.AccessLogEnabled = logged
	if _, err := f.hosts.Create(context.Background(), nil, input, "test"); err != nil {
		t.Fatal(err)
	}
}

type generatedLogging struct {
	Logging struct {
		Logs map[string]map[string]any `json:"logs"`
	} `json:"logging"`
}

// accessSinkIn returns the sink including the access logger, or nil.
func accessSinkIn(t *testing.T, config []byte) map[string]any {
	t.Helper()
	var cfg generatedLogging
	if err := json.Unmarshal(config, &cfg); err != nil {
		t.Fatalf("config is not JSON: %v", err)
	}
	for _, sink := range cfg.Logging.Logs {
		include, _ := sink["include"].([]any)
		for _, name := range include {
			if name == accesslog.LoggerName {
				return sink
			}
		}
	}
	return nil
}

func writerNumber(t *testing.T, sink map[string]any, key string) int {
	t.Helper()
	writer, _ := sink["writer"].(map[string]any)
	n, ok := writer[key].(float64)
	if !ok {
		t.Fatalf("access sink writer has no %s: %v", key, writer)
	}
	return int(n)
}

// assertSinkLimits checks the sink against one server's settings: the age
// limit, the size limit across the live and rolled files, and masking.
func assertSinkLimits(t *testing.T, sink map[string]any, want models.AccessLogSettings) {
	t.Helper()
	if sink == nil {
		t.Fatalf("server %d config has no access-log sink", want.ServerID)
	}
	if days := writerNumber(t, sink, "roll_keep_days"); days != want.MaxAgeDays {
		t.Fatalf("server %d roll_keep_days = %d, want %d", want.ServerID, days, want.MaxAgeDays)
	}
	size, keep := writerNumber(t, sink, "roll_size_mb"), writerNumber(t, sink, "roll_keep")
	if size < 1 || keep < 1 || size*(keep+1) > want.MaxSizeMB {
		t.Fatalf("server %d keeps %d x %d MB, limit %d MB", want.ServerID, size, keep+1, want.MaxSizeMB)
	}
	encoder, _ := sink["encoder"].(map[string]any)
	fields, _ := encoder["fields"].(map[string]any)
	if _, masked := fields["request>client_ip"]; masked != want.MaskClientIP {
		t.Fatalf("server %d client_ip filter present = %v, want masking %v", want.ServerID, masked, want.MaskClientIP)
	}
}

func TestSyncWritesNoAccessLogUntilAHostOptsIn(t *testing.T) {
	f := newAccessLogSyncFixture(t)
	f.addHost(t, 1, "quiet.example.com", false)
	f.addHost(t, f.edgeID, "edge-quiet.example.com", false)
	for name, config := range map[string][]byte{"controller": f.localConfig(t), "edge": f.edgeConfig(t)} {
		if sink := accessSinkIn(t, config); sink != nil {
			t.Fatalf("%s config has an access-log sink with no opted-in host: %v", name, sink)
		}
		if strings.Contains(string(config), "logger_names") || strings.Contains(string(config), "http.log.access") {
			t.Fatalf("%s config mentions access logging with no opted-in host", name)
		}
	}
}

func TestSyncCarriesEachServersAccessLogSettings(t *testing.T) {
	f := newAccessLogSyncFixture(t)
	ctx := context.Background()
	f.addHost(t, 1, "logged.example.com", true)
	f.addHost(t, f.edgeID, "edge-logged.example.com", true)
	edgeSettings := models.AccessLogSettings{ServerID: f.edgeID, MaxSizeMB: 500, MaxAgeDays: 30, MaskClientIP: true}
	if err := f.servers.SetAccessLogSettings(ctx, nil, f.edgeID, edgeSettings, "test"); err != nil {
		t.Fatal(err)
	}

	local, edge := f.localConfig(t), f.edgeConfig(t)
	localSink, edgeSink := accessSinkIn(t, local), accessSinkIn(t, edge)
	assertSinkLimits(t, localSink, defaultAccessLogSettings(1))
	assertSinkLimits(t, edgeSink, edgeSettings)
	if got := sinkFilename(localSink); got != accesslog.ControllerLogPath(f.dataDir) {
		t.Fatalf("controller access log = %q, want %q", got, accesslog.ControllerLogPath(f.dataDir))
	}
	if got := sinkFilename(edgeSink); got != accesslog.RemoteLogPath {
		t.Fatalf("edge access log = %q, want %q", got, accesslog.RemoteLogPath)
	}
	if !strings.Contains(string(local), `"logged.example.com":["posternproxy"]`) || strings.Contains(string(local), "edge-logged.example.com") {
		t.Fatal("controller config does not map exactly its own opted-in host")
	}
	if !strings.Contains(string(edge), `"edge-logged.example.com":["posternproxy"]`) {
		t.Fatal("edge config does not map its opted-in host")
	}

	// The same settings on both servers give sinks that differ only in path.
	if err := f.servers.SetAccessLogSettings(ctx, nil, 1, models.AccessLogSettings{ServerID: 1, MaxSizeMB: 500, MaxAgeDays: 30, MaskClientIP: true}, "test"); err != nil {
		t.Fatal(err)
	}
	localSink = accessSinkIn(t, f.localConfig(t))
	setSinkFilename(localSink, "")
	setSinkFilename(edgeSink, "")
	localJSON, _ := json.Marshal(localSink)
	edgeJSON, _ := json.Marshal(edgeSink)
	if string(localJSON) != string(edgeJSON) {
		t.Fatalf("controller and edge access sinks differ beyond the path:\n%s\n%s", localJSON, edgeJSON)
	}
}

func TestSyncAppliesAChangedLimitOnlyToItsServer(t *testing.T) {
	f := newAccessLogSyncFixture(t)
	ctx := context.Background()
	f.addHost(t, 1, "logged.example.com", true)
	f.addHost(t, f.edgeID, "edge-logged.example.com", true)
	localBefore, edgeBefore := f.localConfig(t), f.edgeConfig(t)

	changed := models.AccessLogSettings{ServerID: f.edgeID, MaxSizeMB: 40, MaxAgeDays: 2}
	if err := f.servers.SetAccessLogSettings(ctx, nil, f.edgeID, changed, "test"); err != nil {
		t.Fatal(err)
	}
	localAfter, edgeAfter := f.localConfig(t), f.edgeConfig(t)
	if string(localAfter) != string(localBefore) {
		t.Fatal("an edge-only access-log change altered the controller's config")
	}
	assertSinkLimits(t, accessSinkIn(t, edgeAfter), changed)
	if slices.Equal(edgeAfter, edgeBefore) {
		t.Fatal("the edge config did not change with its limits")
	}
}
