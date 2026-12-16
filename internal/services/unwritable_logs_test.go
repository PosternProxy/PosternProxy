package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// logsOffCases pairs reported logs with the sentence the specification fixes.
var logsOffCases = []struct {
	off  []string
	want string
}{
	{[]string{"security"}, logsOffText("security log")},
	{[]string{"access"}, logsOffText("access log")},
	{[]string{"waf"}, logsOffText("WAF log")},
	{[]string{"access", "security"}, "Configuration applied, but this server cannot write its security and access logs, so new entries are not recorded. Check that Caddy can write to the log folder, then retry sync."},
	{[]string{"security", "waf"}, logsOffText("security and WAF logs")},
	{[]string{"access", "waf"}, logsOffText("access and WAF logs")},
	{[]string{"access", "security", "waf"}, logsOffText("security, access and WAF logs")},
}

func logsOffText(logs string) string {
	return "Configuration applied, but this server cannot write its " + logs +
		", so new entries are not recorded. Check that Caddy can write to the log folder, then retry sync."
}

// logRefusingCaddy is a Caddy admin API that cannot open the named logs.
type logRefusingCaddy struct {
	mu         sync.Mutex
	unwritable []string
	refusal    string
	loads      [][]byte
}

func (c *logRefusingCaddy) set(unwritable []string, refusal string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unwritable, c.refusal, c.loads = unwritable, refusal, nil
}

func (c *logRefusingCaddy) loaded() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.loads)
}

func (c *logRefusingCaddy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/load" {
		return
	}
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loads = append(c.loads, body)
	refusal := c.refusal
	var cfg generatedLogging
	if err := json.Unmarshal(body, &cfg); err != nil {
		refusal = "invalid JSON"
	}
	for _, name := range c.unwritable {
		if sink, present := cfg.Logging.Logs[name]; present && refusal == "" {
			refusal = "loading config: loading new config: setting up custom log '" + name +
				`': opening log writer using &logging.FileWriter{Filename:"` + sinkFilename(sink) + `"}: mkdir /private/log-folder: permission denied`
		}
	}
	if refusal != "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": refusal})
	}
}

// newLocalLogsFixture is the controller's own server with one host that uses
// the security, access and WAF logs.
func newLocalLogsFixture(t *testing.T) (*CaddySyncService, *logRefusingCaddy, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(seclog.EnvLog, filepath.Join(dir, seclog.LogFileName))
	t.Setenv(waf.EnvLog, filepath.Join(dir, waf.LogFileName))
	t.Setenv(accesslog.EnvLog, filepath.Join(dir, filepath.Base(accesslog.RemoteLogPath)))
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO access_lists(id,name) VALUES(1,'office');
		INSERT INTO access_list_clients(access_list_id,address,directive) VALUES(1,'192.0.2.0/24','deny')`); err != nil {
		t.Fatal(err)
	}
	input := baseProxyHostInput()
	listID := int64(1)
	input.AccessListID = &listID
	input.AccessLogEnabled = true
	input.WAFEnabled, input.WAFMode = true, models.WAFModeBlocking
	if _, err := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil).Create(context.Background(), nil, input, "test"); err != nil {
		t.Fatal(err)
	}
	stub := &logRefusingCaddy{}
	admin := httptest.NewServer(stub)
	t.Cleanup(admin.Close)
	svc := NewCaddySyncService(db, caddy.NewClient(admin.URL), nil, "test")
	svc.ConfigureCertificates(certstore.Store{Root: t.TempDir(), Key: [32]byte{7}}, t.TempDir())
	svc.ConfigureDataDir(dir)
	return svc, stub, db
}

// assertApplied checks the state is applied at its desired revision, carries
// exactly want and reveals nothing of Caddy's answer.
func assertApplied(t *testing.T, s *CaddySyncService, id int64, want string) {
	t.Helper()
	state, err := s.State(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "applied" || state.DesiredRevision < 1 || state.AppliedRevision != state.DesiredRevision {
		t.Fatalf("state = %+v, want applied at the desired revision", state)
	}
	if state.Error != want {
		t.Fatalf("state sentence\n got %q\nwant %q", state.Error, want)
	}
	for _, leak := range []string{"/", `\`, "permission denied", "opening log writer", "custom log"} {
		if strings.Contains(state.Error, leak) {
			t.Fatalf("state sentence contains %q: %s", leak, state.Error)
		}
	}
}

func TestLocalServerAppliesWithoutUnwritableLogs(t *testing.T) {
	s, stub, _ := newLocalLogsFixture(t)
	ctx := context.Background()
	for _, tc := range logsOffCases {
		t.Run(strings.Join(tc.off, "-"), func(t *testing.T) {
			stub.set(tc.off, "")
			if err := s.SyncServer(ctx, 1); err != nil {
				t.Fatalf("synchronization failed: %v", err)
			}
			assertApplied(t, s, 1, tc.want)
			loads := stub.loaded()
			if len(loads) != len(tc.off)+1 {
				t.Fatalf("Caddy was asked to load %d times, want %d", len(loads), len(tc.off)+1)
			}
			var running generatedLogging
			if err := json.Unmarshal(loads[len(loads)-1], &running); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"security", "access", "waf"} {
				if _, present := running.Logging.Logs[name]; present == slices.Contains(tc.off, name) {
					t.Fatalf("running configuration has log %s = %v with %v unwritable", name, present, tc.off)
				}
			}

			stub.set(nil, "")
			if err := s.SyncServer(ctx, 1); err != nil {
				t.Fatal(err)
			}
			assertApplied(t, s, 1, "")
			if n := len(stub.loaded()); n != 1 {
				t.Fatalf("accepted configuration was loaded %d times, want 1", n)
			}
		})
	}
}

func TestPeriodicSynchronizationRestoresLocalLogs(t *testing.T) {
	s, stub, db := newLocalLogsFixture(t)
	ctx := context.Background()
	stub.set([]string{"security", "access", "waf"}, "")
	if err := s.SyncServer(ctx, 1); err != nil {
		t.Fatalf("synchronization failed: %v", err)
	}
	stub.set(nil, "")
	s.reconcile(ctx)
	assertApplied(t, s, 1, logsOffText("security, access and WAF logs"))
	if n := len(stub.loaded()); n != 0 {
		t.Fatalf("configuration was loaded %d times within the minute", n)
	}
	if _, err := db.Exec(`UPDATE server_config_state SET updated_at=datetime('now','-61 seconds') WHERE server_id=1`); err != nil {
		t.Fatal(err)
	}
	s.reconcile(ctx)
	assertApplied(t, s, 1, "")
}

func TestLocalServerStillFailsOnOtherRefusals(t *testing.T) {
	s, stub, _ := newLocalLogsFixture(t)
	ctx := context.Background()
	for name, refusal := range map[string]string{
		"unrelated":   "loading config: loading new config: loading http app module: unknown module: http.handlers.example",
		"log encoder": "loading config: loading new config: setting up custom log 'security': loading log encoder module: unknown module",
	} {
		t.Run(name, func(t *testing.T) {
			stub.set(nil, refusal)
			var apply *ConfigApplyError
			if err := s.SyncServer(ctx, 1); !errors.As(err, &apply) {
				t.Fatalf("err = %v, want a configuration apply error", err)
			}
			state, err := s.State(ctx, 1)
			if err != nil {
				t.Fatal(err)
			}
			if state.Status != "failed" || state.AppliedRevision != 0 ||
				state.Error != "Configuration application failed; retry or check server connectivity." {
				t.Fatalf("state = %+v, want the existing failure", state)
			}
			if n := len(stub.loaded()); n != 1 {
				t.Fatalf("Caddy was asked to load %d times, want 1", n)
			}
		})
	}
}

// edgeLogsFixture answers configuration commands for server 2 as its agent.
type edgeLogsFixture struct {
	sync     *CaddySyncService
	revision int64
}

func newEdgeLogsFixture(t *testing.T) *edgeLogsFixture {
	t.Helper()
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO servers (id,name,hostname) VALUES (2,'edge','edge.example.com');
		UPDATE server_config_state SET desired_revision=4 WHERE server_id=2`); err != nil {
		t.Fatal(err)
	}
	return &edgeLogsFixture{sync: NewCaddySyncService(db, nil, nil, ""), revision: 4}
}

// answer delivers an agent's result for a new attempt at the desired revision.
// fields are the JSON members the agent adds to the result.
func (f *edgeLogsFixture) answer(t *testing.T, fields map[string]any) {
	t.Helper()
	message := map[string]any{"command_id": "command", "revision": f.revision, "command_kind": agent.KindConfigFullSync}
	for name, value := range fields {
		message[name] = value
	}
	body, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	var result agent.CommandResultPayload
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	f.sync.pending[2] = configAttempt{ID: "command", Revision: f.revision, Deadline: time.Now().Add(time.Minute)}
	f.sync.commandResult(2, result)
}

func TestEdgeStateNamesTheLogsThatAreOff(t *testing.T) {
	f := newEdgeLogsFixture(t)
	for _, tc := range logsOffCases {
		t.Run(strings.Join(tc.off, "-"), func(t *testing.T) {
			f.answer(t, map[string]any{"success": true, "logs_off": tc.off})
			assertApplied(t, f.sync, 2, tc.want)
			// An agent that reports nothing, such as an older one, has every log on.
			f.answer(t, map[string]any{"success": true})
			assertApplied(t, f.sync, 2, "")
		})
	}
}

func TestEdgeLogNamesAreAcceptedOnlyFromTheKnownLogs(t *testing.T) {
	f := newEdgeLogsFixture(t)
	for name, tc := range map[string]struct {
		off  []string
		want string
	}{
		"unknown alone":         {[]string{"audit"}, ""},
		"several unknown":       {[]string{"", "default", "Security", "security ", "/var/log/posternproxy-waf/security.log"}, ""},
		"duplicates":            {[]string{"security", "security", "security"}, logsOffText("security log")},
		"unknown and duplicate": {[]string{"waf", "<b>audit</b>", "security", "waf", "/etc/passwd"}, logsOffText("security and WAF logs")},
		"any order":             {[]string{"waf", "access", "security"}, logsOffText("security, access and WAF logs")},
	} {
		t.Run(name, func(t *testing.T) {
			f.answer(t, map[string]any{"success": true, "logs_off": tc.off})
			assertApplied(t, f.sync, 2, tc.want)
		})
	}
}

func TestEdgeFailureKeepsTheExistingSentence(t *testing.T) {
	f := newEdgeLogsFixture(t)
	for _, off := range [][]string{nil, {"security"}} {
		f.answer(t, map[string]any{"success": false, "logs_off": off,
			"error": `caddy POST /load: status 400: {"error":"loading config: /private/path: unknown module"}`})
		state, err := f.sync.State(context.Background(), 2)
		if err != nil {
			t.Fatal(err)
		}
		if state.Status != "failed" || state.AppliedRevision != 0 ||
			state.Error != "Agent rejected configuration. Check the server and retry synchronization." {
			t.Fatalf("state with logs off %v = %+v, want the existing failure", off, state)
		}
	}
}
