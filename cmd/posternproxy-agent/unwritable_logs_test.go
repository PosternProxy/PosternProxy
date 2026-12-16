package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

func edgeLogsConfig() json.RawMessage {
	sink := func(include, path string) string {
		return fmt.Sprintf(`{"include":[%q],"writer":{"output":"file","filename":%q}}`, include, path)
	}
	return json.RawMessage(`{"apps":{"http":{"servers":{}}},"logging":{"logs":{` +
		`"default":{"exclude":["http.handlers.waf",` + fmt.Sprintf("%q", accesslog.LoggerName) + `]},` +
		`"access":` + sink(accesslog.LoggerName, accesslog.RemoteLogPath) + `,` +
		`"security":` + sink("http.log.error", seclog.RemoteLogPath) + `,` +
		`"waf":` + sink("http.handlers.waf", waf.RemoteLogPath) + `}}}`)
}

func sinkNames(t *testing.T, config []byte) []string {
	t.Helper()
	var cfg struct {
		Logging struct {
			Logs map[string]json.RawMessage `json:"logs"`
		} `json:"logging"`
	}
	if err := json.Unmarshal(config, &cfg); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(cfg.Logging.Logs))
	for name := range cfg.Logging.Logs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// agentSession sends commands to an agent over its WebSocket and returns the
// payload of each command result.
type agentSession struct {
	client  *agentClient
	conn    *websocket.Conn
	results chan json.RawMessage
}

func newAgentSession(t *testing.T, caddyAPI string) *agentSession {
	t.Helper()
	for _, name := range []string{"POSTERNPROXY_CERT_RUNTIME_DIR", "POSTERNPROXY_CERT_DIR", "POSTERNPROXY_MANAGED_KEY_DIR"} {
		t.Setenv(name, t.TempDir())
	}
	for _, name := range []string{waf.EnvLog, seclog.EnvLog, accesslog.EnvLog} {
		t.Setenv(name, "")
	}
	results := make(chan json.RawMessage, 4)
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var msg agent.Message
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Kind == agent.KindCommandResult {
				results <- msg.Payload
			}
		}
	}))
	t.Cleanup(controller.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(controller.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &agentSession{client: &agentClient{caddyAPI: caddyAPI}, conn: conn, results: results}
}

func (s *agentSession) sync(t *testing.T, id string, revision int64) (agent.CommandResultPayload, json.RawMessage) {
	t.Helper()
	msg, err := agent.NewMessage(agent.KindConfigFullSync, agent.ConfigFullSyncPayload{Config: edgeLogsConfig()})
	if err != nil {
		t.Fatal(err)
	}
	msg.ID, msg.Revision = id, revision
	s.client.handleMessage(s.conn, msg)
	select {
	case raw := <-s.results:
		var result agent.CommandResultPayload
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		if result.CommandID != id || result.Revision != revision || result.CommandKind != agent.KindConfigFullSync {
			t.Fatalf("result answers another command: %+v", result)
		}
		return result, raw
	case <-time.After(3 * time.Second):
		t.Fatal("no command result")
		return agent.CommandResultPayload{}, nil
	}
}

func TestAgentReportsLogsItCouldNotWrite(t *testing.T) {
	var directoryMissing atomic.Bool
	directoryMissing.Store(true)
	loads := make(chan []byte, 16)
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			return
		}
		body, _ := io.ReadAll(r.Body)
		select {
		case loads <- body:
		default:
		}
		if directoryMissing.Load() && strings.Contains(string(body), seclog.RemoteLogPath) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "loading config: loading new config: setting up custom log 'security': " +
				`opening log writer using &logging.FileWriter{Filename:"` + seclog.RemoteLogPath + `"}: mkdir /var/log/posternproxy-waf: permission denied`})
		}
	}))
	defer caddy.Close()
	session := newAgentSession(t, caddy.URL)

	result, raw := session.sync(t, "first", 17)
	if !result.Success || result.Error != "" || !slices.Equal(result.LogsOff, []string{"security"}) {
		t.Fatalf("result = %+v, want success with the security log off", result)
	}
	if strings.Contains(string(raw), "/var/log") || strings.Contains(string(raw), "opening log writer") {
		t.Fatalf("result carries Caddy's text: %s", raw)
	}
	if len(loads) != 2 {
		t.Fatalf("Caddy was asked to load %d times, want 2", len(loads))
	}
	if got := sinkNames(t, <-loads); !slices.Equal(got, []string{"access", "default", "security", "waf"}) {
		t.Fatalf("first load has logs %v", got)
	}
	if got := sinkNames(t, <-loads); !slices.Equal(got, []string{"access", "default", "waf"}) {
		t.Fatalf("second load has logs %v, want only security removed", got)
	}

	directoryMissing.Store(false)
	result, raw = session.sync(t, "second", 18)
	if !result.Success || len(result.LogsOff) != 0 || strings.Contains(string(raw), "logs_off") {
		t.Fatalf("result = %s, want success and no logs_off", raw)
	}
	if len(loads) != 1 {
		t.Fatalf("accepted configuration was loaded %d times, want 1", len(loads))
	}
	if got := sinkNames(t, <-loads); !slices.Contains(got, "security") {
		t.Fatalf("the next sync does not restore the security log: %v", got)
	}
}

func TestAgentStillReportsOtherRefusalsAsFailures(t *testing.T) {
	var loads atomic.Int32
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loads.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"loading config: loading new config: setting up custom log 'security': loading log encoder module: unknown module"}`)
	}))
	defer caddy.Close()
	result, _ := newAgentSession(t, caddy.URL).sync(t, "refused", 3)
	if result.Success || result.Error == "" || len(result.LogsOff) != 0 {
		t.Fatalf("result = %+v, want a failure with no logs off", result)
	}
	if n := loads.Load(); n != 1 {
		t.Fatalf("Caddy was asked to load %d times, want 1", n)
	}
}
