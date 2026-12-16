package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

const loggedHost = "logged.example.test"

// writeAccessLog writes count requests for loggedHost to a fresh log file,
// one second apart and ending a minute ago, in the form Caddy writes them.
func writeAccessLog(t *testing.T, count int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), accesslog.LogFileName)
	start := float64(time.Now().Add(-time.Minute).Unix() - int64(count))
	var b strings.Builder
	for i := 0; i < count; i++ {
		line, err := json.Marshal(map[string]any{
			"level": "info", "ts": start + float64(i), "logger": accesslog.LoggerName, "msg": "handled request",
			"request": map[string]any{
				"client_ip": "203.0.113.10", "method": "GET", "host": loggedHost, "uri": fmt.Sprintf("/page/%d", i),
			},
			"duration": 0.0004, "size": 9, "status": 200,
		})
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func logRequest(t *testing.T, id string, req accesslog.Request) agent.Message {
	t.Helper()
	msg, err := agent.NewMessage(agent.KindAccessLogRequest, agent.AccessLogRequestPayload(req))
	if err != nil {
		t.Fatal(err)
	}
	msg.ID = id
	return msg
}

// handleNow calls Handle and fails if it does not return promptly.
func handleNow(t *testing.T, r *accessLogResponder, msg agent.Message) {
	t.Helper()
	returned := make(chan struct{})
	go func() {
		r.Handle(msg)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatalf("Handle(%s) did not return at once", msg.ID)
	}
}

func receivePage(t *testing.T, out <-chan agent.Message) agent.AccessLogPagePayload {
	t.Helper()
	select {
	case msg := <-out:
		if msg.Kind != agent.KindAccessLogPage {
			t.Fatalf("answer kind = %q, want %q", msg.Kind, agent.KindAccessLogPage)
		}
		var page agent.AccessLogPagePayload
		if err := json.Unmarshal(msg.Payload, &page); err != nil {
			t.Fatal(err)
		}
		return page
	case <-time.After(3 * time.Second):
		t.Fatal("no access-log answer")
		return agent.AccessLogPagePayload{}
	}
}

func assertNoPath(t *testing.T, page agent.AccessLogPagePayload, path string) {
	t.Helper()
	for _, leaked := range []string{path, filepath.Dir(path), filepath.ToSlash(filepath.Dir(path)), accesslog.LogFileName} {
		if strings.Contains(page.Error, leaked) {
			t.Fatalf("error %q names the log path", page.Error)
		}
	}
}

func TestAccessLogResponderAnswersWithTheSharedReader(t *testing.T) {
	path := writeAccessLog(t, 5)
	out := make(chan agent.Message, 4)
	r := newAccessLogResponder(path, out)

	req := accesslog.Request{Hosts: []string{loggedHost}, Limit: 2}
	handleNow(t, r, logRequest(t, "cmd-1", req))
	page := receivePage(t, out)
	if page.CommandID != "cmd-1" || page.Error != "" {
		t.Fatalf("answer = %+v, want command cmd-1 without error", page)
	}
	want, err := accesslog.Answer(path, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(page.Rows, want.Rows) || page.Older != want.Older || page.Newer != want.Newer {
		t.Fatalf("answer = %+v\nwant page %+v", page, want)
	}
	if len(page.Rows) != 2 || page.Rows[0].Path != "/page/4" || page.Rows[1].Path != "/page/3" {
		t.Fatalf("rows = %+v, want the two newest", page.Rows)
	}

	handleNow(t, r, logRequest(t, "cmd-2", accesslog.Request{Hosts: []string{loggedHost}, Before: page.Older, Limit: 2}))
	older := receivePage(t, out)
	if older.CommandID != "cmd-2" || len(older.Rows) != 2 || older.Rows[0].Path != "/page/2" {
		t.Fatalf("older answer = %+v", older)
	}
}

func TestAccessLogResponderRefusesBadRequestsWithoutNamingPaths(t *testing.T) {
	path := writeAccessLog(t, 3)
	out := make(chan agent.Message, 4)
	r := newAccessLogResponder(path, out)

	handleNow(t, r, logRequest(t, "bad-cursor", accesslog.Request{Hosts: []string{loggedHost}, Before: "not a cursor"}))
	page := receivePage(t, out)
	if page.CommandID != "bad-cursor" || page.Error != agent.AccessLogErrInvalidCursor || len(page.Rows) != 0 {
		t.Fatalf("invalid cursor answer = %+v", page)
	}
	assertNoPath(t, page, path)

	for _, payload := range []string{`{"hosts":"not-a-list"}`, `not json`, `{"limit":"ten"}`} {
		handleNow(t, r, agent.Message{ID: "malformed", Kind: agent.KindAccessLogRequest, Payload: json.RawMessage(payload)})
		page := receivePage(t, out)
		if page.CommandID != "malformed" || page.Error != agent.AccessLogErrInvalidQuery || len(page.Rows) != 0 {
			t.Fatalf("payload %s: answer = %+v", payload, page)
		}
		assertNoPath(t, page, path)
	}
}

func TestAccessLogResponderReportsReadFailureWithoutTheReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), accesslog.LogFileName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	out := make(chan agent.Message, 1)
	handleNow(t, newAccessLogResponder(path, out), logRequest(t, "unreadable", accesslog.Request{}))
	page := receivePage(t, out)
	if page.CommandID != "unreadable" || page.Error != agent.AccessLogErrRead || len(page.Rows) != 0 {
		t.Fatalf("read failure answer = %+v", page)
	}
	assertNoPath(t, page, path)
}

func TestAccessLogResponderBoundsConcurrentRequests(t *testing.T) {
	path := writeAccessLog(t, 3)
	out := make(chan agent.Message, accesslog.MaxOutstanding+1)
	r := newAccessLogResponder(path, out)
	entered := make(chan struct{}, accesslog.MaxOutstanding)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	r.now = func() time.Time {
		entered <- struct{}{}
		<-release
		return time.Now()
	}

	var accepted []string
	for i := 0; i < accesslog.MaxOutstanding; i++ {
		id := fmt.Sprintf("held-%d", i)
		accepted = append(accepted, id)
		handleNow(t, r, logRequest(t, id, accesslog.Request{Hosts: []string{loggedHost}}))
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("log read did not start")
		}
	}
	handleNow(t, r, logRequest(t, "over-limit", accesslog.Request{Hosts: []string{loggedHost}}))

	answers := map[string]agent.AccessLogPagePayload{}
	page := receivePage(t, out)
	answers[page.CommandID] = page
	unblock()
	for i := 0; i < accesslog.MaxOutstanding; i++ {
		page := receivePage(t, out)
		answers[page.CommandID] = page
	}
	busy, ok := answers["over-limit"]
	if !ok || busy.Error != agent.AccessLogErrBusy || len(busy.Rows) != 0 {
		t.Fatalf("request over the limit answered %+v, want busy", busy)
	}
	for _, id := range accepted {
		page, ok := answers[id]
		if !ok || page.Error != "" || len(page.Rows) != 3 {
			t.Fatalf("request %s answered %+v, want a page", id, page)
		}
	}

	handleNow(t, r, logRequest(t, "after-drain", accesslog.Request{Hosts: []string{loggedHost}}))
	if page := receivePage(t, out); page.CommandID != "after-drain" || page.Error != "" || len(page.Rows) != 3 {
		t.Fatalf("request after the others finished answered %+v", page)
	}
}

func TestAgentStatusListsAccessLogCapability(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer caddy.Close()
	statuses := make(chan agent.StatusPayload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var msg agent.Message
		if conn.ReadJSON(&msg) != nil || msg.Kind != agent.KindStatus {
			return
		}
		var status agent.StatusPayload
		if json.Unmarshal(msg.Payload, &status) == nil {
			statuses <- status
		}
	}))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	client := &agentClient{caddyAPI: caddy.URL, serverID: 4, startedAt: time.Now()}
	client.sendStatus(conn)
	select {
	case status := <-statuses:
		if !slices.Contains(status.Capabilities, agent.CapabilityAccessLog) {
			t.Fatalf("status capabilities = %v, want %q", status.Capabilities, agent.CapabilityAccessLog)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no status sent")
	}
}
