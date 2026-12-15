package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
)

// agentServer serves the hub over WebSocket; the dialing test names its
// authenticated server id in the query string.
func agentServer(t *testing.T, hub *Hub) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("server"), 10, 64)
		if err != nil {
			http.Error(w, "bad server", http.StatusBadRequest)
			return
		}
		hub.ServeWS(id, w, r, nil)
	}))
	t.Cleanup(server.Close)
	return "ws" + strings.TrimPrefix(server.URL, "http")
}

func dialAgent(t *testing.T, hub *Hub, url string, serverID int64) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(url+"?server="+strconv.FormatInt(serverID, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	waitFor(t, "agent online", func() bool { return hub.IsOnline(serverID) })
	return conn
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func sendStatus(t *testing.T, conn *websocket.Conn, serverID int64, capabilities ...string) {
	t.Helper()
	msg, err := NewMessage(KindStatus, StatusPayload{ServerID: serverID, Capabilities: capabilities})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteJSON(msg); err != nil {
		t.Fatal(err)
	}
}

func sendPage(t *testing.T, conn *websocket.Conn, payload AccessLogPagePayload) {
	t.Helper()
	msg, err := NewMessage(KindAccessLogPage, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteJSON(msg); err != nil {
		t.Fatal(err)
	}
}

func readKind(t *testing.T, conn *websocket.Conn, kind string) Message {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		var msg Message
		if err := conn.ReadJSON(&msg); err != nil {
			t.Fatalf("reading %s: %v", kind, err)
		}
		if msg.Kind == kind {
			return msg
		}
	}
}

func TestHasCapabilityFollowsTheLatestStatus(t *testing.T) {
	hub := NewHub(nil, nil)
	url := agentServer(t, hub)
	if hub.HasCapability(2, CapabilityAccessLog) {
		t.Fatal("offline server reports a capability")
	}

	conn := dialAgent(t, hub, url, 2)
	if hub.HasCapability(2, CapabilityAccessLog) {
		t.Fatal("capability reported before any status")
	}
	sendStatus(t, conn, 2, CapabilityAccessLog)
	waitFor(t, "capability from status", func() bool { return hub.HasCapability(2, CapabilityAccessLog) })
	if hub.HasCapability(2, "something_else") {
		t.Fatal("unlisted capability reported")
	}
	if hub.HasCapability(3, CapabilityAccessLog) {
		t.Fatal("capability leaked to another server")
	}

	sendStatus(t, conn, 2)
	waitFor(t, "capability withdrawn by a newer status", func() bool { return !hub.HasCapability(2, CapabilityAccessLog) })
	sendStatus(t, conn, 2, CapabilityAccessLog)
	waitFor(t, "capability listed again", func() bool { return hub.HasCapability(2, CapabilityAccessLog) })

	conn.Close()
	waitFor(t, "agent offline", func() bool { return !hub.IsOnline(2) })
	if hub.HasCapability(2, CapabilityAccessLog) {
		t.Fatal("offline server still reports a capability")
	}

	again := dialAgent(t, hub, url, 2)
	time.Sleep(100 * time.Millisecond)
	if hub.HasCapability(2, CapabilityAccessLog) {
		t.Fatal("reconnected agent kept the old connection's capability before reporting status")
	}
	sendStatus(t, again, 2, CapabilityAccessLog)
	waitFor(t, "capability after reconnect", func() bool { return hub.HasCapability(2, CapabilityAccessLog) })
}

func TestStatusClaimingAnotherServerDoesNotGrantItCapabilities(t *testing.T) {
	hub := NewHub(nil, nil)
	url := agentServer(t, hub)
	edge := dialAgent(t, hub, url, 2)
	other := dialAgent(t, hub, url, 3)
	sendStatus(t, edge, 3, CapabilityAccessLog)
	sendStatus(t, other, 3)
	sendStatus(t, edge, 2, CapabilityAccessLog)
	waitFor(t, "edge capability", func() bool { return hub.HasCapability(2, CapabilityAccessLog) })
	if hub.HasCapability(3, CapabilityAccessLog) {
		t.Fatal("a status naming server 3 in its payload changed server 3's capabilities")
	}
}

type waitResult struct {
	msg Message
	err error
}

func startAccessLogWait(hub *Hub, serverID int64, commandID string) <-chan waitResult {
	done := make(chan waitResult, 1)
	go func() {
		msg, err := NewMessage(KindAccessLogRequest, AccessLogRequestPayload{Hosts: []string{"a.example.test"}})
		if err == nil {
			msg.ID = commandID
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			msg, err = hub.SendAndWait(ctx, serverID, msg)
		}
		done <- waitResult{msg, err}
	}()
	return done
}

func decodePage(t *testing.T, res waitResult) AccessLogPagePayload {
	t.Helper()
	if res.err != nil {
		t.Fatalf("SendAndWait: %v", res.err)
	}
	if res.msg.Kind != KindAccessLogPage {
		t.Fatalf("reply kind = %q, want %q", res.msg.Kind, KindAccessLogPage)
	}
	var page AccessLogPagePayload
	if err := json.Unmarshal(res.msg.Payload, &page); err != nil {
		t.Fatal(err)
	}
	return page
}

func TestAccessLogPageReachesTheWaiterOfItsServer(t *testing.T) {
	hub := NewHub(nil, nil)
	url := agentServer(t, hub)
	conn := dialAgent(t, hub, url, 2)

	done := startAccessLogWait(hub, 2, "log-1")
	request := readKind(t, conn, KindAccessLogRequest)
	if request.ID != "log-1" {
		t.Fatalf("request id = %q, want log-1", request.ID)
	}
	var sent AccessLogRequestPayload
	if err := json.Unmarshal(request.Payload, &sent); err != nil || len(sent.Hosts) != 1 || sent.Hosts[0] != "a.example.test" {
		t.Fatalf("request payload = %+v (%v)", sent, err)
	}
	sendPage(t, conn, AccessLogPagePayload{
		CommandID: request.ID,
		Rows:      []accesslog.Row{{Host: "a.example.test", Path: "/answered"}},
		Older:     "older-cursor",
		Newer:     "newer-cursor",
	})
	page := decodePage(t, <-done)
	if page.CommandID != "log-1" || len(page.Rows) != 1 || page.Rows[0].Path != "/answered" ||
		page.Older != "older-cursor" || page.Newer != "newer-cursor" {
		t.Fatalf("page = %+v", page)
	}
}

func TestAccessLogPageFromAnotherServerIsNotDelivered(t *testing.T) {
	hub := NewHub(nil, nil)
	url := agentServer(t, hub)
	edge := dialAgent(t, hub, url, 2)
	other := dialAgent(t, hub, url, 3)

	done := startAccessLogWait(hub, 2, "shared-id")
	request := readKind(t, edge, KindAccessLogRequest)

	sendPage(t, other, AccessLogPagePayload{
		CommandID: request.ID,
		Rows:      []accesslog.Row{{Host: "a.example.test", Path: "/forged"}},
	})
	select {
	case res := <-done:
		t.Fatalf("waiter for server 2 satisfied by server 3: %+v", res)
	case <-time.After(300 * time.Millisecond):
	}

	sendPage(t, edge, AccessLogPagePayload{
		CommandID: request.ID,
		Rows:      []accesslog.Row{{Host: "a.example.test", Path: "/genuine"}},
	})
	page := decodePage(t, <-done)
	if len(page.Rows) != 1 || page.Rows[0].Path != "/genuine" {
		t.Fatalf("page = %+v, want the reply from server 2", page)
	}
}

func TestAccessLogPageForUnknownCommandIsIgnored(t *testing.T) {
	hub := NewHub(nil, nil)
	url := agentServer(t, hub)
	conn := dialAgent(t, hub, url, 2)

	sendPage(t, conn, AccessLogPagePayload{CommandID: "nobody-waits"})
	done := startAccessLogWait(hub, 2, "log-2")
	request := readKind(t, conn, KindAccessLogRequest)
	sendPage(t, conn, AccessLogPagePayload{CommandID: request.ID, Rows: []accesslog.Row{{Path: "/after"}}})
	page := decodePage(t, <-done)
	if page.CommandID != "log-2" || len(page.Rows) != 1 || page.Rows[0].Path != "/after" {
		t.Fatalf("page = %+v", page)
	}
	if !hub.IsOnline(2) {
		t.Fatal("an unsolicited page disconnected the agent")
	}
}
