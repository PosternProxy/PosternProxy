package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

type securityReportCall struct {
	serverID int64
	events   []secevent.Event
}

func recordSecurityReports(hub *Hub) func() []securityReportCall {
	var mu sync.Mutex
	var calls []securityReportCall
	hub.SetSecurityReportHandler(func(serverID int64, events []secevent.Event) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, securityReportCall{serverID: serverID, events: append([]secevent.Event(nil), events...)})
	})
	return func() []securityReportCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]securityReportCall(nil), calls...)
	}
}

func deniedEvent(path string) secevent.Event {
	return secevent.Event{
		ObservedAt: time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
		Category:   secevent.CategoryAccessList,
		Outcome:    secevent.OutcomeDenied,
		Domain:     "edge.example.com",
		Path:       path,
		ClientIP:   "203.0.113.10",
		Reason:     "Access list",
	}
}

func TestSecurityReportPayloadRoundTrips(t *testing.T) {
	msg, err := NewMessage(KindSecurityReport, SecurityReportPayload{Events: []secevent.Event{deniedEvent("/admin")}})
	if err != nil {
		t.Fatal(err)
	}
	if msg.Kind != "security_report" {
		t.Fatalf("kind = %q", msg.Kind)
	}
	var payload SecurityReportPayload
	if err := decodePayload(msg, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Events) != 1 || payload.Events[0] != deniedEvent("/admin") {
		t.Fatalf("round trip = %+v", payload.Events)
	}
}

func TestSecurityReportIsAttributedToTheConnection(t *testing.T) {
	hub := NewHub(nil, nil)
	calls := recordSecurityReports(hub)
	event, err := json.Marshal(deniedEvent("/admin"))
	if err != nil {
		t.Fatal(err)
	}
	forged := Message{
		Kind:    KindSecurityReport,
		Payload: json.RawMessage(`{"server_id":999,"serverID":999,"events":[` + string(event) + `]}`),
	}
	hub.handleAgentMessage(&AgentConn{serverID: 7}, forged)
	got := calls()
	if len(got) != 1 || got[0].serverID != 7 {
		t.Fatalf("security report calls = %+v, want one for the connection's server 7", got)
	}
	if len(got[0].events) != 1 || got[0].events[0].Path != "/admin" {
		t.Fatalf("events = %+v", got[0].events)
	}
}

func TestSecurityReportBatchIsTruncated(t *testing.T) {
	hub := NewHub(nil, nil)
	calls := recordSecurityReports(hub)
	events := make([]secevent.Event, secevent.BatchLimit+50)
	for i := range events {
		events[i] = deniedEvent("/n" + strings.Repeat("x", i%5))
	}
	msg, err := NewMessage(KindSecurityReport, SecurityReportPayload{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	hub.handleAgentMessage(&AgentConn{serverID: 3}, msg)
	got := calls()
	if len(got) != 1 || len(got[0].events) != secevent.BatchLimit {
		t.Fatalf("handler saw %d calls, first with %d events; want one call with %d", len(got), firstLen(got), secevent.BatchLimit)
	}
}

func firstLen(calls []securityReportCall) int {
	if len(calls) == 0 {
		return -1
	}
	return len(calls[0].events)
}

// TestMalformedSecurityReportKeepsTheConnection drives a real agent socket: a
// malformed report reaches no handler, and the next valid report and the
// existing WAF report are still delivered on the same connection.
func TestMalformedSecurityReportKeepsTheConnection(t *testing.T) {
	hub := NewHub(nil, nil)
	calls := recordSecurityReports(hub)
	wafRules := make(chan string, 4)
	hub.SetWAFReportHandler(func(serverID int64, events []WAFEventReport) {
		for _, event := range events {
			wafRules <- event.RuleID
		}
	})
	client := dialHub(t, hub, 9)

	for _, msg := range []Message{
		{Kind: KindSecurityReport, Payload: json.RawMessage(`{"events":"not-a-list"}`)},
		{Kind: KindSecurityReport, Payload: json.RawMessage(`{"events":[{"observed_at":12}]}`)},
		{Kind: KindSecurityReport, Payload: json.RawMessage(`"a string"`)},
	} {
		if err := client.WriteJSON(msg); err != nil {
			t.Fatal(err)
		}
	}
	valid, err := NewMessage(KindSecurityReport, SecurityReportPayload{Events: []secevent.Event{deniedEvent("/after")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.WriteJSON(valid); err != nil {
		t.Fatal(err)
	}
	waf, err := NewMessage(KindWAFReport, WAFReportPayload{Events: []WAFEventReport{{RuleID: "942100", Path: "/search", Action: "logged"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.WriteJSON(waf); err != nil {
		t.Fatal(err)
	}

	select {
	case rule := <-wafRules:
		if rule != "942100" {
			t.Fatalf("waf rule = %q", rule)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waf report after malformed security reports was not delivered")
	}
	got := calls()
	if len(got) != 1 || got[0].serverID != 9 || len(got[0].events) != 1 || got[0].events[0].Path != "/after" {
		t.Fatalf("security report calls = %+v, want only the valid report", got)
	}
	if !hub.IsOnline(9) {
		t.Fatal("malformed report dropped the agent connection")
	}
}

// TestDisconnectHandlerFollowsTheCurrentConnection: a connection replaced by a
// newer one for the same server is not a disconnect; closing the current one is.
func TestDisconnectHandlerFollowsTheCurrentConnection(t *testing.T) {
	hub := NewHub(nil, nil)
	disconnects := make(chan int64, 4)
	hub.SetDisconnectHandler(func(serverID int64) { disconnects <- serverID })

	first := dialHub(t, hub, 4)
	second := dialHub(t, hub, 4)
	_ = first
	select {
	case id := <-disconnects:
		t.Fatalf("replacing the connection reported server %d as disconnected", id)
	case <-time.After(300 * time.Millisecond):
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-disconnects:
		if id != 4 {
			t.Fatalf("disconnect reported for server %d, want 4", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closing the current connection did not report a disconnect")
	}
	select {
	case id := <-disconnects:
		t.Fatalf("second disconnect reported for server %d", id)
	case <-time.After(200 * time.Millisecond):
	}
}

func dialHub(t *testing.T, hub *Hub, serverID int64) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(serverID, w, r, nil)
	}))
	t.Cleanup(server.Close)
	previous := currentConn(hub, serverID)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	deadline := time.Now().Add(2 * time.Second)
	for current := currentConn(hub, serverID); current == nil || current == previous; current = currentConn(hub, serverID) {
		if time.Now().After(deadline) {
			t.Fatal("agent did not register")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return conn
}

func currentConn(hub *Hub, serverID int64) *AgentConn {
	hub.mu.RLock()
	defer hub.mu.RUnlock()
	return hub.agents[serverID]
}
