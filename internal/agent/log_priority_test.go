package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestLogSaturationPreservesControlCapacity(t *testing.T) {
	hub := NewHub(nil, nil)
	ac := &AgentConn{serverID: 2, send: make(chan Message, 1), logRequests: make(chan Message, 2)}
	hub.agents[2] = ac
	for range 2 {
		if !hub.Send(2, Message{Kind: KindAccessLogRequest}) {
			t.Fatal("log queue filled too soon")
		}
	}
	_, err := hub.SendAndWait(context.Background(), 2, Message{ID: "full", Kind: KindAccessLogRequest})
	if !errors.Is(err, ErrLogQueueFull) {
		t.Fatalf("saturated log request = %v", err)
	}
	if !hub.Send(2, Message{Kind: KindConfigFullSync}) {
		t.Fatal("log saturation consumed configuration capacity")
	}
	if got := hub.LogQueueStats(2).RequestsRefused; got != 1 {
		t.Fatalf("refusal count = %d", got)
	}
	var sent []string
	write := func(msg Message) bool { sent = append(sent, msg.Kind); return true }
	logRequest := <-ac.logRequests
	if !DrainControl(ac.send, write) || !write(logRequest) {
		t.Fatal("could not drain pending messages")
	}
	if len(sent) != 2 || sent[0] != KindConfigFullSync || sent[1] != KindAccessLogRequest {
		t.Fatalf("message order = %v", sent)
	}
}

func TestQueuedConfigurationPrecedesLogsOnTheWire(t *testing.T) {
	connections := make(chan *AgentConn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		ac := &AgentConn{conn: conn, send: make(chan Message, 2), logRequests: make(chan Message, 2)}
		ac.logRequests <- Message{Kind: KindAccessLogRequest}
		ac.logRequests <- Message{Kind: KindAccessLogRequest}
		ac.send <- Message{Kind: KindConfigFullSync}
		ac.send <- Message{Kind: KindConfigPatch}
		connections <- ac
		ac.writePump()
	}))
	defer server.Close()
	for range 20 {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		ac := <-connections
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var got []string
		for range 4 {
			var msg Message
			if err := conn.ReadJSON(&msg); err != nil {
				t.Fatal(err)
			}
			got = append(got, msg.Kind)
		}
		close(ac.send)
		conn.Close()
		if got[0] != KindConfigFullSync || got[1] != KindConfigPatch || got[2] != KindAccessLogRequest || got[3] != KindAccessLogRequest {
			t.Fatalf("wire order = %v", got)
		}
	}
}

func TestDrainControlStopsOnFailure(t *testing.T) {
	queue := make(chan Message, 2)
	queue <- Message{Kind: KindConfigFullSync}
	queue <- Message{Kind: KindConfigPatch}
	if DrainControl(queue, func(Message) bool { return false }) || len(queue) != 1 {
		t.Fatal("continued past failed configuration delivery")
	}
}
