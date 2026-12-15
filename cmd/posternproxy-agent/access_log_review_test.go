package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

const goroutineSlack = 2

// waitGoroutines polls until at most limit goroutines run, and returns the
// last count seen.
func waitGoroutines(limit int) int {
	n := runtime.NumGoroutine()
	for deadline := time.Now().Add(3 * time.Second); n > limit && time.Now().Before(deadline); n = runtime.NumGoroutine() {
		time.Sleep(10 * time.Millisecond)
	}
	return n
}

func fullOut() chan agent.Message {
	out := make(chan agent.Message, 1)
	out <- agent.Message{ID: "prefill", Kind: agent.KindAccessLogPage}
	return out
}

func assertOnlyPrefill(t *testing.T, out chan agent.Message) {
	t.Helper()
	for {
		select {
		case msg := <-out:
			if msg.ID != "prefill" {
				t.Fatalf("answer %q was delivered after its connection ended", msg.ID)
			}
		default:
			return
		}
	}
}

// With the controller not reading, pending answers and busy replies must not
// pile up goroutines, and all of them must go once the connection ends.
func TestAccessLogResponderReleasesGoroutinesWhenConnectionEnds(t *testing.T) {
	path := writeAccessLog(t, 3)
	baseline := runtime.NumGoroutine()
	out := fullOut()
	done := make(chan struct{})
	r := newAccessLogResponder(path, out)
	r.done = done

	for i := range accesslog.MaxOutstanding + 50 {
		handleNow(t, r, logRequest(t, fmt.Sprintf("req-%d", i), accesslog.Request{Hosts: []string{loggedHost}}))
	}
	// Give any goroutine Handle started a moment to exist before counting.
	time.Sleep(50 * time.Millisecond)
	if n := runtime.NumGoroutine(); n-baseline >= accesslog.MaxOutstanding+5 {
		t.Fatalf("%d goroutines above baseline with the controller not reading, want fewer than %d",
			n-baseline, accesslog.MaxOutstanding+5)
	}

	close(done)
	if n := waitGoroutines(baseline + goroutineSlack); n > baseline+goroutineSlack {
		t.Fatalf("%d goroutines remain after the connection ended, baseline %d", n, baseline)
	}
	assertOnlyPrefill(t, out)
}

// Once done is closed nothing more is delivered, whether out is full or has
// room: the replies belong to a connection that no longer exists.
func TestAccessLogResponderDeliversNothingAfterDone(t *testing.T) {
	path := writeAccessLog(t, 3)
	for _, tc := range []struct {
		name string
		out  chan agent.Message
	}{
		{"out full and never read", fullOut()},
		{"out with room", make(chan agent.Message, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline := runtime.NumGoroutine()
			done := make(chan struct{})
			close(done)
			r := newAccessLogResponder(path, tc.out)
			r.done = done
			for i := range 40 {
				handleNow(t, r, logRequest(t, fmt.Sprintf("late-%d", i), accesslog.Request{Hosts: []string{loggedHost}}))
				// Let answers finish so slots free up and every request takes
				// the answer path at least once, not only the busy path.
				waitGoroutines(baseline + goroutineSlack)
			}
			// Busy replies too: hold every slot so further requests are refused.
			for range cap(r.slots) {
				r.slots <- struct{}{}
			}
			for i := range 20 {
				handleNow(t, r, logRequest(t, fmt.Sprintf("busy-%d", i), accesslog.Request{}))
			}
			if n := waitGoroutines(baseline + goroutineSlack); n > baseline+goroutineSlack {
				t.Fatalf("%d goroutines remain, baseline %d", n, baseline)
			}
			assertOnlyPrefill(t, tc.out)
		})
	}
}

// Each connection gets its own responder and done channel, so ending one
// connection releases its answers without touching the next connection's.
func TestEachConnectionHasItsOwnResponderDone(t *testing.T) {
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer caddy.Close()
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		var status agent.Message
		_ = conn.ReadJSON(&status)
	}))
	defer controller.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &agentClient{ctx: ctx, controllerURL: controller.URL, caddyAPI: caddy.URL, startedAt: time.Now()}

	_ = client.connect(ctx)
	first := client.accessLog
	_ = client.connect(ctx)
	second := client.accessLog
	if ctx.Err() != nil {
		t.Fatal("connections did not end promptly")
	}
	if first == nil || second == nil || first == second {
		t.Fatalf("responders first=%p second=%p, want one per connection", first, second)
	}
	if first.done == nil || second.done == nil || first.done == second.done {
		t.Fatal("connections share a done channel or have none")
	}
	for i, r := range []*accessLogResponder{first, second} {
		select {
		case <-r.done:
		default:
			t.Fatalf("connection %d ended but its responder's done is open", i+1)
		}
	}
}
