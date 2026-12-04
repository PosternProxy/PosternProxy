package services

import (
	"testing"

	"github.com/posternproxy/posternproxy/internal/provisioner"
)

// A momentarily-full subscriber must not be closed mid-run: the stream stays
// open, the run is not marked done, and a reconnecting subscriber can still
// replay the complete log. This is the core of the "completed provision looks
// stuck" fix — a brief client stall no longer terminates the stream.
func TestSlowSubscriberIsNonTerminalAndReplayable(t *testing.T) {
	run := &ProvisionRun{}
	_, live := run.Subscribe()

	const overflow = 300 // exceeds the 256-line subscriber buffer
	for i := 0; i < overflow; i++ {
		run.appendLine("line")
	}

	if run.Done() {
		t.Fatal("overflowing a slow subscriber marked the run done")
	}
	if _, ok := run.Result(); ok {
		t.Fatal("overflow produced a (false) result")
	}

	// The channel must still be open and deliver buffered lines.
	if v, ok := <-live; !ok {
		t.Fatal("slow subscriber was closed instead of having a line skipped")
	} else if v != "line" {
		t.Fatalf("unexpected buffered line %q", v)
	}

	// A reconnecting subscriber replays the full stored log verbatim.
	history, _ := run.Subscribe()
	if len(history) != overflow {
		t.Fatalf("reconnect replayed %d of %d lines", len(history), overflow)
	}

	run.finish(provisioner.Result{Success: true})
	if !run.Done() {
		t.Fatal("finish did not mark the run done")
	}
	if res, ok := run.Result(); !ok || !res.Success {
		t.Fatal("finish did not store a successful result")
	}
	// finish closes every live subscriber so their SSE handlers exit; the
	// channel yields any remaining buffered lines first, then closes.
	closed := false
	for i := 0; i <= overflow; i++ {
		if _, ok := <-live; !ok {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("finish left a subscriber open")
	}
}

// Unsubscribe removes a disconnected client's channel so finish does not close
// it and future broadcasts skip it, without disturbing other subscribers.
func TestUnsubscribeRemovesOnlyThatSubscriber(t *testing.T) {
	run := &ProvisionRun{}
	_, live1 := run.Subscribe()
	_, live2 := run.Subscribe()

	run.Unsubscribe(live1)
	run.appendLine("after")

	select {
	case <-live1:
		t.Fatal("unsubscribed channel still received a broadcast")
	default:
	}
	if v := <-live2; v != "after" {
		t.Fatalf("remaining subscriber missed the line, got %q", v)
	}

	run.finish(provisioner.Result{Success: false, Error: "boom"})
	if _, ok := <-live2; ok {
		t.Fatal("finish did not close the remaining subscriber")
	}
	// The unsubscribed channel must remain open (finish must not touch it).
	select {
	case _, ok := <-live1:
		if !ok {
			t.Fatal("finish closed an unsubscribed channel")
		}
	default:
	}
}

// Subscribing after the run has finished returns the full history and an
// already-closed channel, so the reconnect/replay path reflects final state.
func TestSubscribeAfterFinishReplaysAndCloses(t *testing.T) {
	run := &ProvisionRun{}
	run.appendLine("a")
	run.appendLine("b")
	run.finish(provisioner.Result{Success: false, Error: "failed"})

	history, live := run.Subscribe()
	if len(history) != 2 {
		t.Fatalf("expected 2 replayed lines, got %d", len(history))
	}
	if _, ok := <-live; ok {
		t.Fatal("post-finish subscription returned an open channel")
	}
	if res, ok := run.Result(); !ok || res.Success {
		t.Fatal("expected a stored failed result")
	}
}
