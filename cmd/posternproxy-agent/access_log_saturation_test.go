package main

import (
	"testing"

	"github.com/posternproxy/posternproxy/internal/agent"
)

func TestAccessLogSaturationNeverBlocksTheMessageLoop(t *testing.T) {
	out := make(chan agent.Message, 1)
	out <- agent.Message{Kind: agent.KindAccessLogPage}
	r := newAccessLogResponder("unused", out)
	for range cap(r.slots) {
		r.slots <- struct{}{}
	}
	for range 1000 {
		r.Handle(agent.Message{ID: "busy", Kind: agent.KindAccessLogRequest})
	}
	if r.refused.Load() != 1000 || r.dropped.Load() != 1000 {
		t.Fatalf("refused = %d, dropped = %d", r.refused.Load(), r.dropped.Load())
	}
}
