package secevent

import (
	"testing"
	"time"
)

func TestNodeCategoryOnlyCoversWhatCaddyProduces(t *testing.T) {
	for category, want := range map[string]bool{
		CategoryAccessList:      true,
		CategoryRateLimit:       true,
		CategoryWAF:             true,
		CategoryCertificate:     true,
		CategorySignIn:          false,
		CategoryAgentConnection: false,
		"":                      false,
		"unknown":               false,
		"Access_List":           false,
	} {
		if got := NodeCategory(category); got != want {
			t.Errorf("NodeCategory(%q) = %v, want %v", category, got, want)
		}
	}
}

func TestBoundsConstants(t *testing.T) {
	if MaxClockSkew != 5*time.Minute {
		t.Fatalf("MaxClockSkew = %s, want 5m", MaxClockSkew)
	}
	if MaxCount != 100_000 {
		t.Fatalf("MaxCount = %d, want 100000", MaxCount)
	}
}

// A forged future time would outlive retention and a forged count would
// inflate summaries, so both are refused rather than clamped.
func TestSanitizeBoundsTimeAndCount(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name   string
		mutate func(*Event)
		ok     bool
	}{
		{name: "one minute ahead", mutate: func(e *Event) { e.ObservedAt = now.Add(time.Minute) }, ok: true},
		{name: "count at the limit", mutate: func(e *Event) { e.ObservedAt = now; e.Count = MaxCount }, ok: true},
		{name: "beyond clock skew", mutate: func(e *Event) { e.ObservedAt = now.Add(MaxClockSkew + time.Minute) }},
		{name: "far future", mutate: func(e *Event) { e.ObservedAt = now.AddDate(10, 0, 0) }},
		{name: "count above the limit", mutate: func(e *Event) { e.ObservedAt = now; e.Count = MaxCount + 1 }},
		{name: "huge count", mutate: func(e *Event) { e.ObservedAt = now; e.Count = 1 << 30 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event := validEvent()
			tc.mutate(&event)
			got, ok := Sanitize(event)
			if ok != tc.ok {
				t.Fatalf("Sanitize ok = %v, want %v (event %+v)", ok, tc.ok, got)
			}
			if ok && got.Count != event.Count {
				t.Fatalf("count changed from %d to %d", event.Count, got.Count)
			}
		})
	}
}
