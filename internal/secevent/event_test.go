package secevent

import (
	"strings"
	"testing"
	"time"
)

func validEvent() Event {
	return Event{
		ObservedAt: time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC),
		Category:   CategoryAccessList,
		Outcome:    OutcomeDenied,
		Domain:     "app.example.com",
		Path:       "/admin/settings",
		ClientIP:   "203.0.113.10",
		Reason:     "Access list",
		Detail:     "Office only",
		Count:      1,
	}
}

func TestWireValues(t *testing.T) {
	if BatchLimit != 100 {
		t.Fatalf("BatchLimit = %d", BatchLimit)
	}
	for _, pair := range [][2]string{
		{CategoryAccessList, "access_list"},
		{CategoryRateLimit, "rate_limit"},
		{CategoryWAF, "waf"},
		{CategorySignIn, "sign_in"},
		{CategoryAgentConnection, "agent_connection"},
		{CategoryCertificate, "certificate"},
		{OutcomeDenied, "denied"},
		{OutcomeFailed, "failed"},
		{OutcomeSucceeded, "succeeded"},
		{OutcomeConnected, "connected"},
		{OutcomeDisconnected, "disconnected"},
		{OutcomeLogged, "logged"},
	} {
		if pair[0] != pair[1] {
			t.Fatalf("constant = %q, want %q", pair[0], pair[1])
		}
	}
}

func TestSanitizeKeepsValidEvents(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Event)
		want   func(Event) Event
	}{
		{name: "access list denial"},
		{
			name:   "rate limit over IPv6",
			mutate: func(e *Event) { e.Category, e.ClientIP = CategoryRateLimit, "2001:DB8::10" },
			want:   func(e Event) Event { e.Category, e.ClientIP = CategoryRateLimit, "2001:db8::10"; return e },
		},
		{
			name: "agent connection without request fields",
			mutate: func(e *Event) {
				*e = Event{ObservedAt: e.ObservedAt, Category: CategoryAgentConnection, Outcome: OutcomeDisconnected, Count: 3}
			},
		},
		{
			name: "failed sign-in without host",
			mutate: func(e *Event) {
				e.Category, e.Outcome, e.Domain, e.Path, e.ClientIP = CategorySignIn, OutcomeFailed, "", "", "198.51.100.7"
			},
		},
		{
			name: "certificate success",
			mutate: func(e *Event) {
				e.Category, e.Outcome, e.Path, e.ClientIP = CategoryCertificate, OutcomeSucceeded, "", ""
			},
			want: func(e Event) Event {
				e.Category, e.Outcome, e.Path, e.ClientIP = CategoryCertificate, OutcomeSucceeded, "", ""
				e.Reason, e.Detail = "", ""
				return e
			},
		},
		{
			name:   "WAF match logged",
			mutate: func(e *Event) { e.Category, e.Outcome = CategoryWAF, OutcomeLogged },
		},
		{
			name:   "connected",
			mutate: func(e *Event) { e.Category, e.Outcome = CategoryAgentConnection, OutcomeConnected },
		},
		{
			name:   "time is normalized to UTC",
			mutate: func(e *Event) { e.ObservedAt = e.ObservedAt.In(time.FixedZone("UTC+2", 2*3600)) },
		},
		{
			name:   "zero count means one occurrence",
			mutate: func(e *Event) { e.Count = 0 },
		},
		{
			name:   "root path",
			mutate: func(e *Event) { e.Path = "/" },
			want:   func(e Event) Event { e.Path = "/"; return e },
		},
		{
			name:   "punycode domain",
			mutate: func(e *Event) { e.Domain = "xn--bcher-kva.example" },
			want:   func(e Event) Event { e.Domain = "xn--bcher-kva.example"; return e },
		},
		{
			name: "longest allowed fields",
			mutate: func(e *Event) {
				e.Reason, e.Detail = strings.Repeat("r", MaxReasonLength), strings.Repeat("d", MaxDetailLength)
			},
			want: func(e Event) Event {
				e.Reason, e.Detail = strings.Repeat("r", MaxReasonLength), strings.Repeat("d", MaxDetailLength)
				return e
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := validEvent()
			if tt.mutate != nil {
				tt.mutate(&in)
			}
			want := in
			if tt.want != nil {
				want = tt.want(validEvent())
			}
			want.ObservedAt = in.ObservedAt.UTC()
			if want.Count == 0 {
				want.Count = 1
			}
			got, ok := Sanitize(in)
			if !ok {
				t.Fatalf("rejected %+v", in)
			}
			if got.ObservedAt.Location() != time.UTC || !got.ObservedAt.Equal(want.ObservedAt) {
				t.Fatalf("time = %v", got.ObservedAt)
			}
			got.ObservedAt = want.ObservedAt
			if got != want {
				t.Fatalf("got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestSanitizeRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Event)
	}{
		{"unknown category", func(e *Event) { e.Category = "firewall" }},
		{"empty category", func(e *Event) { e.Category = "" }},
		{"category in another case", func(e *Event) { e.Category = "ACCESS_LIST" }},
		{"unknown outcome", func(e *Event) { e.Outcome = "blocked" }},
		{"empty outcome", func(e *Event) { e.Outcome = "" }},
		{"zero time", func(e *Event) { e.ObservedAt = time.Time{} }},
		{"negative count", func(e *Event) { e.Count = -1 }},
		{"path with query", func(e *Event) { e.Path = "/login?token=secret" }},
		{"path with bare question mark", func(e *Event) { e.Path = "/login?" }},
		{"path with fragment", func(e *Event) { e.Path = "/login#top" }},
		{"path with backslash", func(e *Event) { e.Path = `/a\b` }},
		{"path with CR", func(e *Event) { e.Path = "/a\rb" }},
		{"path with LF", func(e *Event) { e.Path = "/a\nb" }},
		{"relative path", func(e *Event) { e.Path = "admin" }},
		{"absolute URL as path", func(e *Event) { e.Path = "http://app.example.com/" }},
		{"oversized path", func(e *Event) { e.Path = "/" + strings.Repeat("a", MaxPathLength) }},
		{"oversized reason", func(e *Event) { e.Reason = strings.Repeat("r", MaxReasonLength+1) }},
		{"reason with newline", func(e *Event) { e.Reason = "Access list\nforged line" }},
		{"oversized detail", func(e *Event) { e.Detail = strings.Repeat("d", MaxDetailLength+1) }},
		{"client IP not an address", func(e *Event) { e.ClientIP = "not-an-ip" }},
		{"client IP with port", func(e *Event) { e.ClientIP = "203.0.113.10:443" }},
		{"client IP range", func(e *Event) { e.ClientIP = "203.0.113.0/24" }},
		{"uppercase domain", func(e *Event) { e.Domain = "App.Example.com" }},
		{"domain with port", func(e *Event) { e.Domain = "app.example.com:443" }},
		{"domain with path", func(e *Event) { e.Domain = "app.example.com/admin" }},
		{"domain with space", func(e *Event) { e.Domain = "app example.com" }},
		{"domain with empty label", func(e *Event) { e.Domain = "app..example.com" }},
		{"domain label too long", func(e *Event) { e.Domain = strings.Repeat("a", 64) + ".example.com" }},
		{"domain too long", func(e *Event) { e.Domain = strings.Repeat("abcdefghi.", 26) + "com" }},
		{"domain with newline", func(e *Event) { e.Domain = "app.example.com\nx" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := validEvent()
			tt.mutate(&in)
			if got, ok := Sanitize(in); ok {
				t.Fatalf("accepted %+v as %+v", in, got)
			}
		})
	}
}

func TestSanitizeRedactsSecretLookingPathSegments(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"ordinary segments", "/api/v1/users/42", "/api/v1/users/42"},
		{"file name", "/static/index.html", "/static/index.html"},
		{"long slug of words", "/blog/2026/12/my-first-post-about-caddy-servers", "/blog/2026/12/my-first-post-about-caddy-servers"},
		{"short hex", "/commit/deadbeef", "/commit/deadbeef"},
		{"trailing slash kept", "/admin/", "/admin/"},
		{"32 hex characters", "/files/0123456789abcdef0123456789abcdef/download", "/files/" + RedactedSegment + "/download"},
		{"64 hex characters", "/v/" + strings.Repeat("a1b2c3d4", 8), "/v/" + RedactedSegment},
		{"JWT", "/auth/" + strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0", "c2lnbmF0dXJlLXZhbHVl"}, "."), "/auth/" + RedactedSegment},
		{"long random token", "/reset/Zx8Kq2Lm9Pn4Rt7Vw1Ys5Ab3", "/reset/" + RedactedSegment},
		{"several secrets", "/a/0123456789abcdef0123456789abcdef/b/Zx8Kq2Lm9Pn4Rt7Vw1Ys5Ab3", "/a/" + RedactedSegment + "/b/" + RedactedSegment},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := validEvent()
			in.Path = tt.path
			got, ok := Sanitize(in)
			if !ok {
				t.Fatalf("rejected %q", tt.path)
			}
			if got.Path != tt.want {
				t.Fatalf("path = %q, want %q", got.Path, tt.want)
			}
		})
	}
	if RedactedSegment != "[redacted]" {
		t.Fatalf("RedactedSegment = %q", RedactedSegment)
	}
}
