package accesslog

import (
	"testing"
	"time"
)

func TestUpstreamReasonIsRestrictedToMarkedForbiddenResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		reason string
		want   string
	}{
		{"upstream forbidden", 403, "Upstream", "Upstream"},
		{"unmarked forbidden", 403, "", ""},
		{"other response", 200, "Upstream", ""},
		{"untrusted reason", 403, "arbitrary agent text", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row, ok := ValidRow(Row{Time: time.Now(), Host: "example.com", Method: "GET", Path: "/", Status: tc.status, ClientIP: "192.0.2.1", Reason: tc.reason})
			if !ok || row.Reason != tc.want {
				t.Fatalf("row = %+v, valid = %v, want reason %q", row, ok, tc.want)
			}
		})
	}
}
