package seclog

import (
	"strings"
	"testing"
	"time"
)

func TestRefusalsWithAccessLoggingEnabled(t *testing.T) {
	for _, line := range []string{
		accessListLine(t, "example.com", "/", "192.0.2.1"),
		rateLimitLine(t, "example.com", "/", "192.0.2.1"),
	} {
		want, ok := ParseLine(line, time.Now())
		if !ok {
			t.Fatal("unnamed refusal was rejected")
		}
		named := strings.Replace(line, `"http.log.error"`, `"http.log.error.posternproxy"`, 1)
		got, ok := ParseLine(named, time.Now())
		if !ok || got != want {
			t.Fatalf("named refusal = %+v, valid = %v; want %+v", got, ok, want)
		}
	}
}
