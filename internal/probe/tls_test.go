package probe

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTLS(t *testing.T) {
	// httptest's built-in TLS cert is valid for example.com and 127.0.0.1.
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	t.Run("matching domain is valid", func(t *testing.T) {
		res := TLS(addr, "example.com", 5*time.Second)
		if res.Status != TLSValid {
			t.Errorf("got %q (%s), want %q", res.Status, res.Detail, TLSValid)
		}
		if res.ExpiresAt == nil {
			t.Error("expected an expiry to be reported")
		}
	})

	t.Run("non-matching domain is pending", func(t *testing.T) {
		res := TLS(addr, "not-in-cert.test", 5*time.Second)
		if res.Status != TLSPending {
			t.Errorf("got %q, want %q", res.Status, TLSPending)
		}
	})
}

func TestTLSUnreachable(t *testing.T) {
	res := TLS("127.0.0.1:1", "example.com", 5*time.Second) // nothing listening
	if res.Status != TLSFailed {
		t.Errorf("got %q, want %q", res.Status, TLSFailed)
	}
}
