package services

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func saveTestIssuer(t *testing.T, issuer string) *OIDCService {
	t.Helper()
	db := testDB(t)
	svc := NewOIDCService(db, [32]byte{}, NewSettingsService(db), NewUserService(db, NewAuditService(db)))
	svc.allowHTTP = true
	config, err := svc.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	config.IssuerURL = issuer
	if err := svc.SaveConfig(context.Background(), *config); err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestOIDCConnectionTestExplainsProviderAnswers(t *testing.T) {
	var base string
	mux := http.NewServeMux()
	document := func(path, body string) {
		mux.HandleFunc(path+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, strings.ReplaceAll(body, "BASE", base))
		})
	}
	document("/tenant", `{"issuer":"BASE/tenant","authorization_endpoint":"BASE/a","token_endpoint":"BASE/t","jwks_uri":"BASE/k"}`)
	document("/insecure", `{"issuer":"BASE/insecure","authorization_endpoint":"http://identity.example.com/a","token_endpoint":"BASE/t","jwks_uri":"BASE/k"}`)
	document("/noissuer", `{}`)
	document("/html", `<html>provider-body</html>`)
	mux.HandleFunc("/missing/", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "provider-body", http.StatusNotFound)
	})
	mux.HandleFunc("/redirect/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://identity.example.com/?provider-body", http.StatusFound)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	base = server.URL

	for _, tc := range []struct{ name, path, want string }{
		{"trailing slash", "/tenant/", "Use exactly " + base + "/tenant (a trailing slash matters)"},
		{"no issuer in document", "/noissuer", "no usable issuer"},
		{"not found", "/missing", "HTTP 404 Not Found"},
		{"not JSON", "/html", "did not return a valid discovery document"},
		{"refused redirect", "/redirect", "redirected discovery"},
		{"insecure endpoint", "/insecure", "missing or not HTTPS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := saveTestIssuer(t, base+tc.path).Test(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if !errors.Is(err, ErrOIDCUnavailable) {
				t.Fatal("sign-in would not report the provider as unavailable")
			}
			if strings.Contains(err.Error(), "provider-body") {
				t.Fatal("message repeats the provider's response")
			}
		})
	}
	if err := saveTestIssuer(t, base+"/tenant").Test(context.Background()); err != nil {
		t.Fatalf("valid issuer: %v", err)
	}
}

func TestOIDCConnectionTestWithoutSavedIssuer(t *testing.T) {
	if err := saveTestIssuer(t, "").Test(context.Background()); !errors.Is(err, ErrOIDCNoIssuer) {
		t.Fatalf("got %v", err)
	}
}

func TestOIDCDiscoveryExplainsConnectionFailures(t *testing.T) {
	const issuer = "https://identity.example.com/tenant"
	untrusted := httptest.NewTLSServer(http.NotFoundHandler())
	defer untrusted.Close()
	_, certificateErr := (&http.Client{Timeout: 5 * time.Second}).Get(untrusted.URL)
	if certificateErr == nil {
		t.Fatal("test server certificate was trusted")
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	_, refusedErr := (&http.Client{Timeout: 5 * time.Second}).Get(closedURL)
	if refusedErr == nil {
		t.Fatal("closed server accepted a connection")
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"DNS", &url.Error{Op: "Get", URL: issuer, Err: &net.DNSError{Err: "no such host", Name: "identity.example.com"}}, "could not resolve identity.example.com"},
		{"timeout", &url.Error{Op: "Get", URL: issuer, Err: context.DeadlineExceeded}, "timed out"},
		{"certificate", certificateErr, "does not trust the certificate"},
		{"refused", refusedErr, "could not connect to identity.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyDiscoveryError(issuer, tc.err)
			if !strings.Contains(got.Message, tc.want) {
				t.Fatalf("got %q, want %q", got.Message, tc.want)
			}
			if got.Cause == nil {
				t.Fatal("no cause for the controller log")
			}
		})
	}
}
