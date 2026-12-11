package caddy

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestBuildFullConfig_SelfModeByteIdentical(t *testing.T) {
	h := testProxyHost("app.example.com")
	h.SSLForced = true

	inA := &BuildInput{
		ProxyHosts:        []models.ProxyHost{h},
		ControllerVersion: "v1.0.0",
	}
	inB := &BuildInput{
		ProxyHosts:            []models.ProxyHost{h},
		ControllerVersion:     "v1.0.0",
		DisableAutoHTTPSCerts: false,
		ACMEChallenges:        nil,
		ManagedCertificates:   nil,
	}

	cfgA, err := BuildFullConfig(inA)
	if err != nil {
		t.Fatalf("BuildFullConfig A: %v", err)
	}
	cfgB, err := BuildFullConfig(inB)
	if err != nil {
		t.Fatalf("BuildFullConfig B: %v", err)
	}
	rawA, err := json.Marshal(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := json.Marshal(cfgB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawA, rawB) {
		t.Fatalf("self mode config diverged:\nA=%s\nB=%s", rawA, rawB)
	}
	if bytes.Contains(rawA, []byte("disable_certificates")) {
		t.Fatalf("self mode config must omit disable_certificates: %s", rawA)
	}
	if bytes.Contains(rawA, []byte("acme_challenge_")) {
		t.Fatalf("self mode config must not include challenge routes: %s", rawA)
	}
}

func TestBuildFullConfig_RemoteModeDisablesLocalAutoHTTPSAndLoadsManagedCert(t *testing.T) {
	h := testProxyHost("internal.example.com")
	h.SSLForced = true

	certPath := "/run/posternproxy-agent-certs/managed-1-abc/cert.pem"
	keyPath := "/run/posternproxy-agent-certs/managed-1-abc/key.pem"

	cfg, err := BuildFullConfig(&BuildInput{
		ProxyHosts:            []models.ProxyHost{h},
		DisableAutoHTTPSCerts: true,
		ManagedCertificates: []*models.ManagedCertificate{{
			ID:       1,
			ServerID: 2,
			Domain:   "internal.example.com",
			CertPath: &certPath,
			KeyPath:  &keyPath,
		}},
	})
	if err != nil {
		t.Fatalf("BuildFullConfig: %v", err)
	}

	servers := httpServers(t, cfg)
	if servers["https"].AutomaticHTTPS == nil || !servers["https"].AutomaticHTTPS.DisableCertificates {
		t.Fatalf("remote mode must set automatic_https.disable_certificates=true, got %+v", servers["https"].AutomaticHTTPS)
	}
	if !servers["https"].AutomaticHTTPS.DisableRedirects {
		t.Fatal("remote mode must preserve disable_redirects=true")
	}

	var tlsApp TLSApp
	if err := json.Unmarshal(cfg.Apps["tls"], &tlsApp); err != nil {
		t.Fatal(err)
	}
	if tlsApp.Certificates == nil || len(tlsApp.Certificates.LoadFiles) != 1 {
		t.Fatalf("expected 1 managed cert loader, got %+v", tlsApp.Certificates)
	}
	loader := tlsApp.Certificates.LoadFiles[0]
	if loader.Certificate != certPath || loader.Key != keyPath {
		t.Fatalf("unexpected loader paths: %+v", loader)
	}
	if len(loader.Tags) != 1 || loader.Tags[0] != "managed_cert_1" {
		t.Fatalf("unexpected loader tags: %+v", loader.Tags)
	}
}

func TestBuildFullConfig_ValidatorChallengeRouteScopedToPort80(t *testing.T) {
	edgeHost := testProxyHost("edge.example.com")
	edgeHost.SSLForced = true

	challenge := ACMEChallenge{
		Host:    "internal.example.com",
		Token:   "tok_ABC-123",
		KeyAuth: "tok_ABC-123.thumbprint_xyz",
	}

	withChallenge, err := BuildFullConfig(&BuildInput{
		ProxyHosts:     []models.ProxyHost{edgeHost},
		ACMEChallenges: []ACMEChallenge{challenge},
	})
	if err != nil {
		t.Fatalf("BuildFullConfig with challenge: %v", err)
	}

	servers := httpServers(t, withChallenge)
	if hostMatched(servers["https"].Routes, "internal.example.com") {
		t.Fatal("validator must never serve or terminate TLS for the target hostname on :443")
	}
	httpRoutes := servers["http"].Routes
	if len(httpRoutes) < 2 {
		t.Fatalf("expected challenge route plus redirect catch-all on :80, got %d routes", len(httpRoutes))
	}
	first := httpRoutes[0]
	if first.ID != "acme_challenge_tok_ABC-123" || !first.Terminal {
		t.Fatalf("unexpected challenge route metadata: %+v", first)
	}
	if len(first.Match) != 1 || len(first.Match[0].Host) != 1 || first.Match[0].Host[0] != "internal.example.com" {
		t.Fatalf("unexpected challenge host matcher: %+v", first.Match)
	}
	if len(first.Match[0].Path) != 1 || first.Match[0].Path[0] != "/.well-known/acme-challenge/tok_ABC-123" {
		t.Fatalf("unexpected challenge path matcher: %+v", first.Match)
	}
	if len(first.Handle) != 1 || first.Handle[0].Handler != "static_response" || first.Handle[0].StatusCode != 200 || first.Handle[0].Body != challenge.KeyAuth {
		t.Fatalf("unexpected challenge handler: %+v", first.Handle)
	}

	// Rebuilding without active challenges produces no stale challenge route.
	cleaned, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{edgeHost},
	})
	if err != nil {
		t.Fatalf("BuildFullConfig cleaned: %v", err)
	}
	cleanedServers := httpServers(t, cleaned)
	if hostMatched(cleanedServers["http"].Routes, "internal.example.com") {
		t.Fatal("rebuilt validator config retained stale challenge route")
	}
}

func TestValidateACMEChallenge(t *testing.T) {
	tests := []struct {
		name    string
		in      ACMEChallenge
		wantErr bool
	}{
		{"valid", ACMEChallenge{Host: "app.example.com", Token: "tok_A-1", KeyAuth: "tok_A-1.thumb"}, false},
		{"wildcard host rejected", ACMEChallenge{Host: "*.example.com", Token: "abc", KeyAuth: "abc.def"}, true},
		{"path traversal token rejected", ACMEChallenge{Host: "app.example.com", Token: "../etc", KeyAuth: "a.b"}, true},
		{"empty keyauth rejected", ACMEChallenge{Host: "app.example.com", Token: "abc", KeyAuth: ""}, true},
		{"spaces in keyauth rejected", ACMEChallenge{Host: "app.example.com", Token: "abc", KeyAuth: "abc def"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateACMEChallenge(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateACMEChallenge(%+v) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			}
		})
	}
}

func TestBuildFullConfig_HandoverKeepsLocalCertsForExistingDomainsOnly(t *testing.T) {
	existing := testProxyHost("existing.example.com")
	existing.SSLForced = true
	added := testProxyHost("added.example.com")
	added.SSLForced = true

	cfg, err := BuildFullConfig(&BuildInput{
		ProxyHosts:            []models.ProxyHost{existing, added},
		DisableAutoHTTPSCerts: true,
		HandoverDomains:       []string{"existing.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := httpServers(t, cfg)["https"].AutomaticHTTPS
	if policy.DisableCertificates {
		t.Fatal("handover must keep Caddy managing the existing domain's certificate")
	}
	if len(policy.SkipCertificates) != 1 || policy.SkipCertificates[0] != "added.example.com" {
		t.Fatalf("skip_certificates = %v, want only the added domain", policy.SkipCertificates)
	}
}
