package caddy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestDisabledHostResponseRouting(t *testing.T) {
	for _, tc := range []struct {
		name                                                                string
		httpOnly, sslForced, certificate, passthrough, enabled, response503 bool
		wantHTTP, wantHTTPS, wantProxy                                      bool
	}{
		{"removed", true, false, false, false, false, false, false, false, false},
		{"http", true, false, false, false, false, true, true, false, false},
		{"legacy http", false, false, false, false, false, true, true, false, false},
		{"forced https", false, true, false, false, false, true, false, true, false},
		{"custom certificate", false, false, true, false, false, true, true, true, false},
		{"passthrough", false, false, false, true, false, true, false, false, false},
		{"re-enabled", true, false, false, false, true, true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testProxyHost("disabled.example.com")
			h.Enabled, h.Disabled503 = tc.enabled, tc.response503
			h.HTTPOnly, h.SSLForced, h.TLSPassthrough = tc.httpOnly, tc.sslForced, tc.passthrough
			if tc.certificate {
				id := int64(1)
				h.CertificateID = &id
			}
			h.AdvancedConfig = `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"unwanted.example.com:80"}]}]}`
			if tc.wantProxy {
				h.AdvancedConfig = ""
			}
			cfg, err := BuildFullConfig(&BuildInput{ProxyHosts: []models.ProxyHost{h}, ErrorPages: map[string]string{"503": "system maintenance"}})
			if err != nil {
				t.Fatal(err)
			}
			servers := httpServers(t, cfg)
			if hostMatched(servers["http"].Routes, "disabled.example.com") != tc.wantHTTP || hostMatched(servers["https"].Routes, "disabled.example.com") != tc.wantHTTPS {
				t.Fatal("incorrect HTTP/HTTPS routing")
			}
			for _, server := range servers {
				for _, route := range server.Routes {
					if !hostMatched([]*Route{route}, "disabled.example.com") {
						continue
					}
					raw, err := json.Marshal(route)
					if err != nil {
						t.Fatal(err)
					}
					if tc.wantProxy {
						if !strings.Contains(string(raw), "reverse_proxy") {
							t.Fatal("proxying not restored")
						}
					} else if strings.Contains(string(raw), "reverse_proxy") || !strings.Contains(string(raw), `"status_code":503`) || !strings.Contains(string(raw), "system maintenance") {
						t.Fatalf("unexpected disabled response: %s", raw)
					}
				}
			}
		})
	}
}

func TestErrorPagePrecedence(t *testing.T) {
	for _, tc := range []struct{ name, system, custom, want string }{
		{"built in", "", "", "PosternProxy"},
		{"system", "system page", "", "system page"},
		{"host", "system page", "host page", "host page"},
		{"blank system", "  ", "", "PosternProxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testProxyHost("pages.example.com")
			h.ErrorPages, _ = json.Marshal(map[string]string{"502": tc.custom, "503": tc.custom})
			defaults := map[string]string{"502": tc.system, "503": tc.system}
			for _, route := range BuildErrorRoutes([]models.ProxyHost{h}, "test", defaults) {
				if !strings.Contains(route.Handle[0].Body, tc.want) {
					t.Fatal("proxy error page precedence")
				}
			}
			h.Enabled, h.Disabled503 = false, true
			route, err := buildProxyHostResponse(&h, nil, &BuildInput{ErrorPages: defaults})
			if err != nil || !strings.Contains(route.Handle[len(route.Handle)-1].Body, tc.want) {
				t.Fatal("disabled page precedence", err)
			}
			for _, code := range []int{502, 503} {
				cfg, err := BuildFullConfig(&BuildInput{ErrorPages: defaults, DeadHosts: []models.DeadHost{{Enabled: true, HTTPOnly: true, StatusCode: code, DomainNames: h.DomainNames, CustomBody: tc.custom}}})
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(httpServers(t, cfg)["http"].Routes[0].Handle[0].Body, tc.want) {
					t.Fatal("parked page precedence")
				}
			}
		})
	}
}

func TestDisabled503HostKeepsItsLogs(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		enabled, response503, passthrough   bool
		wantLogged, wantCertificateAttempts bool
	}{
		{name: "enabled", enabled: true, wantLogged: true, wantCertificateAttempts: true},
		{name: "disabled with 503", response503: true, wantLogged: true, wantCertificateAttempts: true},
		{name: "removed"},
		{name: "passthrough", enabled: true, passthrough: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testProxyHost("disabled.example.com")
			h.Enabled, h.Disabled503, h.TLSPassthrough = tc.enabled, tc.response503, tc.passthrough
			h.SSLForced, h.CertificateID, h.AccessLogEnabled = true, nil, true
			in := &BuildInput{ProxyHosts: []models.ProxyHost{h}}
			if got := len(accessLogHosts(in)) == 1; got != tc.wantLogged {
				t.Errorf("access log mapped = %v, want %v", got, tc.wantLogged)
			}
			if got := managesOwnCertificates(in); got != tc.wantCertificateAttempts {
				t.Errorf("certificate attempts logged = %v, want %v", got, tc.wantCertificateAttempts)
			}
		})
	}
}
