package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/models"
)

func assertRefusal(t *testing.T, step string, rr *httptest.ResponseRecorder, f *accessLogsFixture, status int, message string) {
	t.Helper()
	if rr.Code != status {
		t.Fatalf("%s: status %d, want %d: %s", step, rr.Code, status, rr.Body)
	}
	body := rr.Body.String()
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &parsed); err == nil {
		if _, ok := parsed["rows"]; ok {
			t.Fatalf("%s: refusal carries rows: %s", step, body)
		}
	}
	if message != "" {
		var e struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &e); err != nil || e.Error != message {
			t.Fatalf("%s: error %q, want %q (%s)", step, e.Error, message, body)
		}
	}
	for _, leak := range []string{f.dataDir, f.localLog, f.edgeLog, accesslog.LogFileName, "not implemented", "sql", "\\", "/tmp"} {
		if strings.Contains(body, leak) {
			t.Fatalf("%s: response leaks %q: %s", step, leak, body)
		}
	}
	if strings.Contains(body, "203.0.113.10") {
		t.Fatalf("%s: response carries log data: %s", step, body)
	}
}

func TestAccessLogsRejectInvalidRequests(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	token := f.adminToken(t)
	long := strings.Repeat("a", 129)
	for _, server := range []int64{1, f.edgeID} {
		ids := f.hosts[server]
		routes := map[string]string{
			"server":           serverLogsPath(server),
			"proxy host":       hostLogsPath("proxy-hosts", ids.proxy),
			"redirection host": hostLogsPath("redirection-hosts", ids.redirection),
			"dead host":        hostLogsPath("dead-hosts", ids.dead),
		}
		for routeName, path := range routes {
			for _, tc := range []struct {
				name, query, message string
			}{
				{"limit not a number", "limit=abc", "invalid limit"},
				{"limit fraction", "limit=1.5", "invalid limit"},
				{"limit zero", "limit=0", "invalid limit"},
				{"limit negative", "limit=-1", "invalid limit"},
				{"limit above 500", "limit=501", "invalid limit"},
				{"limit huge", "limit=99999999999999999999", "invalid limit"},
				{"before too long", "before=" + long, "invalid cursor"},
				{"after too long", "after=" + long, "invalid cursor"},
				{"before with slash", "before=" + url.QueryEscape("a/../b"), "invalid cursor"},
				{"after with space", "after=" + url.QueryEscape("a b"), "invalid cursor"},
				{"before with percent", "before=" + url.QueryEscape("a%00"), "invalid cursor"},
				{"cursor the server did not issue", "before=1.abc.0.0.deadbeef", "invalid cursor"},
				{"tail cursor the server did not issue", "after=not-a-cursor", "invalid cursor"},
				{"before and after", "before=x1&after=x2", "invalid query"},
			} {
				step := routeName + " on server " + path + ": " + tc.name
				assertRefusal(t, step, f.request("GET", path+"?"+tc.query, token, ""), f, http.StatusBadRequest, tc.message)
			}
			for _, ok := range []string{"limit=1", "limit=500"} {
				if rr := f.request("GET", path+"?"+ok, token, ""); rr.Code != http.StatusOK {
					t.Fatalf("%s %s: %d %s", path, ok, rr.Code, rr.Body)
				}
			}
			if routeName != "server" {
				for _, host := range []string{"same.example.test", "r.example.test", "other.test"} {
					q := url.Values{"host": {host}}.Encode()
					assertRefusal(t, path+" host="+host, f.request("GET", path+"?"+q, token, ""), f, http.StatusBadRequest, "invalid host")
				}
			}
		}
		for _, host := range []string{"other.test", "foreign.example.test", "*.example.test", "../etc", strings.Repeat("h", 300) + ".test"} {
			q := url.Values{"host": {host}}.Encode()
			assertRefusal(t, serverLogsPath(server)+" host="+host, f.request("GET", serverLogsPath(server)+"?"+q, token, ""), f, http.StatusBadRequest, "invalid host")
		}
	}
}

func TestAccessLogsUnknownAndPassthroughHosts(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	token := f.adminToken(t)
	for _, path := range []string{
		serverLogsPath(999), hostLogsPath("proxy-hosts", 999),
		hostLogsPath("redirection-hosts", 999), hostLogsPath("dead-hosts", 999),
	} {
		assertRefusal(t, path, f.request("GET", path, token, ""), f, http.StatusNotFound, "")
	}
	pass := f.insert(t, `INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, tls_passthrough) VALUES (?, '["pass.example.test"]', '10.0.0.9', 443, 1)`, f.edgeID)
	assertRefusal(t, "passthrough host", f.request("GET", hostLogsPath("proxy-hosts", pass), token, ""), f, http.StatusBadRequest, "")
}

func TestAccessLogsRequireAdmin(t *testing.T) {
	f := newAccessLogsFixture(t)
	f.connectAgent(t, f.edgeID, true, f.edgeLog)
	ctx := context.Background()
	viewer, err := f.users.Create(ctx, nil, models.CreateUserInput{Email: "viewer@test.invalid", Name: "Viewer", Password: "test-password", Role: "viewer"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	viewerSession, err := f.sessions.Issue(ctx, viewer)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := f.tokens.Create(ctx, viewer.ID, "viewer", models.CreateAPITokenInput{Name: "viewer-read", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []int64{1, f.edgeID} {
		ids := f.hosts[server]
		for _, path := range []string{
			serverLogsPath(server), hostLogsPath("proxy-hosts", ids.proxy),
			hostLogsPath("redirection-hosts", ids.redirection), hostLogsPath("dead-hosts", ids.dead),
		} {
			for _, query := range []string{"", "?after=not-a-cursor", "?limit=1"} {
				assertRefusal(t, path+query+" without credentials", f.request("GET", path+query, "", ""), f, http.StatusUnauthorized, "")
				for name, token := range map[string]string{"viewer session": viewerSession.AccessToken, "viewer token": viewerToken.Token} {
					assertRefusal(t, path+query+" as "+name, f.request("GET", path+query, token, ""), f, http.StatusForbidden, "")
				}
			}
			if rr := f.request("GET", path, f.adminToken(t), ""); rr.Code != http.StatusOK {
				t.Fatalf("admin %s: %d %s", path, rr.Code, rr.Body)
			}
		}
	}
}

func TestAccessLogsHaveNoWriteRoute(t *testing.T) {
	f := newAccessLogsFixture(t)
	var reads int
	err := chi.Walk(f.router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasSuffix(route, "/access-logs") {
			return nil
		}
		if method != http.MethodGet {
			t.Errorf("write route on access logs: %s %s", method, route)
		}
		if strings.HasPrefix(route, "/api/stream-hosts") {
			t.Errorf("stream hosts have an access-log route: %s", route)
		}
		reads++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if reads != 4 {
		t.Fatalf("%d access-log routes, want 4 (servers, proxy, redirection and dead hosts)", reads)
	}
	token := f.adminToken(t)
	ids := f.hosts[f.edgeID]
	for _, path := range []string{
		serverLogsPath(f.edgeID), hostLogsPath("proxy-hosts", ids.proxy),
		hostLogsPath("redirection-hosts", ids.redirection), hostLogsPath("dead-hosts", ids.dead),
	} {
		for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			rr := f.request(method, path, token, `{}`)
			if rr.Code != http.StatusMethodNotAllowed && rr.Code != http.StatusNotFound {
				t.Fatalf("%s %s = %d %s", method, path, rr.Code, rr.Body)
			}
		}
	}
	if rr := f.request("GET", hostLogsPath("stream-hosts", 1), token, ""); rr.Code != http.StatusNotFound && rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("stream host access log = %d %s", rr.Code, rr.Body)
	}
}
