//go:build integration

package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/caddybuild"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/seclog"
)

const (
	generatedHost       = "generated.example.test"
	generatedForbidden  = "<h1>custom forbidden page</h1>"
	generatedDenied     = "203.0.113.10"
	generatedLimited    = "198.51.100.20"
	generatedUpstreamIP = "198.51.100.30"
)

// TestPinnedCaddyGeneratedSecurityLog runs the generator's own config on the
// pinned Caddy: an access-list refusal on a host with a custom 403 page is an
// empty 403 and one access-list record, a rate-limit rejection is one
// rate-limit record, and an upstream 403 is not recorded. The node reader then
// turns the file into exactly those two events.
func TestPinnedCaddyGeneratedSecurityLog(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "upstream-forbidden")
			return
		}
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstreamPort, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	logPath := filepath.ToSlash(filepath.Join(dir, seclog.LogFileName))
	listID := int64(testAccessListID)
	cfg, err := BuildFullConfig(&BuildInput{
		TrustedProxies: []string{"127.0.0.1/32"},
		ProxyHosts: []models.ProxyHost{{
			ID: 1, CaddyID: "security_generated", Enabled: true, HTTPOnly: true,
			DomainNames:   json.RawMessage(`["` + generatedHost + `"]`),
			ForwardScheme: "http", ForwardHost: u.Hostname(), ForwardPort: upstreamPort,
			AccessListID:     &listID,
			AccessLogEnabled: true,
			RateLimitEnabled: true, RateLimitRequests: 1, RateLimitWindow: "1m",
			ErrorPages: json.RawMessage(`{"403":"` + generatedForbidden + `"}`),
		}},
		AccessLists: []models.AccessList{{
			ID: testAccessListID, Name: "Deny test client",
			Clients: []models.AccessListClient{{Address: generatedDenied + "/32", Directive: "deny"}},
		}},
		SecurityLogPath: logPath,
		AccessLog:       &AccessLogSettings{Path: filepath.Join(dir, "access.log"), MaxSizeMB: 10, MaxAgeDays: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	httpPort := freeTCPPort(t)
	body = moveToLoopback(t, body, httpPort, freeTCPPort(t))
	configPath := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	stdoutPath := filepath.Join(dir, "caddy.log")
	stdout, err := os.Create(stdoutPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "--config", configPath)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	cmd.Stdout, cmd.Stderr = stdout, stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		_ = stdout.Close()
		if t.Failed() {
			for _, path := range []string{configPath, stdoutPath, logPath} {
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Log(readErr)
					continue
				}
				t.Logf("%s:\n%s", filepath.Base(path), data)
			}
		}
	})
	endpoint := "http://127.0.0.1:" + strconv.Itoa(httpPort)
	waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(httpPort))
	client := &http.Client{Timeout: 2 * time.Second}
	request := func(path, clientIP string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = generatedHost
		req.Header.Set("X-Forwarded-For", clientIP)
		req.Header.Set("Authorization", "Bearer private-authorization")
		req.Header.Set("Cookie", "session=private-cookie")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(data)
	}

	if status, text := request("/forbidden?token=secret", generatedUpstreamIP); status != http.StatusForbidden || text != "upstream-forbidden" {
		t.Fatalf("upstream 403 = %d %q", status, text)
	}
	if status, _ := request("/limited", generatedLimited); status != http.StatusOK {
		t.Fatalf("first rate-limited request = %d, want 200", status)
	}
	if status, _ := request("/limited?token=secret", generatedLimited); status != http.StatusTooManyRequests {
		t.Fatalf("second rate-limited request = %d, want 429", status)
	}
	secret := strings.Repeat("a1", 16)
	status, text := request("/denied/"+secret+"?token=secret", generatedDenied)
	if status != http.StatusForbidden {
		t.Fatalf("access-list status = %d, want 403", status)
	}
	if text != "" {
		t.Fatalf("access-list refusal body = %q, want empty (not the custom 403 page)", text)
	}

	// Requests are sequential and the access-list refusal is last, so once its
	// record is in the file every earlier record is too.
	accessMsg := "posternproxy access_list " + strconv.Itoa(testAccessListID)
	waitSecurityLine(t, ctx, logPath, func(l securityLogLine) bool { return l.Msg == accessMsg })
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{secret, "token=secret", "private-authorization", "private-cookie", "remote_ip", "headers"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("security log contains %q", leak)
		}
	}
	page, err := accesslog.Read(filepath.Join(dir, "access.log"), accesslog.Query{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range page.Rows {
		if row.Status == 403 && ((row.Path == "/forbidden" && row.Reason != "Upstream") ||
			(row.Path != "/forbidden" && row.Reason != "")) {
			t.Fatalf("403 attribution = %+v", row)
		}
	}
	var access, limited, other []securityLogLine
	for _, line := range readSecurityLines(t, logPath) {
		switch {
		case line.Logger != "http.log.error.posternproxy":
			continue
		case line.Msg == accessMsg:
			access = append(access, line)
		case line.Status == http.StatusTooManyRequests:
			limited = append(limited, line)
		default:
			other = append(other, line)
		}
	}
	if len(access) != 1 || len(limited) != 1 || len(other) != 0 {
		t.Fatalf("records: access-list=%d rate-limit=%d other=%+v; want 1, 1 and none (an upstream 403 is not logged)", len(access), len(limited), other)
	}
	if access[0].Request.ClientIP != generatedDenied || limited[0].Request.ClientIP != generatedLimited {
		t.Fatalf("client addresses %q, %q", access[0].Request.ClientIP, limited[0].Request.ClientIP)
	}

	events, _, err := seclog.Consume(logPath, 0, secevent.BatchLimit)
	if err != nil {
		t.Fatal(err)
	}
	byCategory := map[string][]secevent.Event{}
	for _, event := range events {
		byCategory[event.Category] = append(byCategory[event.Category], event)
	}
	if len(events) != 2 || len(byCategory[secevent.CategoryAccessList]) != 1 || len(byCategory[secevent.CategoryRateLimit]) != 1 {
		t.Fatalf("reader events = %+v", events)
	}
	denied := byCategory[secevent.CategoryAccessList][0]
	if denied.ClientIP != generatedDenied || denied.Path != "/denied/[redacted]" || denied.Domain != generatedHost || denied.Reason != "Access list" {
		t.Fatalf("access-list event = %+v", denied)
	}
	rate := byCategory[secevent.CategoryRateLimit][0]
	if rate.ClientIP != generatedLimited || rate.Path != "/limited" || rate.Reason != "Rate limit" {
		t.Fatalf("rate-limit event = %+v", rate)
	}
}

// moveToLoopback rebinds the generated :80 server to a free loopback port and
// drops the :443 server, editing the JSON generically so no generated field
// is lost by a round trip through the typed structs.
func moveToLoopback(t *testing.T, body []byte, httpPort, adminPort int) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["admin"] = map[string]any{"listen": "127.0.0.1:" + strconv.Itoa(adminPort)}
	apps := cfg["apps"].(map[string]any)
	httpApp := apps["http"].(map[string]any)
	servers := httpApp["servers"].(map[string]any)
	delete(servers, "https")
	server := servers["http"].(map[string]any)
	server["listen"] = []string{"127.0.0.1:" + strconv.Itoa(httpPort)}
	server["automatic_https"] = map[string]any{"disable": true}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
