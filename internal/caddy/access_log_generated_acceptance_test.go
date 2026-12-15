//go:build integration

package caddy

import (
	"bytes"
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
)

// TestPinnedCaddyGeneratedAccessLog runs the generator's own access-log
// configuration (I3) on the pinned Caddy: exact and wildcard domains of an
// opted-in host are logged, a host without opt-in is not, an IPv6 client
// address is masked to /48 when masking is on, and the shared reader turns
// the file Caddy wrote into rows with only the listed fields.
func TestPinnedCaddyGeneratedAccessLog(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exact" {
			w.WriteHeader(http.StatusForbidden)
		}
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	host := func(id int64, domains string, logged bool) models.ProxyHost {
		return models.ProxyHost{
			ID: id, CaddyID: "access_generated_" + strconv.FormatInt(id, 10), Enabled: true, HTTPOnly: true,
			DomainNames:   json.RawMessage(domains),
			ForwardScheme: "http", ForwardHost: u.Hostname(), ForwardPort: port,
			AccessLogEnabled: logged,
		}
	}
	dir := t.TempDir()
	logPath := filepath.ToSlash(filepath.Join(dir, accesslog.LogFileName))
	cfg, err := BuildFullConfig(&BuildInput{
		TrustedProxies: []string{"127.0.0.1/32"},
		ProxyHosts: []models.ProxyHost{
			host(1, `["logged.example.test","*.wild.example.test"]`, true),
			host(2, `["quiet.example.test"]`, false),
		},
		AccessLog: &AccessLogSettings{Path: logPath, MaxSizeMB: 10, MaxAgeDays: 1, MaskClientIP: true},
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
				if data, readErr := os.ReadFile(path); readErr == nil {
					t.Logf("%s:\n%.4000s", filepath.Base(path), data)
				}
			}
		}
	})
	endpoint := "http://127.0.0.1:" + strconv.Itoa(httpPort)
	waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(httpPort))
	client := &http.Client{Timeout: 2 * time.Second}
	get := func(hostName, path, forwarded string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = hostName
		req.Header.Set("X-Forwarded-For", forwarded)
		req.Header.Set("Authorization", "Bearer secret-header-value")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s%s = %d", hostName, path, resp.StatusCode)
		}
	}
	get("logged.example.test", "/exact?token=secret", "203.0.113.10")
	secret := strings.Repeat("a1", 16)
	get("a.wild.example.test", "/wild/"+secret+"/"+secret+"?private-query", "2001:db8:1:2::10")
	get("quiet.example.test", "/quiet", "203.0.113.10")
	get("logged.example.test", "/sentinel", "203.0.113.10")

	var page accesslog.Page
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		page, err = accesslog.Read(logPath, accesslog.Query{})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Rows) > 0 && page.Rows[0].Path == "/sentinel" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	byPath := map[string]accesslog.Row{}
	for _, row := range page.Rows {
		byPath[row.Path] = row
	}
	if len(page.Rows) != 3 {
		t.Fatalf("rows = %+v, want /exact, /wild and /sentinel only", page.Rows)
	}
	if r := byPath["/exact"]; r.Host != "logged.example.test" || r.ClientIP != "203.0.113.0" || r.Status != 403 || r.Reason != "Upstream" || r.Bytes != int64(len("upstream-ok")) {
		t.Fatalf("/exact row = %+v", r)
	}
	if r := byPath["/wild/[redacted]/[redacted]"]; r.Host != "a.wild.example.test" || r.ClientIP != "2001:db8:1::" {
		t.Fatalf("/wild row (wildcard domain, IPv6 masked to /48) = %+v", r)
	}
	raw, err := os.ReadFile(filepath.FromSlash(logPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"secret-header-value", "token=secret", "quiet.example.test", "remote_ip", secret, "private-query"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("access log contains %q:\n%s", leak, raw)
		}
	}
	if data, err := os.ReadFile(stdoutPath); err == nil && bytes.Contains(data, []byte(accesslog.LoggerName)) {
		t.Fatal("access records reached Caddy's default log")
	}
}
