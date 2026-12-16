//go:build integration

package caddy

import (
	"bufio"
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

	"github.com/posternproxy/posternproxy/internal/caddybuild"
)

const (
	securityLogHost     = "security.example.test"
	securityLogClientIP = "203.0.113.10"
	accessListMessage   = "posternproxy access_list 7"
	sentinelMessage     = "posternproxy sentinel"
)

type securityLogLine struct {
	Level    string `json:"level"`
	Logger   string `json:"logger"`
	Msg      string `json:"msg"`
	Status   int    `json:"status"`
	ErrTrace string `json:"err_trace"`
	Request  struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Method   string              `json:"method"`
		Host     string              `json:"host"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

// TestPinnedCaddySecurityLog proves, on the pinned Caddy and without a custom
// module, that an access-list refusal written with the built-in error handler
// and a rate-limit rejection each produce one http.log.error record carrying
// the trusted client address, while an upstream 403 produces none. The config
// is written by hand because the generator does not emit it yet.
func TestPinnedCaddySecurityLog(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "upstream-forbidden")
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	securityLog := filepath.Join(dir, "security.log")
	httpPort := freeTCPPort(t)
	cfg := securityLogConfig(httpPort, freeTCPPort(t), u.Host, securityLog)
	configPath := filepath.Join(dir, "caddy.json")
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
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
			for _, path := range []string{stdoutPath, securityLog} {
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

	status, denyBody := forwardedRequest(t, ctx, client, endpoint+"/denied?token=secret")
	if status != http.StatusForbidden {
		t.Fatalf("access-list status = %d, want 403", status)
	}
	if len(denyBody) != 0 {
		t.Fatalf("access-list body = %q, want empty", denyBody)
	}
	denied := waitSecurityLine(t, ctx, securityLog, func(l securityLogLine) bool { return l.Msg == accessListMessage })

	if status, _ := forwardedRequest(t, ctx, client, endpoint+"/limited?token=secret"); status != http.StatusOK {
		t.Fatalf("first rate-limited status = %d, want 200", status)
	}
	if status, _ := forwardedRequest(t, ctx, client, endpoint+"/limited?token=secret"); status != http.StatusTooManyRequests {
		t.Fatalf("second rate-limited status = %d, want 429", status)
	}
	limited := waitSecurityLine(t, ctx, securityLog, func(l securityLogLine) bool { return l.Status == http.StatusTooManyRequests })

	status, upstreamBody := forwardedRequest(t, ctx, client, endpoint+"/upstream?token=secret")
	if status != http.StatusForbidden || string(upstreamBody) != "upstream-forbidden" {
		t.Fatalf("upstream response = %d %q", status, upstreamBody)
	}
	// Requests are sequential, so once the sentinel's record is written any
	// record for the upstream 403 would already be in the file.
	forwardedRequest(t, ctx, client, endpoint+"/sentinel")
	waitSecurityLine(t, ctx, securityLog, func(l securityLogLine) bool { return l.Msg == sentinelMessage })

	lines := readSecurityLines(t, securityLog)
	var accessLines, rateLines, other []securityLogLine
	for _, line := range lines {
		switch {
		case line.Msg == sentinelMessage:
		case line.Msg == accessListMessage:
			accessLines = append(accessLines, line)
		case line.Status == http.StatusTooManyRequests:
			rateLines = append(rateLines, line)
		default:
			other = append(other, line)
		}
	}
	if len(accessLines) != 1 {
		t.Fatalf("access-list records = %d, want 1", len(accessLines))
	}
	if len(rateLines) != 1 {
		t.Fatalf("rate-limit records = %d, want 1", len(rateLines))
	}
	if len(other) != 0 {
		t.Fatalf("unexpected records (an upstream 403 must not be logged): %+v", other)
	}

	t.Logf("access-list record: %+v", denied)
	t.Logf("rate-limit record: %+v", limited)
	for name, line := range map[string]securityLogLine{"access list": denied, "rate limit": limited} {
		if line.Logger != "http.log.error" || line.Level != "debug" {
			t.Fatalf("%s logger=%q level=%q", name, line.Logger, line.Level)
		}
		if line.Request.ClientIP != securityLogClientIP || line.Request.RemoteIP != "127.0.0.1" {
			t.Fatalf("%s client_ip=%q remote_ip=%q", name, line.Request.ClientIP, line.Request.RemoteIP)
		}
		if line.Request.Host != securityLogHost || line.Request.Method != http.MethodGet {
			t.Fatalf("%s host=%q method=%q", name, line.Request.Host, line.Request.Method)
		}
	}
	if denied.Status != http.StatusForbidden {
		t.Fatalf("access-list status field = %d", denied.Status)
	}
	// caddy-ratelimit's message embeds a random error id, so the reader must
	// classify it by status and err_trace rather than by message text.
	if limited.Msg == accessListMessage || strings.Contains(limited.Msg, "access_list") {
		t.Fatalf("rate-limit message %q is not distinguishable from an access-list refusal", limited.Msg)
	}
	if !strings.HasPrefix(limited.ErrTrace, "caddy-ratelimit.") {
		t.Fatalf("rate-limit err_trace = %q", limited.ErrTrace)
	}
	// Caddy logs the raw request URI and the request headers. The node's
	// reader must keep only the path (dropping the query string and fragment)
	// and must not copy any header into an event.
	if denied.Request.URI != "/denied?token=secret" || limited.Request.URI != "/limited?token=secret" {
		t.Fatalf("logged URIs = %q, %q", denied.Request.URI, limited.Request.URI)
	}
	if got := denied.Request.Headers["X-Forwarded-For"]; len(got) != 1 || got[0] != securityLogClientIP {
		t.Fatalf("logged X-Forwarded-For = %v", got)
	}
}

func securityLogConfig(httpPort, adminPort int, upstream, logPath string) map[string]any {
	terminal := func(path string, handlers ...map[string]any) map[string]any {
		return map[string]any{
			"match":    []any{map[string]any{"path": []string{path}}},
			"handle":   handlers,
			"terminal": true,
		}
	}
	errorHandler := func(status int, message string) map[string]any {
		return map[string]any{"handler": "error", "status_code": status, "error": message}
	}
	routes := []any{
		terminal("/denied", errorHandler(http.StatusForbidden, accessListMessage)),
		terminal("/limited",
			map[string]any{
				"handler": "rate_limit",
				"rate_limits": map[string]any{
					"proxy_host_7": map[string]any{"key": "{http.vars.client_ip}", "window": "1m", "max_events": 1},
				},
			},
			map[string]any{"handler": "static_response", "status_code": http.StatusOK, "body": "ok"},
		),
		terminal("/upstream", map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": []any{map[string]any{"dial": upstream}},
		}),
		terminal("/sentinel", errorHandler(http.StatusGone, sentinelMessage)),
	}
	return map[string]any{
		"admin": map[string]any{"listen": "127.0.0.1:" + strconv.Itoa(adminPort)},
		"logging": map[string]any{
			"logs": map[string]any{
				"security": map[string]any{
					"writer":  map[string]any{"output": "file", "filename": filepath.ToSlash(logPath)},
					"encoder": map[string]any{"format": "json"},
					"level":   "DEBUG",
					"include": []string{"http.log.error"},
				},
			},
		},
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"spike": map[string]any{
						"listen":                 []string{"127.0.0.1:" + strconv.Itoa(httpPort)},
						"automatic_https":        map[string]any{"disable": true},
						"trusted_proxies":        map[string]any{"source": "static", "ranges": []string{"127.0.0.1/32"}},
						"trusted_proxies_strict": 1,
						"client_ip_headers":      []string{"X-Forwarded-For"},
						"routes": []any{map[string]any{
							"match":    []any{map[string]any{"host": []string{securityLogHost}}},
							"handle":   []any{map[string]any{"handler": "subroute", "routes": routes}},
							"terminal": true,
						}},
					},
				},
			},
		},
	}
}

func forwardedRequest(t *testing.T, ctx context.Context, client *http.Client, rawURL string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = securityLogHost
	req.Header.Set("X-Forwarded-For", securityLogClientIP)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

func waitSecurityLine(t *testing.T, ctx context.Context, path string, want func(securityLogLine) bool) securityLogLine {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		for _, line := range readSecurityLines(t, path) {
			if want(line) {
				return line
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("expected http.log.error record did not appear")
	return securityLogLine{}
}

func readSecurityLines(t *testing.T, path string) []securityLogLine {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var lines []securityLogLine
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var line securityLogLine
		if err := json.Unmarshal(raw, &line); err != nil {
			// A record still being written is retried on the next poll.
			break
		}
		lines = append(lines, line)
	}
	return lines
}
