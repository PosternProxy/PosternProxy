//go:build integration

package caddy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddybuild"
)

// Slice 2 increment I2 (investigation): can the pinned Caddy write one access
// log per node for opted-in hosts only, with only the AC 12 fields, no query
// string, the trusted client address, optional masking at write (D1), and
// plain-text size-based rolling? The config is written by hand because the
// generator does not emit access logs yet (I3).

const (
	accessLoggedHost   = "logged.example.test"
	accessMaskedHost   = "masked.example.test"
	accessUnloggedHost = "unlogged.example.test"
	accessClientIP     = "203.0.113.10"
	accessMaskedIP     = "203.0.113.0"
	accessForgedIP     = "203.0.113.99"
	accessBody         = "access-ok"
)

// accessLogAllowedKeys is every key a record may carry: Caddy's constant
// level, ts, logger and msg, plus the AC 12 fields. Anything else is a leak.
var accessLogAllowedKeys = map[string]bool{
	"level": true, "ts": true, "logger": true, "msg": true,
	"request": true, "duration": true, "size": true, "status": true,
	"reason": true,
}

var accessLogAllowedRequestKeys = map[string]bool{
	"client_ip": true, "method": true, "host": true, "uri": true,
}

type accessRecord struct {
	Logger   string  `json:"logger"`
	Status   int     `json:"status"`
	Size     int     `json:"size"`
	Duration float64 `json:"duration"`
	Request  struct {
		ClientIP string `json:"client_ip"`
		Method   string `json:"method"`
		Host     string `json:"host"`
		URI      string `json:"uri"`
	} `json:"request"`
	raw map[string]json.RawMessage
}

func TestPinnedCaddyAccessLogEncoder(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	accessLog := filepath.Join(dir, "access.log")
	maskedLog := filepath.Join(dir, "access-masked.log")
	trustedPort, untrustedPort := freeTCPPort(t), freeTCPPort(t)
	cfg := accessLogConfig(trustedPort, untrustedPort, freeTCPPort(t), accessLog, maskedLog)
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	stdoutPath := filepath.Join(dir, "caddy.log")
	stdout, err := os.Create(stdoutPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
			for _, path := range []string{configPath, stdoutPath, accessLog, maskedLog} {
				if data, readErr := os.ReadFile(path); readErr == nil {
					t.Logf("%s:\n%.4000s", filepath.Base(path), data)
				}
			}
		}
	})
	trusted := "http://127.0.0.1:" + strconv.Itoa(trustedPort)
	untrusted := "http://127.0.0.1:" + strconv.Itoa(untrustedPort)
	waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(trustedPort))
	waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(untrustedPort))
	client := &http.Client{Timeout: 5 * time.Second}
	get := func(base, host, path, forwarded string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-Forwarded-For", forwarded)
		req.Header.Set("Authorization", "Bearer secret-header-value")
		req.Header.Set("Cookie", "session=secret-cookie-value")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	if status := get(trusted, accessLoggedHost, "/page?token=secret#frag", accessClientIP); status != http.StatusOK {
		t.Fatalf("logged host status = %d", status)
	}
	if status := get(trusted, accessLoggedHost, "/missing?x=1", accessClientIP); status != http.StatusNotFound {
		t.Fatalf("missing path status = %d", status)
	}
	get(trusted, accessUnloggedHost, "/page?token=secret", accessClientIP)
	get(untrusted, accessLoggedHost, "/forged?token=secret", accessForgedIP)
	get(trusted, accessMaskedHost, "/masked?token=secret", accessClientIP)
	get(trusted, accessLoggedHost, "/sentinel", accessClientIP)

	records := waitAccessRecords(t, ctx, accessLog, "/sentinel")
	byPath := map[string]accessRecord{}
	for _, r := range records {
		assertOnlyAccessFields(t, r)
		if strings.Contains(r.Request.URI, "?") {
			t.Fatalf("query string recorded: %q", r.Request.URI)
		}
		if r.Request.Host == accessUnloggedHost {
			t.Fatalf("a host without opt-in was logged: %+v", r)
		}
		byPath[r.Request.URI] = r
	}
	page, ok := byPath["/page"]
	if !ok || page.Status != http.StatusOK || page.Size != len(accessBody) || page.Request.Method != http.MethodGet ||
		page.Request.Host != accessLoggedHost || page.Request.ClientIP != accessClientIP || page.Duration < 0 {
		t.Fatalf("/page record = %+v (present %v)", page, ok)
	}
	if missing := byPath["/missing"]; missing.Status != http.StatusNotFound {
		t.Fatalf("/missing record = %+v", missing)
	}
	if forged := byPath["/forged"]; forged.Request.ClientIP != "127.0.0.1" {
		t.Fatalf("forged X-Forwarded-For from an untrusted peer recorded as %q, want the peer 127.0.0.1", forged.Request.ClientIP)
	}
	masked := waitAccessRecords(t, ctx, maskedLog, "/masked")
	if len(masked) != 1 || masked[0].Request.ClientIP != accessMaskedIP {
		t.Fatalf("masked records = %+v, want one with client_ip %s", masked, accessMaskedIP)
	}
	assertOnlyAccessFields(t, masked[0])

	// Access records must not also reach the default log (the journal on a node).
	if data, err := os.ReadFile(stdoutPath); err != nil {
		t.Fatal(err)
	} else if bytes.Contains(data, []byte("http.log.access")) {
		t.Fatal("access records were duplicated into Caddy's default log")
	}

	// Size-based rolling (1 MB here) leaves plain-text rolled files.
	long := "/" + strings.Repeat("r", 4000)
	for i := 0; i < 400; i++ {
		get(trusted, accessLoggedHost, long+strconv.Itoa(i), accessClientIP)
	}
	get(trusted, accessLoggedHost, "/after-roll", accessClientIP)
	waitAccessRecords(t, ctx, accessLog, "/after-roll")
	rolled, err := filepath.Glob(filepath.Join(dir, "access-*.log*"))
	if err != nil {
		t.Fatal(err)
	}
	rolled = withoutPath(rolled, maskedLog)
	if len(rolled) == 0 {
		names, _ := os.ReadDir(dir)
		t.Fatalf("no rolled access log after ~1.6 MB; dir: %v", names)
	}
	sort.Strings(rolled)
	for _, path := range rolled {
		if strings.HasSuffix(path, ".gz") {
			t.Fatalf("rolled file is compressed: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 0 || data[0] != '{' {
			t.Fatalf("rolled file %s is not plain JSON lines", path)
		}
	}
	t.Logf("rolled files: %v", rolled)
	t.Logf("sample record: %s", mustJSON(t, page.raw))
}

func assertOnlyAccessFields(t *testing.T, r accessRecord) {
	t.Helper()
	for key := range r.raw {
		if !accessLogAllowedKeys[key] {
			t.Fatalf("record carries %q, which AC 12 does not allow: %s", key, mustJSON(t, r.raw))
		}
	}
	var request map[string]json.RawMessage
	if err := json.Unmarshal(r.raw["request"], &request); err != nil {
		t.Fatal(err)
	}
	for key := range request {
		if !accessLogAllowedRequestKeys[key] {
			t.Fatalf("request carries %q, which AC 12 does not allow: %s", key, mustJSON(t, r.raw))
		}
	}
	for _, key := range []string{"ts", "duration", "size", "status", "request"} {
		if _, ok := r.raw[key]; !ok {
			t.Fatalf("record lacks %q: %s", key, mustJSON(t, r.raw))
		}
	}
}

func accessLogConfig(trustedPort, untrustedPort, adminPort int, accessLog, maskedLog string) map[string]any {
	encoder := func(mask bool) map[string]any {
		fields := map[string]any{
			"request>remote_ip":   map[string]any{"filter": "delete"},
			"request>remote_port": map[string]any{"filter": "delete"},
			"request>proto":       map[string]any{"filter": "delete"},
			"request>headers":     map[string]any{"filter": "delete"},
			"request>tls":         map[string]any{"filter": "delete"},
			"request>uri":         map[string]any{"filter": "regexp", "regexp": `\?.*$`, "value": ""},
			"bytes_read":          map[string]any{"filter": "delete"},
			"user_id":             map[string]any{"filter": "delete"},
			"resp_headers":        map[string]any{"filter": "delete"},
		}
		if mask {
			fields["request>client_ip"] = map[string]any{"filter": "ip_mask", "ipv4_cidr": 24, "ipv6_cidr": 48}
		}
		return map[string]any{"format": "filter", "wrap": map[string]any{"format": "json"}, "fields": fields}
	}
	sink := func(logger, path string, mask bool) map[string]any {
		return map[string]any{
			"include": []string{"http.log.access." + logger},
			"encoder": encoder(mask),
			"writer": map[string]any{
				"output": "file", "filename": filepath.ToSlash(path), "mode": "0644",
				// Caddy gzips rolled files unless told otherwise; the reader
				// pages through rolled files, so they stay plain text.
				"roll_size_mb": 1, "roll_keep": 2, "roll_keep_days": 7, "roll_compression": "none",
			},
		}
	}
	hostRoute := func(host string) map[string]any {
		return map[string]any{
			"match": []any{map[string]any{"host": []string{host}}},
			"handle": []any{map[string]any{"handler": "subroute", "routes": []any{
				map[string]any{
					"match":    []any{map[string]any{"path": []string{"/missing"}}},
					"handle":   []any{map[string]any{"handler": "static_response", "status_code": http.StatusNotFound}},
					"terminal": true,
				},
				map[string]any{"handle": []any{map[string]any{"handler": "static_response", "status_code": http.StatusOK, "body": accessBody}}},
			}}},
			"terminal": true,
		}
	}
	routes := []any{hostRoute(accessLoggedHost), hostRoute(accessMaskedHost), hostRoute(accessUnloggedHost)}
	server := func(port int, trust bool, names map[string]any) map[string]any {
		s := map[string]any{
			"listen":          []string{"127.0.0.1:" + strconv.Itoa(port)},
			"automatic_https": map[string]any{"disable": true},
			"routes":          routes,
			"logs":            map[string]any{"logger_names": names, "skip_unmapped_hosts": true},
		}
		if trust {
			s["trusted_proxies"] = map[string]any{"source": "static", "ranges": []string{"127.0.0.1/32"}}
			s["trusted_proxies_strict"] = 1
			s["client_ip_headers"] = []string{"X-Forwarded-For"}
		}
		return s
	}
	return map[string]any{
		"admin": map[string]any{"listen": "127.0.0.1:" + strconv.Itoa(adminPort)},
		"logging": map[string]any{"logs": map[string]any{
			"default": map[string]any{"exclude": []string{"http.log.access"}},
			"access":  sink("access", accessLog, false),
			"masked":  sink("masked", maskedLog, true),
		}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
			"trusting": server(trustedPort, true, map[string]any{
				accessLoggedHost: []string{"access"}, accessMaskedHost: []string{"masked"},
			}),
			"untrusting": server(untrustedPort, false, map[string]any{accessLoggedHost: []string{"access"}}),
		}}},
	}
}

func waitAccessRecords(t *testing.T, ctx context.Context, path, untilURI string) []accessRecord {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		records := readAccessRecords(t, path)
		for _, r := range records {
			if r.Request.URI == untilURI {
				return records
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("record for %s did not appear in %s", untilURI, filepath.Base(path))
	return nil
}

func readAccessRecords(t *testing.T, path string) []accessRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var records []accessRecord
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var r accessRecord
		if json.Unmarshal(raw, &r) != nil || json.Unmarshal(raw, &r.raw) != nil {
			break // a record still being written is read on the next poll
		}
		records = append(records, r)
	}
	return records
}

func withoutPath(paths []string, drop string) []string {
	out := paths[:0]
	for _, p := range paths {
		if filepath.Clean(p) != filepath.Clean(drop) {
			out = append(out, p)
		}
	}
	return out
}

// TestPinnedCaddyAccessLogRollsByAge proves roll_interval on the pinned Caddy:
// a quiet log that never reaches its size still rolls, so roll_keep_days can
// delete old rows. The generator rolls daily; this uses one second.
func TestPinnedCaddyAccessLogRollsByAge(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	accessLog := filepath.Join(dir, "access.log")
	port := freeTCPPort(t)
	cfg := accessLogConfig(port, freeTCPPort(t), freeTCPPort(t), accessLog, filepath.Join(dir, "access-masked.log"))
	sinks := cfg["logging"].(map[string]any)["logs"].(map[string]any)
	sinks["access"].(map[string]any)["writer"].(map[string]any)["roll_interval"] = "1s"
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "--config", configPath)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(port))
	client := &http.Client{Timeout: 2 * time.Second}
	get := func(path string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = accessLoggedHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	get("/before")
	waitAccessRecords(t, ctx, accessLog, "/before")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(1200 * time.Millisecond)
		get("/after")
		rolled, err := filepath.Glob(filepath.Join(dir, "access-2*.log"))
		if err != nil {
			t.Fatal(err)
		}
		if len(rolled) > 0 {
			t.Logf("rolled by age: %v", rolled)
			return
		}
	}
	t.Fatal("the access log did not roll by age with roll_interval 1s")
}
