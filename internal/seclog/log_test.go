package seclog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
)

// Lines below follow the records the pinned Caddy wrote in the refusal-logging
// spike (http.log.error at DEBUG, request.client_ip trusted, request.uri with
// the query string, every header) and the certmagic messages of
// github.com/caddyserver/certmagic v0.25.6, which the pinned Caddy v2.11.9
// logs under tls.obtain and tls.renew.

const (
	spikeTS       = 1_765_531_800.5
	accessListMsg = "posternproxy access_list 42"
)

func errorLine(t *testing.T, msg string, status int, trace, host, uri, clientIP string) string {
	t.Helper()
	line := map[string]any{
		"level":  "debug",
		"ts":     spikeTS,
		"logger": "http.log.error",
		"msg":    msg,
		"request": map[string]any{
			"remote_ip":   "127.0.0.1",
			"remote_port": "51514",
			"client_ip":   clientIP,
			"proto":       "HTTP/1.1",
			"method":      "GET",
			"host":        host,
			"uri":         uri,
			"headers": map[string][]string{
				"User-Agent":      {"Go-http-client/1.1"},
				"X-Forwarded-For": {clientIP},
				"Cookie":          {"session=cookie-value-must-not-leak"},
				"Authorization":   {"Bearer header-value-must-not-leak"},
				"Accept-Encoding": {"gzip"},
			},
		},
		"duration":  0.000123,
		"status":    status,
		"err_id":    "x7k2m9p4q",
		"err_trace": trace,
	}
	body, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func accessListLine(t *testing.T, host, uri, clientIP string) string {
	return errorLine(t, accessListMsg, 403, "caddyhttp.StaticError.ServeHTTP (staticerror.go:108)", host, uri, clientIP)
}

func rateLimitLine(t *testing.T, host, uri, clientIP string) string {
	trace := "caddy-ratelimit.(*Handler).rateLimitExceeded (handler.go:241)"
	return errorLine(t, "{id=x7k2m9p4q} "+trace+": HTTP 429", 429, trace, host, uri, clientIP)
}

func tlsLine(t *testing.T, logger, level, msg string, fields map[string]any) string {
	t.Helper()
	line := map[string]any{"level": level, "ts": spikeTS, "logger": logger, "msg": msg}
	for k, v := range fields {
		line[k] = v
	}
	body, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func spikeTime() time.Time {
	return time.Unix(1_765_531_800, int64(0.5*float64(time.Second))).UTC()
}

func mustParse(t *testing.T, line string) secevent.Event {
	t.Helper()
	event, ok := ParseLine(line, time.Now())
	if !ok {
		t.Fatalf("line was not parsed: %s", line)
	}
	if _, valid := secevent.Sanitize(event); !valid {
		t.Fatalf("parsed event does not pass secevent.Sanitize: %+v", event)
	}
	return event
}

func assertNoHeaderValues(t *testing.T, event secevent.Event) {
	t.Helper()
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"cookie-value-must-not-leak", "header-value-must-not-leak", "Go-http-client", "gzip", "token=", "secret", "127.0.0.1", "x7k2m9p4q"} {
		if strings.Contains(string(body), leaked) {
			t.Fatalf("event carries %q: %s", leaked, body)
		}
	}
}

func TestParseAccessListRefusal(t *testing.T) {
	event := mustParse(t, accessListLine(t, "Security.Example.Test:8443", "/denied?token=secret", "203.0.113.10"))
	if event.Category != secevent.CategoryAccessList || event.Outcome != secevent.OutcomeDenied {
		t.Fatalf("classification = %s/%s", event.Category, event.Outcome)
	}
	if event.Domain != "security.example.test" || event.Path != "/denied" || event.ClientIP != "203.0.113.10" {
		t.Fatalf("request fields = %+v", event)
	}
	if event.Reason != "Access list" {
		t.Fatalf("reason = %q, want %q", event.Reason, "Access list")
	}
	if !containsToken(event.Detail, "42") {
		t.Fatalf("detail %q does not name access list 42", event.Detail)
	}
	if !event.ObservedAt.Equal(spikeTime()) {
		t.Fatalf("observed = %s, want %s", event.ObservedAt, spikeTime())
	}
	assertNoHeaderValues(t, event)
}

func TestParseRateLimitRefusal(t *testing.T) {
	event := mustParse(t, rateLimitLine(t, "app.example.com", "/limited?token=secret", "2001:db8::7"))
	if event.Category != secevent.CategoryRateLimit || event.Outcome != secevent.OutcomeDenied {
		t.Fatalf("classification = %s/%s", event.Category, event.Outcome)
	}
	if event.Reason != "Rate limit" {
		t.Fatalf("reason = %q, want %q", event.Reason, "Rate limit")
	}
	if event.Domain != "app.example.com" || event.Path != "/limited" || event.ClientIP != "2001:db8::7" {
		t.Fatalf("request fields = %+v", event)
	}
	assertNoHeaderValues(t, event)
}

func TestParseRequestFieldEdges(t *testing.T) {
	redacted := mustParse(t, accessListLine(t, "app.example.com", "/reset/0123456789abcdef0123456789abcdef?code=1", "198.51.100.4"))
	if redacted.Path != "/reset/"+secevent.RedactedSegment {
		t.Fatalf("secret-looking segment kept: %q", redacted.Path)
	}
	bare := mustParse(t, accessListLine(t, "[2001:db8::1]:443", "/", "198.51.100.4"))
	if bare.Domain != "" || bare.Path != "/" {
		t.Fatalf("address host = %+v, want an empty domain", bare)
	}
	root := mustParse(t, accessListLine(t, "app.example.com", "?only=query", "198.51.100.4"))
	if root.Path != "/" {
		t.Fatalf("query-only uri path = %q, want /", root.Path)
	}
	mapped := mustParse(t, accessListLine(t, "app.example.com", "/", "::ffff:192.0.2.8"))
	if mapped.ClientIP != "192.0.2.8" {
		t.Fatalf("mapped client = %q", mapped.ClientIP)
	}
}

func TestParseIgnoresOtherRecords(t *testing.T) {
	waf := `{"level":"error","ts":1765531800.5,"logger":"http.handlers.waf","msg":"Coraza: Warning. [id \"942100\"] [uri \"/search\"] [unique_id \"app.example.com\"]"}`
	for name, line := range map[string]string{
		"upstream 502": errorLine(t, "dial tcp 192.0.2.9:8080: connect: connection refused", 502,
			"reverseproxy.statusError (reverseproxy.go:1390)", "app.example.com", "/", "203.0.113.10"),
		"other error handler": errorLine(t, "posternproxy sentinel", 410,
			"caddyhttp.StaticError.ServeHTTP (staticerror.go:108)", "app.example.com", "/sentinel", "203.0.113.10"),
		"access-list message with another status": errorLine(t, accessListMsg, 500,
			"caddyhttp.StaticError.ServeHTTP (staticerror.go:108)", "app.example.com", "/", "203.0.113.10"),
		"429 from another module": errorLine(t, "HTTP 429", 429,
			"caddyhttp.StaticError.ServeHTTP (staticerror.go:108)", "app.example.com", "/", "203.0.113.10"),
		"access log":        strings.Replace(accessListLine(t, "app.example.com", "/", "203.0.113.10"), `"http.log.error"`, `"http.log.access.log0"`, 1),
		"waf":               waf,
		"malformed json":    `{"level":"debug","logger":"http.log.error","msg":"posternproxy access_list 42"`,
		"empty":             "",
		"not json":          "posternproxy access_list 42",
		"lock acquired":     tlsLine(t, "tls.obtain", "info", "lock acquired", map[string]any{"identifier": "app.example.com"}),
		"obtaining":         tlsLine(t, "tls.obtain", "info", "obtaining certificate", map[string]any{"identifier": "app.example.com"}),
		"already in store":  tlsLine(t, "tls.obtain", "info", "certificate already exists in storage", map[string]any{"identifier": "app.example.com"}),
		"releasing lock":    tlsLine(t, "tls.obtain", "info", "releasing lock", map[string]any{"identifier": "app.example.com"}),
		"cache maintenance": tlsLine(t, "tls.cache.maintenance", "info", "started background certificate maintenance", nil),
	} {
		if event, ok := ParseLine(line, time.Now()); ok {
			t.Errorf("%s produced an event: %+v", name, event)
		}
	}
}

func TestParseSelfModeCertificateAttempts(t *testing.T) {
	issuer := "acme-v02.api.letsencrypt.org-directory"
	obtained := mustParse(t, tlsLine(t, "tls.obtain", "info", "certificate obtained successfully",
		map[string]any{"identifier": "App.Example.com", "issuer": issuer}))
	renewed := mustParse(t, tlsLine(t, "tls.renew", "info", "certificate renewed successfully",
		map[string]any{"identifier": "app.example.com", "issuer": issuer}))
	for name, event := range map[string]secevent.Event{"obtained": obtained, "renewed": renewed} {
		if event.Category != secevent.CategoryCertificate || event.Outcome != secevent.OutcomeSucceeded {
			t.Fatalf("%s classification = %s/%s", name, event.Category, event.Outcome)
		}
		if event.Domain != "app.example.com" || event.ClientIP != "" || event.Path != "" {
			t.Fatalf("%s fields = %+v", name, event)
		}
		if !event.ObservedAt.Equal(spikeTime()) {
			t.Fatalf("%s observed = %s", name, event.ObservedAt)
		}
	}

	problem := "HTTP 403 urn:ietf:params:acme:error:unauthorized - 203.0.113.5: Invalid response from " +
		"http://app.example.com/.well-known/acme-challenge/k3Jd9xQ: 404\n" + strings.Repeat("detail ", 80)
	failed := mustParse(t, tlsLine(t, "tls.obtain", "error", "could not get certificate from issuer",
		map[string]any{"identifier": "app.example.com", "issuer": issuer, "error": problem}))
	if failed.Category != secevent.CategoryCertificate || failed.Outcome != secevent.OutcomeFailed || failed.Domain != "app.example.com" {
		t.Fatalf("failed attempt = %+v", failed)
	}
	if failed.Reason == "" || len(failed.Reason) > secevent.MaxReasonLength || strings.ContainsAny(failed.Reason, "\r\n\t") {
		t.Fatalf("failure reason not sanitized: %q", failed.Reason)
	}
	renewFailed := mustParse(t, tlsLine(t, "tls.renew", "error", "could not get certificate from issuer",
		map[string]any{"identifier": "app.example.com", "issuer": issuer, "error": "HTTP 429 urn:ietf:params:acme:error:rateLimited - too many certificates"}))
	if renewFailed.Outcome != secevent.OutcomeFailed || renewFailed.Reason != secevent.CertificateFailureReason {
		t.Fatalf("renewal failure = %+v", renewFailed)
	}

	// certmagic follows each failed attempt with a retry notice that carries no
	// new result; counting it would record the same attempt twice.
	for _, msg := range []string{"will retry", "final attempt; giving up"} {
		line := tlsLine(t, "tls.obtain", "error", msg, map[string]any{
			"error": "[app.example.com] Obtain: [app.example.com] solving challenge: " + problem, "attempt": 1,
			"retrying_in": 60, "elapsed": 2.5, "max_duration": 2592000,
		})
		if event, ok := ParseLine(line, time.Now()); ok {
			t.Fatalf("%q produced a second event for one attempt: %+v", msg, event)
		}
	}
}

func TestConsumeFollowsOffsetAcrossMixedRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFileName)
	access := accessListLine(t, "app.example.com", "/a?x=1", "203.0.113.10")
	upstream := errorLine(t, "dial tcp 192.0.2.9:8080: connect: connection refused", 502,
		"reverseproxy.statusError (reverseproxy.go:1390)", "app.example.com", "/", "203.0.113.10")
	limited := rateLimitLine(t, "app.example.com", "/b", "203.0.113.11")
	body := access + "\n" + upstream + "\n" + limited + "\n"
	if err := os.WriteFile(path, []byte(body+`{"level":"debug","logger":"http.log.err`), 0o644); err != nil {
		t.Fatal(err)
	}

	events, next, err := Consume(path, 0, secevent.BatchLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Category != secevent.CategoryAccessList || events[1].Category != secevent.CategoryRateLimit {
		t.Fatalf("events = %+v", events)
	}
	if next != int64(len(body)) {
		t.Fatalf("next = %d, want %d (the partial line stays for the next read)", next, len(body))
	}
	first, afterFirst, err := Consume(path, 0, 1)
	if err != nil || len(first) != 1 || afterFirst != int64(len(access)+1) {
		t.Fatalf("limited read = %+v next=%d err=%v", first, afterFirst, err)
	}
	rest, end, err := Consume(path, afterFirst, secevent.BatchLimit)
	if err != nil || len(rest) != 1 || rest[0].Category != secevent.CategoryRateLimit || end != next {
		t.Fatalf("resumed read = %+v end=%d err=%v", rest, end, err)
	}

	if err := os.WriteFile(path, []byte(access+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reset, resetEnd, err := Consume(path, next, secevent.BatchLimit)
	if err != nil || len(reset) != 1 || resetEnd != int64(len(access)+1) {
		t.Fatalf("after truncation = %+v end=%d err=%v", reset, resetEnd, err)
	}

	missing, missingNext, err := Consume(filepath.Join(t.TempDir(), "absent.log"), 7, secevent.BatchLimit)
	if err != nil || len(missing) != 0 || missingNext != 7 {
		t.Fatalf("missing file = %+v next=%d err=%v", missing, missingNext, err)
	}
}

func TestConsumeCapsOneRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFileName)
	var b strings.Builder
	for range secevent.BatchLimit + 20 {
		b.WriteString(accessListLine(t, "app.example.com", "/", "203.0.113.10"))
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	events, next, err := Consume(path, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != secevent.BatchLimit || next >= int64(b.Len()) {
		t.Fatalf("one read returned %d events and stopped at %d of %d", len(events), next, b.Len())
	}
}

func TestOffsetStoredBesideTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), LogFileName)
	if offset, err := ReadOffset(path); err != nil || offset != 0 {
		t.Fatalf("missing offset = %d err=%v", offset, err)
	}
	if err := WriteOffset(path, 1234); err != nil {
		t.Fatal(err)
	}
	if offset, err := ReadOffset(path); err != nil || offset != 1234 {
		t.Fatalf("offset = %d err=%v", offset, err)
	}
	if err := WriteOffset(path, -1); err == nil {
		t.Fatal("negative offset accepted")
	}
}

func TestLogPaths(t *testing.T) {
	if !strings.HasPrefix(RemoteLogPath, "/") || !strings.HasSuffix(RemoteLogPath, "/"+LogFileName) {
		t.Fatalf("remote path = %q", RemoteLogPath)
	}
	t.Setenv(EnvLog, "")
	dataDir := t.TempDir()
	if got := ControllerLogPath(dataDir); got != RemoteLogPath && got != filepath.ToSlash(filepath.Join(dataDir, LogFileName)) {
		t.Fatalf("controller path = %q", got)
	}
	override := filepath.ToSlash(filepath.Join(t.TempDir(), "custom-security.log"))
	t.Setenv(EnvLog, override)
	if got := ControllerLogPath(dataDir); got != override {
		t.Fatalf("controller override = %q", got)
	}
	if got := AgentLogPath(); got != override {
		t.Fatalf("agent override = %q", got)
	}

	config := []byte(`{"logging":{"logs":{"security":{"writer":{"filename":"` + RemoteLogPath + `"}}}}}`)
	aligned := AlignLogPath(config, override)
	if !strings.Contains(string(aligned), `"filename":"`+override+`"`) || strings.Contains(string(aligned), RemoteLogPath) {
		t.Fatalf("aligned config = %s", aligned)
	}
	if got := AlignLogPath(config, `C:\bad"path`); string(got) != string(config) {
		t.Fatalf("unsafe replacement applied: %s", got)
	}
}

func containsToken(text, token string) bool {
	for _, field := range strings.FieldsFunc(text, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}) {
		if field == token {
			return true
		}
	}
	return false
}
