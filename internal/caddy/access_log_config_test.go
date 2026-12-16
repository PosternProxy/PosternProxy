package caddy

import (
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// The access logger the generated server logs map hosts to. The sink includes
// accesslog.LoggerName, which is "http.log.access." + this name.
const accessLoggerShortName = "posternproxy"

const controllerAccessLogPath = "/opt/posternproxy/data/access.log"

// accessLogFieldsDeleted are the request and response fields AC 12 keeps out
// of the access log; the pinned-Caddy trial deleted exactly these.
var accessLogFieldsDeleted = []string{
	"request>remote_ip", "request>remote_port", "request>proto", "request>headers",
	"request>tls", "bytes_read", "user_id", "resp_headers",
}

// accessLogInput is a realistic server: a plain proxy host, an HTTP-only one,
// a WAF host, a host behind an access list, a redirect, a parked domain, a
// disabled host and a TLS-passthrough host, with WAF and security sinks.
func accessLogInput() *BuildInput {
	plain := testProxyHost("app.example.com")
	plain.ID, plain.CaddyID = 1, "proxy_host_1"
	plain.DomainNames = json.RawMessage(`["app.example.com","www.app.example.com"]`)

	httpOnly := testProxyHost("plain.example.com")
	httpOnly.ID, httpOnly.CaddyID = 2, "proxy_host_2"
	httpOnly.HTTPOnly = true

	wafHost := testProxyHost("waf.example.com")
	wafHost.ID, wafHost.CaddyID = 3, "proxy_host_3"
	wafHost.WAFEnabled = true
	wafHost.WAFMode = models.WAFModeBlocking

	listed := hostWithAccessList("office.example.com")
	listed.ID, listed.CaddyID = 4, "proxy_host_4"

	disabled := testProxyHost("off.example.com")
	disabled.ID, disabled.CaddyID = 5, "proxy_host_5"
	disabled.Enabled = false

	passthrough := models.ProxyHost{
		ID: 6, ServerID: 1, CaddyID: "proxy_host_6", Enabled: true, TLSPassthrough: true,
		DomainNames: json.RawMessage(`["pass.example.com"]`),
		ForwardHost: "192.168.1.20", ForwardPort: 8443,
	}

	redirect := testRedirectionHost("old.example.com")
	redirect.ID, redirect.CaddyID = 7, "redirection_host_7"

	disabledRedirect := testRedirectionHost("gone.example.com")
	disabledRedirect.ID, disabledRedirect.CaddyID = 8, "redirection_host_8"
	disabledRedirect.Enabled = false

	parked := models.DeadHost{
		ID: 9, ServerID: 1, CaddyID: "dead_host_9", Enabled: true, StatusCode: 410,
		DomainNames: json.RawMessage(`["parked.example.com"]`),
	}
	disabledParked := models.DeadHost{
		ID: 10, ServerID: 1, CaddyID: "dead_host_10", Enabled: false, StatusCode: 404,
		DomainNames: json.RawMessage(`["unparked.example.com"]`),
	}

	return &BuildInput{
		ProxyHosts:       []models.ProxyHost{plain, httpOnly, wafHost, listed, disabled, passthrough},
		RedirectionHosts: []models.RedirectionHost{redirect, disabledRedirect},
		DeadHosts:        []models.DeadHost{parked, disabledParked},
		AccessLists:      []models.AccessList{securityAccessList()},
		CorazaDir:        "/run/posternproxy-certs/coraza",
		WAFLogPath:       waf.RemoteLogPath,
		SecurityLogPath:  seclog.RemoteLogPath,
	}
}

func remoteAccessLog(sizeMB, ageDays int, mask bool) *AccessLogSettings {
	return &AccessLogSettings{Path: accesslog.RemoteLogPath, MaxSizeMB: sizeMB, MaxAgeDays: ageDays, MaskClientIP: mask}
}

func buildJSON(t *testing.T, in *BuildInput) string {
	t.Helper()
	cfg, err := BuildFullConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// optIn turns access logging on for the named hosts by ID, per host type.
func optIn(in *BuildInput, proxyIDs, redirectIDs, deadIDs []int64) {
	for i := range in.ProxyHosts {
		in.ProxyHosts[i].AccessLogEnabled = slices.Contains(proxyIDs, in.ProxyHosts[i].ID)
	}
	for i := range in.RedirectionHosts {
		in.RedirectionHosts[i].AccessLogEnabled = slices.Contains(redirectIDs, in.RedirectionHosts[i].ID)
	}
	for i := range in.DeadHosts {
		in.DeadHosts[i].AccessLogEnabled = slices.Contains(deadIDs, in.DeadHosts[i].ID)
	}
}

// accessSink returns the one sink that includes the access logger.
func accessSink(t *testing.T, cfg map[string]any) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, raw := range logSinks(cfg) {
		sink, _ := raw.(map[string]any)
		if slices.Contains(stringList(sink["include"]), accesslog.LoggerName) {
			found = append(found, sink)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one sink including %s, found %d: %v", accesslog.LoggerName, len(found), cfg["logging"])
	}
	return found[0]
}

func TestAccessLogOffLeavesConfigByteIdentical(t *testing.T) {
	baseline := buildJSON(t, accessLogInput())
	if strings.Contains(baseline, "http.log.access") || strings.Contains(baseline, "logger_names") {
		t.Fatal("baseline config already mentions access logging")
	}
	for _, settings := range []*AccessLogSettings{
		remoteAccessLog(models.AccessLogDefaultSizeMB, models.AccessLogDefaultAgeDays, false),
		remoteAccessLog(models.AccessLogMinSizeMB, models.AccessLogMinAgeDays, true),
		remoteAccessLog(models.AccessLogMaxSizeMB, models.AccessLogMaxAgeDays, true),
		{Path: controllerAccessLogPath, MaxSizeMB: 105, MaxAgeDays: 3},
	} {
		in := accessLogInput()
		in.AccessLog = settings
		if got := buildJSON(t, in); got != baseline {
			t.Fatalf("access-log settings %+v changed a config with no opted-in host: %s", *settings, firstDifference(baseline, got))
		}
	}

	// Disabled hosts and passthrough hosts never write access logs (D3), so
	// their flag alone must not change the configuration either.
	in := accessLogInput()
	in.AccessLog = remoteAccessLog(100, 7, true)
	optIn(in, []int64{5, 6}, []int64{8}, []int64{10})
	if got := buildJSON(t, in); got != baseline {
		t.Fatalf("opt-in on disabled or passthrough hosts changed the config: %s", firstDifference(baseline, got))
	}

	// Without a sink for this server, opted-in hosts leave the config unchanged.
	in = accessLogInput()
	optIn(in, []int64{1, 2, 3}, []int64{7}, []int64{9})
	if got := buildJSON(t, in); got != baseline {
		t.Fatalf("opted-in hosts without access-log settings changed the config: %s", firstDifference(baseline, got))
	}
}

func TestAccessLogSinkWritesOnlyTheListedFields(t *testing.T) {
	for _, mask := range []bool{false, true} {
		in := accessLogInput()
		in.AccessLog = remoteAccessLog(100, 7, mask)
		optIn(in, []int64{1}, nil, nil)
		sink := accessSink(t, configJSON(t, in))

		if include := stringList(sink["include"]); !slices.Equal(include, []string{accesslog.LoggerName}) {
			t.Fatalf("access sink include = %v, want only %s", include, accesslog.LoggerName)
		}
		encoder, _ := sink["encoder"].(map[string]any)
		if encoder["format"] != "filter" {
			t.Fatalf("access sink encoder = %v, want the filter encoder", encoder)
		}
		wrap, _ := encoder["wrap"].(map[string]any)
		if wrap["format"] != "json" {
			t.Fatalf("filter encoder wraps %v, want json", encoder["wrap"])
		}
		fields, _ := encoder["fields"].(map[string]any)
		for _, name := range accessLogFieldsDeleted {
			field, _ := fields[name].(map[string]any)
			if field["filter"] != "delete" {
				t.Fatalf("field %s filter = %v, want delete; fields %v", name, fields[name], fields)
			}
		}
		assertQueryStripped(t, fields["request>uri"])

		clientIP, masked := fields["request>client_ip"].(map[string]any)
		if !mask {
			if _, present := fields["request>client_ip"]; present {
				t.Fatalf("unmasked sink filters client_ip: %v", fields["request>client_ip"])
			}
			continue
		}
		if !masked || clientIP["filter"] != "ip_mask" {
			t.Fatalf("masked sink client_ip filter = %v, want ip_mask", fields["request>client_ip"])
		}
		if v4, _ := number(clientIP["ipv4_cidr"]); v4 != 24 {
			t.Fatalf("ipv4_cidr = %v, want 24", clientIP["ipv4_cidr"])
		}
		if v6, _ := number(clientIP["ipv6_cidr"]); v6 != 48 {
			t.Fatalf("ipv6_cidr = %v, want 48", clientIP["ipv6_cidr"])
		}
	}
}

// assertQueryStripped applies the generated regexp filter the way Caddy does
// (regexp.ReplaceAllString with the filter's value) and checks that the query
// string is gone and the path kept.
func assertQueryStripped(t *testing.T, raw any) {
	t.Helper()
	filter, _ := raw.(map[string]any)
	if filter["filter"] != "multi_regexp" {
		t.Fatalf("request>uri filter = %v, want multi_regexp", raw)
	}
	operations, _ := filter["operations"].([]any)
	for uri, want := range map[string]string{
		"/page?token=secret": "/page",
		"/a/b?x=1&y=2":       "/a/b",
		"/plain":             "/plain",
		"/?":                 "/",
		"/abcdefghijklmnopqrstuvwxyz/01234567890123456789?secret": "/[redacted]/[redacted]",
	} {
		got := uri
		for _, rawOperation := range operations {
			op := rawOperation.(map[string]any)
			re := regexp.MustCompile(op["regexp"].(string))
			got = re.ReplaceAllString(got, op["value"].(string))
		}
		if got != want {
			t.Fatalf("request>uri filter turns %q into %q, want %q", uri, got, want)
		}
	}
}

func TestAccessLogSinkFollowsTheServerLimits(t *testing.T) {
	for _, tc := range []struct{ sizeMB, ageDays int }{
		{10, 1}, {100, 7}, {105, 30}, {10240, 90},
	} {
		in := accessLogInput()
		in.AccessLog = remoteAccessLog(tc.sizeMB, tc.ageDays, false)
		optIn(in, nil, []int64{7}, nil)
		writer, _ := accessSink(t, configJSON(t, in))["writer"].(map[string]any)

		if writer["output"] != "file" || writer["filename"] != accesslog.RemoteLogPath || writer["mode"] != "0644" {
			t.Fatalf("size %d: writer = %v", tc.sizeMB, writer)
		}
		if writer["roll_compression"] != "none" {
			t.Fatalf("size %d: rolled files are compressed: %v", tc.sizeMB, writer)
		}
		if interval, _ := writer["roll_interval"].(string); strings.TrimSpace(interval) == "" {
			t.Fatalf("size %d: no roll_interval, so a quiet live file outlives the age limit: %v", tc.sizeMB, writer)
		}
		if days, ok := number(writer["roll_keep_days"]); !ok || days != tc.ageDays {
			t.Fatalf("roll_keep_days = %v, want %d", writer["roll_keep_days"], tc.ageDays)
		}
		size, sizeOK := number(writer["roll_size_mb"])
		// Caddy keeps 10 rolled files when roll_keep is absent, so it must be set.
		keep, keepOK := number(writer["roll_keep"])
		if !sizeOK || !keepOK || size < 1 || keep < 1 {
			t.Fatalf("size %d: roll_size_mb=%v roll_keep=%v, want both set and positive", tc.sizeMB, writer["roll_size_mb"], writer["roll_keep"])
		}
		total := size * (keep + 1)
		if total > tc.sizeMB {
			t.Fatalf("size %d: live plus rolled files can reach %d MB (%d x %d)", tc.sizeMB, total, size, keep+1)
		}
		if total*2 < tc.sizeMB {
			t.Fatalf("size %d: only %d MB is ever kept (%d x %d)", tc.sizeMB, total, size, keep+1)
		}
	}
}

func TestAccessLogKeepsRecordsOutOfTheDefaultLog(t *testing.T) {
	in := accessLogInput()
	in.AccessLog = remoteAccessLog(100, 7, false)
	optIn(in, nil, nil, []int64{9})
	def, _ := logSinks(configJSON(t, in))["default"].(map[string]any)
	exclude := stringList(def["exclude"])
	slices.Sort(exclude)
	if want := []string{"http.handlers.waf", accesslog.LoggerName}; !slices.Equal(exclude, want) {
		t.Fatalf("default log exclude = %v, want %v", exclude, want)
	}
	if def["writer"] != nil || def["level"] != nil || def["include"] != nil {
		t.Fatalf("default log changed beyond its exclusions: %v", def)
	}

	noWAF := accessLogInput()
	noWAF.ProxyHosts = slices.DeleteFunc(noWAF.ProxyHosts, func(h models.ProxyHost) bool { return h.WAFEnabled })
	noWAF.AccessLog = remoteAccessLog(100, 7, false)
	optIn(noWAF, []int64{1}, nil, nil)
	def, _ = logSinks(configJSON(t, noWAF))["default"].(map[string]any)
	if exclude := stringList(def["exclude"]); !slices.Equal(exclude, []string{accesslog.LoggerName}) {
		t.Fatalf("default log exclude without a WAF host = %v, want only %s", exclude, accesslog.LoggerName)
	}
}

func TestAccessLogMapsOnlyOptedInHosts(t *testing.T) {
	in := accessLogInput()
	in.AccessLog = remoteAccessLog(100, 7, false)
	// Opted in: proxy 1 (two names), HTTP-only 2, WAF 3, redirect 7, parked 9.
	// Also flagged but never logged: disabled 5, passthrough 6, disabled
	// redirect 8, disabled parked 10. Proxy 4 is not opted in.
	optIn(in, []int64{1, 2, 3, 5, 6}, []int64{7, 8}, []int64{9, 10})
	want := map[string]any{}
	for _, domain := range []string{
		"app.example.com", "www.app.example.com", "plain.example.com", "waf.example.com",
		"old.example.com", "parked.example.com",
	} {
		want[domain] = []any{accessLoggerShortName}
	}
	servers := httpServerMaps(t, configJSON(t, in))
	for _, name := range []string{"http", "https"} {
		logs, ok := servers[name]["logs"].(map[string]any)
		if !ok {
			t.Fatalf("server %s has no logs block", name)
		}
		if logs["skip_unmapped_hosts"] != true {
			t.Fatalf("server %s logs = %v, want skip_unmapped_hosts", name, logs)
		}
		names, _ := logs["logger_names"].(map[string]any)
		if !reflect.DeepEqual(names, want) {
			got := slices.Sorted(maps.Keys(names))
			t.Fatalf("server %s logger_names = %v (hosts %v), want %v", name, names, got, want)
		}
	}
}

func TestAccessLogControllerAndEdgeDifferOnlyInPath(t *testing.T) {
	build := func(path string) string {
		in := accessLogInput()
		in.AccessLog = &AccessLogSettings{Path: path, MaxSizeMB: 250, MaxAgeDays: 14, MaskClientIP: true}
		optIn(in, []int64{1, 3}, []int64{7}, []int64{9})
		return buildJSON(t, in)
	}
	controller, edge := build(controllerAccessLogPath), build(accesslog.RemoteLogPath)
	if !strings.Contains(controller, `"`+controllerAccessLogPath+`"`) || !strings.Contains(edge, `"`+accesslog.RemoteLogPath+`"`) {
		t.Fatal("access-log path missing from the controller or edge config")
	}
	if aligned := strings.ReplaceAll(controller, controllerAccessLogPath, accesslog.RemoteLogPath); aligned != edge {
		t.Fatalf("controller and edge configs differ beyond the access-log path: %s", firstDifference(aligned, edge))
	}
}

func TestAccessLogRejectsUnsafePath(t *testing.T) {
	bad := []string{"bad\"path.log", "bad\npath.log", "bad\rpath.log"}
	if runtime.GOOS != "windows" {
		// On Windows the generator's slash conversion turns a backslash into a
		// separator, so it is only unsafe elsewhere.
		bad = append(bad, `bad\path.log`)
	}
	for _, path := range bad {
		in := accessLogInput()
		in.AccessLog = &AccessLogSettings{Path: path, MaxSizeMB: 100, MaxAgeDays: 7}
		optIn(in, []int64{1}, nil, nil)
		if _, err := BuildFullConfig(in); err == nil {
			t.Fatalf("accepted access-log path %q", path)
		}
	}
}

// firstDifference shows where two generated configs part, without printing
// configs that run to megabytes.
func firstDifference(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	window := func(s string) string {
		start, end := max(0, i-120), min(len(s), i+240)
		return s[start:end]
	}
	return "at byte " + strconv.Itoa(i) + ":\n  " + window(a) + "\n  " + window(b)
}
