package caddy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

const testAccessListID = 42

func securityAccessList() models.AccessList {
	return models.AccessList{
		ID:   testAccessListID,
		Name: "Office only",
		Clients: []models.AccessListClient{
			{Address: "198.51.100.0/24", Directive: "allow"},
			{Address: "203.0.113.10/32", Directive: "deny"},
		},
	}
}

func hostWithAccessList(domain string) models.ProxyHost {
	host := testProxyHost(domain)
	id := int64(testAccessListID)
	host.AccessListID = &id
	return host
}

func configJSON(t *testing.T, in *BuildInput) map[string]any {
	t.Helper()
	cfg, err := BuildFullConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func logSinks(cfg map[string]any) map[string]any {
	logging, _ := cfg["logging"].(map[string]any)
	logs, _ := logging["logs"].(map[string]any)
	return logs
}

func securitySink(t *testing.T, cfg map[string]any) map[string]any {
	t.Helper()
	sink, ok := logSinks(cfg)["security"].(map[string]any)
	if !ok {
		t.Fatalf("config has no security log sink: %v", cfg["logging"])
	}
	return sink
}

func stringList(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func number(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case string:
		var parsed int
		for _, r := range n {
			if r < '0' || r > '9' {
				return 0, false
			}
			parsed = parsed*10 + int(r-'0')
		}
		return parsed, n != ""
	}
	return 0, false
}

// handlersOf walks a decoded Caddy route tree and returns every handler
// object, including those inside subroutes.
func handlersOf(v any) []map[string]any {
	var out []map[string]any
	switch node := v.(type) {
	case map[string]any:
		if _, ok := node["handler"].(string); ok {
			out = append(out, node)
		}
		for _, child := range node {
			out = append(out, handlersOf(child)...)
		}
	case []any:
		for _, child := range node {
			out = append(out, handlersOf(child)...)
		}
	}
	return out
}

func httpServerMaps(t *testing.T, cfg map[string]any) map[string]map[string]any {
	t.Helper()
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	out := map[string]map[string]any{}
	for name, raw := range servers {
		if server, ok := raw.(map[string]any); ok {
			out[name] = server
		}
	}
	if len(out) == 0 {
		t.Fatal("config has no http servers")
	}
	return out
}

func TestAccessListRefusalUsesTheErrorHandler(t *testing.T) {
	cfg := configJSON(t, &BuildInput{
		ProxyHosts:  []models.ProxyHost{hostWithAccessList("app.example.com")},
		AccessLists: []models.AccessList{securityAccessList()},
	})
	var refusals int
	for name, server := range httpServerMaps(t, cfg) {
		for _, handler := range handlersOf(server["routes"]) {
			status, _ := number(handler["status_code"])
			switch handler["handler"] {
			case "static_response":
				if status == 403 {
					t.Fatalf("server %s still refuses with static_response 403: %v", name, handler)
				}
			case "error":
				refusals++
				if status != 403 {
					t.Fatalf("error handler status = %v, want 403", handler["status_code"])
				}
				if handler["error"] != "posternproxy access_list 42" {
					t.Fatalf("error message = %v, want %q", handler["error"], "posternproxy access_list 42")
				}
			}
		}
	}
	// One deny route and one allow-list route on the host's :80 route.
	if refusals < 2 {
		t.Fatalf("found %d access-list error handlers, want the deny and allow-list refusals", refusals)
	}
}

func TestSecuritySinkForRefusalSources(t *testing.T) {
	limited := testProxyHost("limited.example.com")
	limited.RateLimitEnabled = true
	limited.RateLimitRequests = 10
	limited.RateLimitWindow = "1m"
	acme := testProxyHost("tls.example.com")
	acme.SSLForced = true

	for name, in := range map[string]*BuildInput{
		"access list":              {ProxyHosts: []models.ProxyHost{hostWithAccessList("app.example.com")}, AccessLists: []models.AccessList{securityAccessList()}},
		"rate limit":               {ProxyHosts: []models.ProxyHost{limited}},
		"self-managed certificate": {ProxyHosts: []models.ProxyHost{acme}},
	} {
		t.Run(name, func(t *testing.T) {
			in.SecurityLogPath = seclog.RemoteLogPath
			sink := securitySink(t, configJSON(t, in))
			include := stringList(sink["include"])
			if !slices.Contains(include, "http.log.error") {
				t.Fatalf("security sink include = %v, want http.log.error", include)
			}
			if name == "self-managed certificate" {
				for _, logger := range []string{"tls.obtain", "tls.renew"} {
					if !slices.Contains(include, logger) {
						t.Fatalf("security sink include = %v, want %s", include, logger)
					}
				}
			}
			if level, _ := sink["level"].(string); !strings.EqualFold(level, "debug") {
				t.Fatalf("security sink level = %v, want DEBUG (Caddy logs 4xx handler errors at debug)", sink["level"])
			}
			encoder, _ := sink["encoder"].(map[string]any)
			if encoder["format"] != "filter" {
				t.Fatalf("security sink encoder = %v", sink["encoder"])
			}
			writer, _ := sink["writer"].(map[string]any)
			if writer["output"] != "file" || writer["filename"] != seclog.RemoteLogPath || writer["mode"] != "0644" {
				t.Fatalf("security sink writer = %v", writer)
			}
			if size, ok := number(writer["roll_size_mb"]); !ok || size <= 0 {
				t.Fatalf("security log is not capped: %v", writer)
			}
			if keep, ok := number(writer["roll_keep"]); !ok || keep <= 0 {
				t.Fatalf("security log keeps no bounded rotation: %v", writer)
			}
			if def, ok := logSinks(configJSON(t, in))["default"].(map[string]any); ok {
				if def["writer"] != nil || def["level"] != nil || slices.Contains(stringList(def["exclude"]), "http.log.error") {
					t.Fatalf("default sink changed: %v", def)
				}
			}
		})
	}
}

func TestNoSecuritySinkWithoutSources(t *testing.T) {
	plain := testProxyHost("plain.example.com")
	remoteMode := testProxyHost("remote.example.com")
	remoteMode.SSLForced = true
	for name, in := range map[string]BuildInput{
		"plain host": {ProxyHosts: []models.ProxyHost{plain}},
		"remote validation mode": {
			ProxyHosts:            []models.ProxyHost{remoteMode},
			DisableAutoHTTPSCerts: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			without := in
			with := in
			with.SecurityLogPath = seclog.RemoteLogPath
			a, err := BuildFullConfig(&without)
			if err != nil {
				t.Fatal(err)
			}
			b, err := BuildFullConfig(&with)
			if err != nil {
				t.Fatal(err)
			}
			ja, _ := json.Marshal(a)
			jb, _ := json.Marshal(b)
			if string(ja) != string(jb) {
				t.Fatalf("security log path changed a config with nothing to log:\n%s\n%s", ja, jb)
			}
		})
	}
	accessOnly := &BuildInput{
		ProxyHosts:  []models.ProxyHost{hostWithAccessList("app.example.com")},
		AccessLists: []models.AccessList{securityAccessList()},
	}
	if _, ok := logSinks(configJSON(t, accessOnly))["security"]; ok {
		t.Fatal("an empty SecurityLogPath still produced a security sink")
	}
}

func TestSecuritySinkSitsBesideTheWAFSink(t *testing.T) {
	host := hostWithAccessList("app.example.com")
	host.WAFEnabled = true
	host.WAFMode = models.WAFModeDetection
	cfg := configJSON(t, &BuildInput{
		ProxyHosts:      []models.ProxyHost{host},
		AccessLists:     []models.AccessList{securityAccessList()},
		CorazaDir:       "/run/posternproxy-certs/coraza",
		WAFLogPath:      waf.RemoteLogPath,
		SecurityLogPath: seclog.RemoteLogPath,
	})
	sinks := logSinks(cfg)
	wafSink, _ := sinks["waf"].(map[string]any)
	if !reflect.DeepEqual(stringList(wafSink["include"]), []string{"http.handlers.waf"}) {
		t.Fatalf("waf sink = %v", wafSink)
	}
	def, _ := sinks["default"].(map[string]any)
	if !reflect.DeepEqual(stringList(def["exclude"]), []string{"http.handlers.waf"}) || def["writer"] != nil || def["level"] != nil {
		t.Fatalf("default sink = %v, want only the WAF exclusion", def)
	}
	security := securitySink(t, cfg)
	if slices.Contains(stringList(security["include"]), "http.handlers.waf") {
		t.Fatal("WAF matches duplicated into the security log")
	}
	writer, _ := security["writer"].(map[string]any)
	wafWriter, _ := wafSink["writer"].(map[string]any)
	if writer["filename"] == wafWriter["filename"] {
		t.Fatal("security and WAF sinks share a file")
	}
}

func TestSecuritySinkRejectsUnsafePath(t *testing.T) {
	for _, bad := range []string{"bad\"path", "bad\npath"} {
		if _, err := BuildFullConfig(&BuildInput{
			ProxyHosts:      []models.ProxyHost{hostWithAccessList("app.example.com")},
			AccessLists:     []models.AccessList{securityAccessList()},
			SecurityLogPath: bad,
		}); err == nil {
			t.Fatalf("accepted security log path %q", bad)
		}
	}
}

// TestCustomForbiddenPageDoesNotServeAccessListRefusals: static_response used
// to bypass the server error routes, so an access-list refusal was an empty
// 403 even on a host with a custom 403 page. Moving to the error handler must
// keep that, so the custom page route has to leave the access-list error out.
func TestCustomForbiddenPageDoesNotServeAccessListRefusals(t *testing.T) {
	const page = "<h1>custom forbidden</h1>"
	host := hostWithAccessList("app.example.com")
	host.ErrorPages = json.RawMessage(`{"403":"` + page + `"}`)
	cfg := configJSON(t, &BuildInput{
		ProxyHosts:  []models.ProxyHost{host},
		AccessLists: []models.AccessList{securityAccessList()},
	})
	var customRoutes int
	for name, server := range httpServerMaps(t, cfg) {
		errorsBlock, _ := server["errors"].(map[string]any)
		routes, _ := errorsBlock["routes"].([]any)
		excluded := false
		for _, raw := range routes {
			route, _ := raw.(map[string]any)
			expressions := routeExpressions(route)
			mentionsAccessList := strings.Contains(expressions, "posternproxy access_list")
			servesPage := false
			for _, handler := range handlersOf(route["handle"]) {
				if body, _ := handler["body"].(string); body == page {
					servesPage = true
				}
			}
			if !servesPage {
				if mentionsAccessList {
					excluded = true
				}
				continue
			}
			customRoutes++
			if !mentionsAccessList && !excluded {
				t.Fatalf("server %s serves the custom 403 page for every 403 error, including access-list refusals: %v", name, route)
			}
		}
	}
	if customRoutes == 0 {
		t.Fatal("custom 403 page is no longer configured")
	}
}

func routeExpressions(route map[string]any) string {
	var parts []string
	matchers, _ := route["match"].([]any)
	for _, raw := range matchers {
		matcher, _ := raw.(map[string]any)
		if expr, ok := matcher["expression"].(string); ok {
			parts = append(parts, expr)
		}
		if expr, ok := matcher["expression"].(map[string]any); ok {
			if s, ok := expr["expr"].(string); ok {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, " ")
}
