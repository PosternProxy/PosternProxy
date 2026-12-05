package caddy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDisabledWAFLeavesRouteUnchanged(t *testing.T) {
	host := testProxyHost("app.example")
	plain, err := BuildProxyHostRoute(&host, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	host.WAFEnabled = false
	host.WAFMode = "detection"
	off, err := BuildProxyHostRoute(&host, nil, "/run/posternproxy-certs/coraza")
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(off)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("disabled WAF changed the route:\n%s\n%s", a, b)
	}
	if strings.Contains(string(a), `"handler":"waf"`) || strings.Contains(string(a), "directives") {
		t.Fatalf("disabled host emitted a waf handler: %s", a)
	}
}

func TestEnabledWAFPrecedesSubroute(t *testing.T) {
	host := testProxyHost("app.example")
	host.WAFEnabled = true
	host.WAFMode = "blocking"
	host.RateLimitEnabled = true
	host.RateLimitRequests = 5
	route, err := BuildProxyHostRoute(&host, nil, "/run/posternproxy-certs/coraza")
	if err != nil {
		t.Fatal(err)
	}
	if len(route.Handle) != 3 {
		t.Fatalf("handlers = %#v", route.Handle)
	}
	if route.Handle[0].Handler != "rate_limit" || route.Handle[1].Handler != "waf" || route.Handle[2].Handler != "subroute" {
		t.Fatalf("handler order = %s, %s, %s", route.Handle[0].Handler, route.Handle[1].Handler, route.Handle[2].Handler)
	}
	if !strings.Contains(route.Handle[1].Directives, "/run/posternproxy-certs/coraza/blocking.conf") {
		t.Fatalf("directives = %s", route.Handle[1].Directives)
	}
	if strings.Contains(route.Handle[1].Directives, "detection.conf") {
		t.Fatalf("blocking host included detection.conf: %s", route.Handle[1].Directives)
	}
	host.WAFMode = "detection"
	detected, err := BuildProxyHostRoute(&host, nil, "/run/posternproxy-certs/coraza")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detected.Handle[1].Directives, "detection.conf") {
		t.Fatalf("detection directives = %s", detected.Handle[1].Directives)
	}
	if _, err := BuildProxyHostRoute(&host, nil, ""); err == nil {
		t.Fatal("enabled WAF without a ruleset directory was accepted")
	}
}
