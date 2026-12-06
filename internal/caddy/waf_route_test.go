package caddy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/waf"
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
	if len(route.Handle) != 5 {
		t.Fatalf("handlers = %#v", route.Handle)
	}
	if route.Handle[0].Handler != "rate_limit" || route.Handle[1].Handler != "headers" || route.Handle[2].Handler != "waf" || route.Handle[3].Handler != "headers" || route.Handle[4].Handler != "subroute" {
		t.Fatalf("handler order = %#v", route.Handle)
	}
	if route.Handle[2].TxIDReqHeader != waf.HostHeader || route.Handle[1].Request == nil || route.Handle[1].Request.Set[waf.HostHeader][0] != waf.HostPlaceholder {
		t.Fatalf("host header was not copied into the transaction id: %#v", route.Handle)
	}
	if len(route.Handle[3].Request.Delete) != 1 || route.Handle[3].Request.Delete[0] != waf.HostHeader {
		t.Fatalf("host header is not removed before the origin: %#v", route.Handle[3])
	}
	if !strings.Contains(route.Handle[2].Directives, "/run/posternproxy-certs/coraza/blocking.conf") {
		t.Fatalf("directives = %s", route.Handle[2].Directives)
	}
	if strings.Contains(route.Handle[2].Directives, "detection.conf") {
		t.Fatalf("blocking host included detection.conf: %s", route.Handle[2].Directives)
	}
	host.WAFMode = "detection"
	detected, err := BuildProxyHostRoute(&host, nil, "/run/posternproxy-certs/coraza")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detected.Handle[2].Directives, "detection.conf") {
		t.Fatalf("detection directives = %s", detected.Handle[2].Directives)
	}
	if _, err := BuildProxyHostRoute(&host, nil, ""); err == nil {
		t.Fatal("enabled WAF without a ruleset directory was accepted")
	}
}
