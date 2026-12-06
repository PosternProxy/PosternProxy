package caddy

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

func TestDisabledWAFOmitsLogging(t *testing.T) {
	host := testProxyHost("app.example")
	plain, err := BuildFullConfig(&BuildInput{ProxyHosts: []models.ProxyHost{host}})
	if err != nil {
		t.Fatal(err)
	}
	withPath, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{host},
		WAFLogPath: waf.RemoteLogPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(withPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("disabled WAF changed the config:\n%s\n%s", a, b)
	}
	if strings.Contains(string(a), `"logging"`) || strings.Contains(string(a), `"handler":"waf"`) {
		t.Fatalf("disabled config mentioned the WAF: %s", a)
	}
}

func TestEnabledWAFWritesASeparateLog(t *testing.T) {
	host := testProxyHost("app.example")
	host.WAFEnabled = true
	host.WAFMode = models.WAFModeDetection
	cfg, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{host},
		CorazaDir:  "/run/posternproxy-certs/coraza",
		WAFLogPath: waf.RemoteLogPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		`"exclude":["http.handlers.waf"]`,
		`"include":["http.handlers.waf"]`,
		`"filename":"` + waf.RemoteLogPath + `"`,
		`"mode":"0644"`,
		`"tx_id_req_header":"` + waf.HostHeader + `"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %s\n%s", want, text)
		}
	}
	host.WAFEnabled = false
	if _, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{host},
		WAFLogPath: "bad\"path",
	}); err != nil {
		t.Fatal(err)
	}
	host.WAFEnabled = true
	slashed, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{host},
		CorazaDir:  "/run/posternproxy-certs/coraza",
		WAFLogPath: `C:\waf\matches.log`,
	})
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatal(err)
		}
		slashedText, err := json.Marshal(slashed)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(slashedText), `"filename":"C:/waf/matches.log"`) {
			t.Fatal("windows path was not written with forward slashes")
		}
	} else if err == nil {
		t.Fatal("backslash log path was accepted")
	}
	for _, bad := range []string{"bad\"path", "bad\npath"} {
		if _, err := BuildFullConfig(&BuildInput{
			ProxyHosts: []models.ProxyHost{host},
			CorazaDir:  "/run/posternproxy-certs/coraza",
			WAFLogPath: bad,
		}); err == nil {
			t.Fatalf("accepted log path %q", bad)
		}
	}
}
