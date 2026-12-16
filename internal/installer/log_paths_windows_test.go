package installer

import (
	"path/filepath"
	"testing"

	"github.com/posternproxy/posternproxy/internal/platformservice"
)

func TestWindowsServicesShareTheWAFAndSecurityLogDirectory(t *testing.T) {
	appData := filepath.Join(`C:\ProgramData\PosternProxy`, "agent")
	fresh := withWindowsWAFLog(windowsDefinition("agent", `C:\Program Files\PosternProxy`, appData, `C:\ProgramData\PosternProxy\services`, 0), appData)
	dir := filepath.Join(`C:\ProgramData\PosternProxy`, "waf")
	if got := fresh.Environment["POSTERNPROXY_WAF_LOG"]; got != filepath.Join(dir, "matches.log") {
		t.Fatalf("WAF log = %q", got)
	}
	if got := fresh.Environment["POSTERNPROXY_SECURITY_LOG"]; got != filepath.Join(dir, "security.log") {
		t.Fatalf("security log = %q", got)
	}

	upgraded := withWindowsWAFLog(platformservice.Definition{Environment: map[string]string{"POSTERNPROXY_WAF_LOG": `D:\logs\waf.log`}}, appData)
	if got := upgraded.Environment["POSTERNPROXY_WAF_LOG"]; got != `D:\logs\waf.log` {
		t.Fatalf("an existing WAF log path was replaced: %q", got)
	}
	if got := upgraded.Environment["POSTERNPROXY_SECURITY_LOG"]; got != filepath.Join(dir, "security.log") {
		t.Fatalf("upgrade did not add the security log: %q", got)
	}
}
