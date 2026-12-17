package waf

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestVendoredRulesetVersion(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["VERSION"]); got != Version+"\n" {
		t.Fatalf("VERSION = %q, want %s", got, Version)
	}
	for _, name := range []string{"coraza.conf", "crs-setup.conf", "detection.conf", "blocking.conf", "rules/REQUEST-901-INITIALIZATION.conf"} {
		if len(files[name]) == 0 {
			t.Fatalf("missing %s", name)
		}
	}
	if !strings.Contains(string(files["blocking.conf"]), "SecRuleEngine On") {
		t.Fatal("blocking engine file does not enable the engine")
	}
	if !strings.Contains(string(files["detection.conf"]), "SecRuleEngine DetectionOnly") {
		t.Fatal("detection engine file does not select detection")
	}
}

func TestDirectivesSelectMode(t *testing.T) {
	detection, err := Directives("/var/lib/posternproxy/coraza", ModeDetection)
	if err != nil {
		t.Fatal(err)
	}
	blocking, err := Directives("/var/lib/posternproxy/coraza", ModeBlocking)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detection, `Include "/var/lib/posternproxy/coraza/detection.conf"`) {
		t.Fatalf("detection directives: %s", detection)
	}
	if strings.Contains(detection, "blocking.conf") || !strings.Contains(blocking, "blocking.conf") {
		t.Fatalf("mode files were not selected:\n%s\n%s", detection, blocking)
	}
	for mode, directives := range map[string]string{ModeDetection: detection, ModeBlocking: blocking} {
		setup := strings.Index(directives, "crs-setup.conf")
		methods := strings.Index(directives, "tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'")
		rules := strings.Index(directives, "rules/*.conf")
		if setup < 0 || methods < setup || rules < methods {
			t.Fatalf("%s: allowed methods must be set between the setup and the rules:\n%s", mode, directives)
		}
	}
	if _, err := Directives("", ModeDetection); err == nil {
		t.Fatal("empty directory accepted")
	}
	if _, err := Directives("/tmp/coraza", "off"); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := Directives("/tmp/coraza\"x", ModeDetection); err == nil {
		t.Fatal("quoted path accepted")
	}
}

func TestWriteIsIdempotentAndDropsStaleRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	if err := Write(dir); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "rules", "STALE.conf")
	if err := os.WriteFile(stale, []byte("SecRuleEngine Off\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "coraza.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale rule remained in the glob")
	}
	after, err := os.ReadFile(filepath.Join(dir, "coraza.conf"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("reapply changed coraza.conf: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "coraza.conf"))
		if err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("ruleset file mode = %v, err %v", info, err)
		}
		dirInfo, err := os.Stat(dir)
		if err != nil || dirInfo.Mode().Perm() != 0o750 {
			t.Fatalf("ruleset dir mode = %v, err %v", dirInfo, err)
		}
	}
}

func TestWriteRejectsSymlinkAndEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := Write(link); err == nil {
		t.Fatal("symlink ruleset directory accepted")
	}
	if err := WriteFiles(filepath.Join(root, "real"), map[string][]byte{"../escape.conf": []byte("x")}); err == nil {
		t.Fatal("escaping ruleset name accepted")
	}
}

func TestAlignConfigRewritesRemotePrefix(t *testing.T) {
	baked := []byte(`{"directives":"Include \"/run/posternproxy-agent-certs/coraza/coraza.conf\"\n"}`)
	same := AlignConfig(baked, Dir(RemoteRuntimeRoot))
	if string(same) != string(baked) {
		t.Fatalf("matching directory was rewritten: %s", same)
	}
	moved := AlignConfig(baked, "/var/lib/posternproxy-agent/runtime/coraza")
	if !strings.Contains(string(moved), "/var/lib/posternproxy-agent/runtime/coraza/coraza.conf") {
		t.Fatalf("prefix not rewritten: %s", moved)
	}
}
