package services

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// stageRuleset must not create the ruleset directory or write rules unless a
// host actually enables the WAF. Writing it unconditionally made every agent
// create the directory under the certificate runtime root, which fails where
// that privileged path is not provisioned (e.g. an unprivileged agent).
func TestStageRulesetOnlyWritesWhenWAFEnabled(t *testing.T) {
	dir := t.TempDir()
	s := NewCaddySyncService(nil, nil, nil, "")
	s.ConfigureCertificates(certstore.Store{}, dir)
	corazaDir := waf.Dir(dir)

	noWAF := &caddy.BuildInput{ProxyHosts: []models.ProxyHost{{}}}
	if err := s.stageRuleset(1, noWAF); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(corazaDir); !os.IsNotExist(err) {
		t.Fatalf("ruleset directory created without a WAF host: %v", err)
	}
	if inputUsesWAF(noWAF) {
		t.Fatal("inputUsesWAF true for a host with the WAF off")
	}

	withWAF := &caddy.BuildInput{ProxyHosts: []models.ProxyHost{{WAFEnabled: true}}}
	if !inputUsesWAF(withWAF) {
		t.Fatal("inputUsesWAF false for a host with the WAF on")
	}
	if err := s.stageRuleset(1, withWAF); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(corazaDir, "coraza.conf")); err != nil {
		t.Fatalf("ruleset not written for a WAF host: %v", err)
	}
}
