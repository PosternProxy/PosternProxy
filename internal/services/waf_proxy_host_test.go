package services

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

func TestWAFRoundTripAuditAndRejection(t *testing.T) {
	db := testDB(t)
	svc := NewProxyHostService(db, nullCaddy(), NewAuditService(db), NewConfigHistoryService(db, [32]byte{1}), nil)
	input := baseProxyHostInput()
	input.WAFEnabled = true
	input.WAFMode = models.WAFModeBlocking
	host, err := svc.Create(context.Background(), nil, input, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !host.WAFEnabled || host.WAFMode != models.WAFModeBlocking {
		t.Fatalf("created %+v", host)
	}
	var enabled int
	var mode string
	if err := db.QueryRow(`SELECT waf_enabled, waf_mode FROM proxy_hosts WHERE id=?`, host.ID).Scan(&enabled, &mode); err != nil || enabled != 1 || mode != models.WAFModeBlocking {
		t.Fatalf("stored enabled=%d mode=%q err=%v", enabled, mode, err)
	}
	var details string
	if err := db.QueryRow(`SELECT details FROM audit_log WHERE resource_type='proxy_host' AND action='create'`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"waf_enabled":true`) || !strings.Contains(details, `"waf_mode":"blocking"`) {
		t.Fatalf("audit snapshot: %s", details)
	}

	rejected := baseProxyHostInput()
	rejected.WAFEnabled = true
	rejected.WAFMode = "off"
	if _, err := svc.Update(context.Background(), nil, host.ID, rejected, "127.0.0.1"); err == nil {
		t.Fatal("invalid mode accepted")
	}
	passthrough := baseProxyHostInput()
	passthrough.WAFEnabled = true
	passthrough.TLSPassthrough = true
	if _, err := svc.Update(context.Background(), nil, host.ID, passthrough, "127.0.0.1"); err == nil {
		t.Fatal("passthrough WAF accepted")
	}
	got, err := svc.GetByID(context.Background(), host.ID)
	if err != nil || got == nil || !got.WAFEnabled || got.WAFMode != models.WAFModeBlocking || got.TLSPassthrough {
		t.Fatalf("rejected update changed the row: %+v %v", got, err)
	}
}

func TestSyncWritesRulesetBeforeLoad(t *testing.T) {
	db := testDB(t)
	runtime := t.TempDir()
	var received []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received = body
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	svc := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil)
	input := baseProxyHostInput()
	input.WAFEnabled = true
	input.WAFMode = models.WAFModeDetection
	if _, err := svc.Create(context.Background(), nil, input, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	sync := NewCaddySyncService(db, caddy.NewClient(server.URL), nil, "test")
	sync.ConfigureCertificates(certstore.Store{Root: t.TempDir(), Key: [32]byte{3}}, runtime)
	if err := sync.FullSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	ruleset := waf.Dir(runtime)
	marker := filepath.Join(ruleset, "rules", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf")
	if _, err := os.Stat(marker); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(received), `"handler":"waf"`) || !strings.Contains(string(received), "detection.conf") {
		t.Fatalf("loaded config missing waf handler: %s", received)
	}
	infoBefore, err := os.Stat(filepath.Join(ruleset, "coraza.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sync.FullSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	infoAfter, err := os.Stat(filepath.Join(ruleset, "coraza.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
		t.Fatal("reapply rewrote an unchanged ruleset file")
	}
	if !json.Valid(received) {
		t.Fatal("caddy load body is not JSON")
	}
}
