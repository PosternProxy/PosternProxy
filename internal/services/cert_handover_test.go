package services

import (
	"context"
	"slices"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestRemoteSwitchHandsOverExistingDomains(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	serverSvc := NewServerService(db, NewAuditService(db), nil, nil, nil, [32]byte{1}, "", "")
	syncSvc := NewCaddySyncService(db, nil, nil, "test")
	edge := insertNamedServer(t, serverSvc, "edge", "203.0.113.10")
	serving := insertNamedServer(t, serverSvc, "internal", "10.20.30.40")
	addHost := func(domains string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, ?, '10.20.30.50', 8080, 1, 1, ?)`, serving, domains, "host-"+domains); err != nil {
			t.Fatal(err)
		}
	}
	setMode := func(mode string) {
		t.Helper()
		upd := models.TLSValidationUpdate{TLSValidationMode: mode}
		if mode == models.TLSValidationModeRemote {
			upd.ValidatorServerID = &edge
		}
		if err := serverSvc.SetTLSValidation(ctx, nil, serving, upd, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want ...string) {
		t.Helper()
		in, err := syncSvc.buildInput(ctx, serving)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(in.HandoverDomains, want) {
			t.Fatalf("%s: handover = %v, want %v", when, in.HandoverDomains, want)
		}
	}

	addHost(`["App.example.com","www.example.com"]`)
	setMode(models.TLSValidationModeRemote)
	addHost(`["new.example.com"]`)
	expect("after switch, hosts added later excluded", "app.example.com", "www.example.com")

	setMode(models.TLSValidationModeRemote)
	expect("after re-saving remote mode", "app.example.com", "www.example.com")

	cm := &CertManagerService{db: db}
	if err := cm.completeHandover(ctx, serving, `["app.example.com"]`); err != nil {
		t.Fatal(err)
	}
	expect("after one certificate is issued", "www.example.com")
	if err := cm.completeHandover(ctx, serving, `["www.example.com"]`); err != nil {
		t.Fatal(err)
	}
	expect("after every certificate is issued")

	setMode(models.TLSValidationModeSelf)
	expect("in self mode")
}

func TestGroupingChangeKeepsServingUntilReplaced(t *testing.T) {
	cm, acmeSrv, _, _, _ := setupRemoteLocalFixture(t, models.TLSCertGroupingPerDomain)
	ctx := context.Background()
	var serving int64
	if err := cm.db.QueryRow(`SELECT id FROM servers WHERE name = 'internal-srv'`).Scan(&serving); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, ssl_forced, enabled, caddy_id) VALUES (?, '["a.example.com","b.example.com"]', '10.20.30.50', 8080, 1, 1, 'grouped')`, serving); err != nil {
		t.Fatal(err)
	}
	if err := cm.ReconcileAll(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, err := cm.db.Exec(`UPDATE servers SET tls_cert_grouping = ? WHERE id = ?`, models.TLSCertGroupingPerHost, serving); err != nil {
		t.Fatal(err)
	}

	acmeSrv.mu.Lock()
	acmeSrv.failDomain = "b.example.com"
	acmeSrv.mu.Unlock()
	if err := cm.ReconcileAll(ctx, true); err == nil {
		t.Fatal("expected the replacement order to fail")
	}
	in, err := cm.syncSvc.buildInput(ctx, serving)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.ManagedCertificates) != 2 {
		t.Fatalf("serving %d managed certificates while the replacement is pending, want the original 2", len(in.ManagedCertificates))
	}

	acmeSrv.mu.Lock()
	acmeSrv.failDomain = ""
	acmeSrv.mu.Unlock()
	for range 2 { // the second pass retires what the first replaced
		if err := cm.ReconcileAll(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	list, err := cm.ListManaged(ctx, &serving)
	if err != nil || len(list) != 1 || len(list[0].IssuedDomains) != 2 {
		t.Fatalf("expected only the shared certificate, got %+v err=%v", list, err)
	}
}
