package services

import (
	"context"
	"testing"
)

// The agent probes exactly the hosts the controller names in the full-sync
// manifest, so tlsTargetsForServer must scope to the given server and apply the
// same TLS-serving filter the local probe uses. Every remote config change is a
// full sync (see CaddySyncService.applyServer), so this manifest is rebuilt on
// every change — this test guards that derivation for a non-local server.
func TestTLSTargetsForServerScopesAndFilters(t *testing.T) {
	db := testDB(t)
	if _, err := db.Exec(`
	 INSERT INTO servers(id,name,hostname) VALUES(2,'remote','remote.test');
	 INSERT INTO proxy_hosts(id,server_id,domain_names,forward_host,forward_port,ssl_forced) VALUES(10,2,'["a.example"]','127.0.0.1',80,1);
	 INSERT INTO proxy_hosts(id,server_id,domain_names,forward_host,forward_port,http_only) VALUES(11,2,'["b.example"]','127.0.0.1',80,1);
	 INSERT INTO dead_hosts(id,server_id,domain_names) VALUES(12,2,'["c.example"]');
	 INSERT INTO proxy_hosts(id,server_id,domain_names,forward_host,forward_port,ssl_forced) VALUES(13,1,'["local.example"]','127.0.0.1',80,1)`); err != nil {
		t.Fatal(err)
	}

	targets, err := tlsTargetsForServer(context.Background(), db, 2)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]int64{}
	for _, tgt := range targets {
		got[tgt.ResourceType] = tgt.ID
	}
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2 (server-2 TLS proxy host and parked host): %+v", len(targets), targets)
	}
	if got["proxy_host"] != 10 {
		t.Errorf("proxy target = %d, want 10 (11 is HTTP-only, 13 is server 1)", got["proxy_host"])
	}
	if got["dead_host"] != 12 {
		t.Errorf("parked target = %d, want 12", got["dead_host"])
	}
}
