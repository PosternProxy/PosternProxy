package services

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/posternproxy/posternproxy/internal/database"
)

// beta020LastMigration is the newest migration in the v0.2.0-beta release.
const beta020LastMigration = "014_management_mfa_oidc.sql"

// TestUpgradeFromBeta020KeepsAccessLoggingOff builds a populated v0.2.0-beta
// database from the migration files, upgrades it, and checks that every
// existing host keeps access logging off and every server gets the default
// limits.
func TestUpgradeFromBeta020KeepsAccessLoggingOff(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "beta020.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	exec := func(statement string) {
		t.Helper()
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now')))`)
	migrations, err := filepath.Glob("../database/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, path := range migrations {
		name := filepath.Base(path)
		if name > beta020LastMigration {
			break
		}
		found = found || name == beta020LastMigration
		statements, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		exec(string(statements))
		if _, err := db.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, name); err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatalf("migration %s is missing", beta020LastMigration)
	}
	exec(`
		INSERT INTO servers(id,name,hostname,status) VALUES (2,'edge-a','edge-a.example.com','offline'),(3,'edge-b','edge-b.example.com','offline');
		INSERT INTO proxy_hosts(server_id,domain_names,forward_host,forward_port,enabled,tls_passthrough) VALUES
			(1,'["local.example.com"]','198.51.100.10',8001,1,0),
			(2,'["app.example.com"]','198.51.100.20',9000,0,0),
			(3,'["pass.example.com"]','198.51.100.30',9443,1,1);
		INSERT INTO redirection_hosts(server_id,domain_names,forward_domain_name) VALUES (2,'["old.example.com"]','new.example.com');
		INSERT INTO dead_hosts(server_id,domain_names) VALUES (3,'["parked.example.com"]');`)

	for range 2 {
		if err := database.Migrate(db); err != nil {
			t.Fatalf("upgrade/repeated startup: %v", err)
		}
	}

	for _, table := range accessLogHostTables {
		var total, logged int
		if err := db.QueryRow(accessLogFlagTotals[table]).Scan(&total, &logged); err != nil {
			t.Fatalf("%s after upgrade: %v", table, err)
		}
		if total == 0 || logged != 0 {
			t.Fatalf("%s after upgrade: %d hosts, %d with access logging on", table, total, logged)
		}
	}
	svc := &ServerService{db: db, audit: NewAuditService(db)}
	for _, id := range []int64{1, 2, 3} {
		if got := readAccessLogSettings(t, svc, id); got != defaultAccessLogSettings(id) {
			t.Fatalf("server %d after upgrade = %+v, want defaults", id, got)
		}
	}
}
