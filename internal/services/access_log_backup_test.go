package services

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

var accessLogHostTables = []string{"proxy_hosts", "redirection_hosts", "dead_hosts"}

// Fixed per-table queries, so no SQL is built from strings.
var (
	accessLogFlagByDomain = map[string]string{
		"proxy_hosts":       `SELECT access_log_enabled FROM proxy_hosts WHERE domain_names=?`,
		"redirection_hosts": `SELECT access_log_enabled FROM redirection_hosts WHERE domain_names=?`,
		"dead_hosts":        `SELECT access_log_enabled FROM dead_hosts WHERE domain_names=?`,
	}
	accessLogHostCount = map[string]string{
		"proxy_hosts":       `SELECT COUNT(*) FROM proxy_hosts WHERE domain_names=?`,
		"redirection_hosts": `SELECT COUNT(*) FROM redirection_hosts WHERE domain_names=?`,
		"dead_hosts":        `SELECT COUNT(*) FROM dead_hosts WHERE domain_names=?`,
	}
	accessLogFlagTotals = map[string]string{
		"proxy_hosts":       `SELECT COUNT(*), COALESCE(SUM(access_log_enabled),0) FROM proxy_hosts`,
		"redirection_hosts": `SELECT COUNT(*), COALESCE(SUM(access_log_enabled),0) FROM redirection_hosts`,
		"dead_hosts":        `SELECT COUNT(*), COALESCE(SUM(access_log_enabled),0) FROM dead_hosts`,
	}
)

// seedAccessLogHosts inserts one logged and one quiet host of each type.
func seedAccessLogHosts(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`
		INSERT INTO proxy_hosts (domain_names, forward_host, forward_port, access_log_enabled) VALUES
			('["logged.test"]','127.0.0.1',8080,1), ('["quiet.test"]','127.0.0.1',8081,0);
		INSERT INTO redirection_hosts (domain_names, forward_domain_name, access_log_enabled) VALUES
			('["logged.test"]','new.test',1), ('["quiet.test"]','new.test',0);
		INSERT INTO dead_hosts (domain_names, access_log_enabled) VALUES
			('["logged.test"]',1), ('["quiet.test"]',0);`); err != nil {
		t.Fatal(err)
	}
}

func assertAccessLogFlag(t *testing.T, db *sql.DB, table, domain string, want int) {
	t.Helper()
	var flag int
	err := db.QueryRow(accessLogFlagByDomain[table], `["`+domain+`"]`).Scan(&flag)
	if err != nil || flag != want {
		t.Fatalf("%s %s access_log_enabled=%d err=%v, want %d", table, domain, flag, err, want)
	}
}

func TestBackupRoundTripsAccessLogFlags(t *testing.T) {
	ctx := context.Background()
	source := testDB(t)
	seedAccessLogHosts(t, source)
	payload, err := NewBackupService(source, nil).Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dest := testDB(t)
	if _, err := NewBackupService(dest, nil).Import(ctx, payload); err != nil {
		t.Fatal(err)
	}
	for _, table := range accessLogHostTables {
		assertAccessLogFlag(t, dest, table, "logged.test", 1)
		assertAccessLogFlag(t, dest, table, "quiet.test", 0)
	}
}

func TestPortableBackupRoundTripsAccessLogFlags(t *testing.T) {
	ctx := context.Background()
	const passphrase = "portable-access-log-pass"
	source := testDB(t)
	seedAccessLogHosts(t, source)
	archive, err := NewBackupService(source, nil).ExportPortable(ctx, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	dest := testDB(t)
	if _, err := NewBackupService(dest, nil).RestorePortable(ctx, archive, PortableRestoreOptions{Passphrase: passphrase}); err != nil {
		t.Fatal(err)
	}
	for _, table := range accessLogHostTables {
		assertAccessLogFlag(t, dest, table, "logged.test", 1)
		assertAccessLogFlag(t, dest, table, "quiet.test", 0)
	}
}

// accessLogBackupRow is a minimal valid row for each host table.
func accessLogBackupRow(table, domain string) map[string]any {
	row := map[string]any{"domain_names": `["` + domain + `"]`}
	switch table {
	case "proxy_hosts":
		row["forward_host"] = "127.0.0.1"
		row["forward_port"] = int64(8080)
	case "redirection_hosts":
		row["forward_domain_name"] = "new.test"
	}
	return row
}

func TestOlderBackupRestoresAccessLoggingOff(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	tables := map[string][]map[string]any{}
	for _, table := range accessLogHostTables {
		tables[table] = []map[string]any{accessLogBackupRow(table, "legacy.test")}
	}
	if _, err := NewBackupService(db, nil).Import(ctx, &BackupPayload{Version: backupVersion, Tables: tables}); err != nil {
		t.Fatal(err)
	}
	for _, table := range accessLogHostTables {
		assertAccessLogFlag(t, db, table, "legacy.test", 0)
	}
}

func TestBackupAcceptsZeroOneAccessLogEncodings(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		value any
		want  int
	}{
		{"bool true", true, 1},
		{"bool false", false, 0},
		{"float one", float64(1), 1},
		{"int64 zero", int64(0), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			tables := map[string][]map[string]any{}
			for _, table := range accessLogHostTables {
				row := accessLogBackupRow(table, "encoded.test")
				row["access_log_enabled"] = tc.value
				tables[table] = []map[string]any{row}
			}
			if _, err := NewBackupService(db, nil).Import(ctx, &BackupPayload{Version: backupVersion, Tables: tables}); err != nil {
				t.Fatal(err)
			}
			for _, table := range accessLogHostTables {
				assertAccessLogFlag(t, db, table, "encoded.test", tc.want)
			}
		})
	}
}

func TestBackupRefusesInvalidAccessLogFlags(t *testing.T) {
	ctx := context.Background()
	for _, table := range accessLogHostTables {
		for _, tc := range []struct {
			name  string
			value any
		}{
			{"two", float64(2)},
			{"yes", "yes"},
			{"string one", "1"},
			{"fraction", 0.5},
			{"negative", int64(-1)},
			{"nil", nil},
		} {
			t.Run(table+"/"+tc.name, func(t *testing.T) {
				db := testDB(t)
				if _, err := db.Exec(`INSERT INTO proxy_hosts (domain_names, forward_host, forward_port) VALUES ('["marker.test"]','10.0.0.9',9)`); err != nil {
					t.Fatal(err)
				}
				row := accessLogBackupRow(table, "imported.test")
				row["access_log_enabled"] = tc.value
				payload := &BackupPayload{Version: backupVersion, Tables: map[string][]map[string]any{table: {row}}}
				if _, err := NewBackupService(db, nil).Import(ctx, payload); err == nil || !strings.Contains(err.Error(), "invalid access_log_enabled value") {
					t.Fatalf("import with access_log_enabled=%#v: %v, want \"invalid access_log_enabled value\"", tc.value, err)
				}
				assertNoImportedHost(t, db, table)
			})
		}
	}
}

// A passthrough host cannot log access (D3), so a backup that says otherwise
// is refused like the service refuses it.
func TestBackupRefusesAccessLoggingOnPassthroughHost(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO proxy_hosts (domain_names, forward_host, forward_port) VALUES ('["marker.test"]','10.0.0.9',9)`); err != nil {
		t.Fatal(err)
	}
	row := accessLogBackupRow("proxy_hosts", "imported.test")
	row["tls_passthrough"] = int64(1)
	row["access_log_enabled"] = int64(1)
	payload := &BackupPayload{Version: backupVersion, Tables: map[string][]map[string]any{"proxy_hosts": {row}}}
	if _, err := NewBackupService(db, nil).Import(ctx, payload); err == nil || !strings.Contains(strings.ToLower(err.Error()), "passthrough") {
		t.Fatalf("import of a logged passthrough host: %v, want a refusal naming passthrough", err)
	}
	assertNoImportedHost(t, db, "proxy_hosts")
}

func assertNoImportedHost(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	var imported, marker int
	if err := db.QueryRow(accessLogHostCount[table], `["imported.test"]`).Scan(&imported); err != nil || imported != 0 {
		t.Fatalf("refused row was imported into %s: %d %v", table, imported, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM proxy_hosts WHERE domain_names='["marker.test"]'`).Scan(&marker); err != nil || marker != 1 {
		t.Fatalf("refused import replaced existing hosts: %d %v", marker, err)
	}
}
