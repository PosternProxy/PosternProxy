package app

import (
	"context"
	"testing"

	"github.com/posternproxy/posternproxy/internal/database/dbtest"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
)

func TestRollbackKeepsAccessLogging(t *testing.T) {
	db := dbtest.Open(t)
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	history := services.NewConfigHistoryService(db, [32]byte{9})
	hosts := services.NewProxyHostService(db, nil, services.NewAuditService(db), history, nil)
	registerRollbackHandlers(history, hosts)

	input := models.CreateProxyHostInput{
		DomainNames:      []byte(`["logged.test"]`),
		ForwardScheme:    "http",
		ForwardHost:      "192.168.1.10",
		ForwardPort:      8080,
		AccessLogEnabled: true,
	}
	host, err := hosts.Create(ctx, nil, input, "test")
	if err != nil || !host.AccessLogEnabled {
		t.Fatalf("create: %+v %v", host, err)
	}

	// Rolling back to the host's own stored state is the plainest case: an
	// unrelated rollback must not silently switch access logging off.
	entries, err := history.List(ctx, "proxy_host", host.ID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("history: %+v %v", entries, err)
	}
	if err := history.Rollback(ctx, nil, entries[0].ID, "test"); err != nil {
		t.Fatal(err)
	}
	assertAccessLogging(t, hosts, host.ID, true, "rollback to a logged snapshot")

	input.AccessLogEnabled = false
	if _, err := hosts.Update(ctx, nil, host.ID, input, "test"); err != nil {
		t.Fatal(err)
	}
	logged := `{"domain_names":["logged.test"],"forward_scheme":"http","forward_host":"192.168.1.10","forward_port":8080,"access_log_enabled":true}`
	result, err := db.Exec(`INSERT INTO config_history (resource_type, resource_id, action, snapshot) VALUES ('proxy_host', ?, 'update', ?)`, host.ID, logged)
	if err != nil {
		t.Fatal(err)
	}
	snapshotID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := history.Rollback(ctx, nil, snapshotID, "test"); err != nil {
		t.Fatal(err)
	}
	assertAccessLogging(t, hosts, host.ID, true, "rollback to a snapshot with access_log_enabled true")
}

func assertAccessLogging(t *testing.T, hosts *services.ProxyHostService, id int64, want bool, step string) {
	t.Helper()
	got, err := hosts.GetByID(context.Background(), id)
	if err != nil || got == nil {
		t.Fatalf("%s: %+v %v", step, got, err)
	}
	if got.AccessLogEnabled != want {
		t.Fatalf("%s: access_log_enabled = %v, want %v", step, got.AccessLogEnabled, want)
	}
}
