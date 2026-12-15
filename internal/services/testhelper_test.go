package services

import (
	"database/sql"
	"testing"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/database/dbtest"
)

// testDB opens an isolated SQLite database with all migrations applied.
func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db := dbtest.Open(t)
	t.Cleanup(func() { db.Close() })
	return db
}

// Storage tests omit synchronization; application tests supply an active sync
// service and verify Caddy failures separately.
func nullCaddy() *caddy.Client {
	return caddy.NewClient("http://localhost:0")
}
