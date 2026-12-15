// Package dbtest gives tests a fully migrated database without rerunning every
// migration for each test. Only _test.go files may import it
// (internal/architecture/boundaries_test.go).
package dbtest

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/posternproxy/posternproxy/internal/database"
)

const templateName = "template.db"

var (
	templateOnce  sync.Once
	templateBytes []byte
	templateErr   error
)

// Open returns a database in the test's temporary directory with every
// migration applied, closed when the test ends. It copies a database migrated
// once per test binary; database.Open then finds every migration recorded and
// applies none.
func Open(t testing.TB) *sql.DB {
	t.Helper()
	templateOnce.Do(func() { templateBytes, templateErr = buildTemplate() })
	if templateErr != nil {
		t.Fatalf("build migrated template database: %v", templateErr)
	}
	path := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(path, templateBytes, 0o600); err != nil {
		t.Fatalf("write test database: %v", err)
	}
	db, err := database.Open(path)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// buildTemplate migrates a database in a temporary directory, folds its
// write-ahead log into the main file, and returns that file's bytes.
func buildTemplate() ([]byte, error) {
	dir, err := os.MkdirTemp("", "posternproxy-dbtest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	db, err := database.Open(filepath.Join(dir, templateName))
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		db.Close()
		return nil, fmt.Errorf("checkpoint: %w", err)
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(templateName)
}
