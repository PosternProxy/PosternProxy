package architecture_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This test enforces the package layering recorded in ADR 0014. It parses the
// direct imports of every production (non-test) Go file under internal/ and
// cmd/ and fails on any edge the rules forbid. It is deliberately
// dependency-free: it reads imports with go/parser rather than loading the
// toolchain's package graph.

// forbid denies any import from a package under `from` to a package under `to`.
type forbid struct {
	from   string
	to     string
	reason string
}

// importersOnly denies any import into a package under `to` unless the
// importing package is under one of `allowed`.
type importersOnly struct {
	to      string
	allowed []string
	reason  string
}

var forbidden = []forbid{
	{"internal/models", "internal/services", "domain models must not depend on the services layer"},
	{"internal/models", "internal/api", "domain models must not depend on the HTTP layer"},
	{"internal/models", "internal/auth", "domain models must not depend on auth"},
	{"internal/models", "internal/caddy", "domain models must not depend on caddy"},
	{"internal/models", "internal/provisioner", "domain models must not depend on the provisioner"},
	{"internal/models", "internal/installer", "domain models must not depend on the installer"},
	{"internal/auth", "internal/services", "auth is foundation; it must not depend on the services layer"},
	{"internal/auth", "internal/api", "auth must not depend on the HTTP layer"},
	{"internal/security", "internal/services", "security is foundation; it must not depend on the services layer"},
	{"internal/security", "internal/api", "security must not depend on the HTTP layer"},
	{"internal/security", "internal/auth", "security sits below auth; the dependency runs auth -> security"},
	{"internal/certstore", "internal/services", "certstore is foundation; it must not depend on the services layer"},
	{"internal/certstore", "internal/api", "certstore must not depend on the HTTP layer"},
	{"internal/config", "internal/services", "config is foundation; it must not depend on the services layer"},
	{"internal/config", "internal/api", "config must not depend on the HTTP layer"},
	{"internal/services", "internal/api", "the services layer must not depend on the HTTP layer"},
}

var importers = []importersOnly{
	{"internal/app", []string{"cmd/posternproxy", "internal/app"}, "the composition root may be imported only by the posternproxy binary"},
	{"internal/api", []string{"internal/app", "internal/api"}, "the HTTP layer may be imported only by the composition root"},
	{"internal/database/dbtest", []string{"internal/database/dbtest"}, "test support; only _test.go files may import it"},
	{"internal/caddy/caddytest", []string{"internal/caddy/caddytest"}, "test support; only _test.go files may import it"},
}

const modulePath = "github.com/posternproxy/posternproxy"

func TestImportBoundaries(t *testing.T) {
	root := moduleRoot(t)
	edges := collectEdges(t, root)
	if len(edges) == 0 {
		t.Fatal("no import edges collected; package discovery is broken")
	}

	for _, e := range edges {
		for _, rule := range forbidden {
			if under(e.from, rule.from) && under(e.to, rule.to) {
				t.Errorf("forbidden import %s -> %s: %s", e.from, e.to, rule.reason)
			}
		}
		for _, rule := range importers {
			if !under(e.to, rule.to) {
				continue
			}
			allowed := false
			for _, a := range rule.allowed {
				if under(e.from, a) {
					allowed = true
					break
				}
			}
			if !allowed {
				t.Errorf("forbidden import %s -> %s: %s", e.from, e.to, rule.reason)
			}
		}
	}
}

type edge struct {
	from string // package path relative to the module, e.g. "internal/api"
	to   string
}

func collectEdges(t *testing.T, root string) []edge {
	t.Helper()
	var edges []edge
	fset := token.NewFileSet()
	for _, base := range []string{"internal", "cmd"} {
		walkDir(t, filepath.Join(root, base), func(path string) {
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			rel, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				t.Fatalf("rel %s: %v", path, err)
			}
			from := filepath.ToSlash(rel)
			for _, spec := range f.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					continue
				}
				if !strings.HasPrefix(imp, modulePath+"/") {
					continue
				}
				edges = append(edges, edge{from: from, to: strings.TrimPrefix(imp, modulePath+"/")})
			}
		})
	}
	return edges
}

// under reports whether pkg is prefix itself or a subpackage of it, matching on
// path segments so that "cmd/posternproxy-agent" is not under "cmd/posternproxy".
func under(pkg, prefix string) bool {
	return pkg == prefix || strings.HasPrefix(pkg, prefix+"/")
}

func walkDir(t *testing.T, dir string, visit func(path string)) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	for _, entry := range entries {
		full := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			walkDir(t, full, visit)
			continue
		}
		visit(full)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from test directory")
		}
		dir = parent
	}
}
