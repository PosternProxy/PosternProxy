package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/models"
)

func TestLocalServerStatus(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config/" {
			t.Errorf("unexpected Caddy request: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(api.Close)
	unavailable := httptest.NewServer(http.NotFoundHandler())
	unavailableURL := unavailable.URL
	unavailable.Close()
	installedBinary := buildCaddyVersionFixture(t)

	for _, tc := range []struct {
		name    string
		client  *caddy.Client
		online  bool
		binary  string
		version string
	}{
		{"healthy Caddy without a readable binary", caddy.NewClient(api.URL), true, "", ""},
		{"unavailable Caddy", caddy.NewClient(unavailableURL), false, "", ""},
		{"unconfigured Caddy", nil, false, "", ""},
		{"installed development Caddy", caddy.NewClient(api.URL), true, installedBinary, "(devel)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			svc := NewServerService(db, nil, nil, nil, tc.client, [32]byte{}, "", "")
			svc.startedAt = time.Now().Add(-2 * time.Hour)
			binary := tc.binary
			if binary == "" {
				binary = filepath.Join(t.TempDir(), "missing-caddy")
			}
			svc.ConfigureArtifacts(binary, "dev")

			local, err := svc.GetByID(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if local == nil {
				t.Fatal("seeded local server missing")
			}
			assertLocalServerStatus(t, local, tc.online, tc.version)

			servers, err := svc.List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(servers) != 1 || !servers[0].IsLocal {
				t.Fatalf("expected only the local server, got %v", servers)
			}
			assertLocalServerStatus(t, servers[0], tc.online, tc.version)
		})
	}
}

func assertLocalServerStatus(t *testing.T, srv *models.Server, online bool, version string) {
	t.Helper()
	if srv.Online != online {
		t.Errorf("online = %v, want %v", srv.Online, online)
	}
	wantStatus := "offline"
	if online {
		wantStatus = "online"
	}
	if srv.Status != wantStatus {
		t.Errorf("status = %q, want %q", srv.Status, wantStatus)
	}
	if srv.UptimeSeconds < 7200 || srv.UptimeSeconds > 7205 {
		t.Errorf("uptime = %d, want approximately two hours of controller runtime", srv.UptimeSeconds)
	}
	if srv.CaddyVersion != version {
		t.Errorf("Caddy version = %q, want %q", srv.CaddyVersion, version)
	}
}

func buildCaddyVersionFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "stub"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":        "module example.com/caddy-fixture\n\ngo 1.24\n\nrequire github.com/caddyserver/caddy/v2 v2.10.2\nreplace github.com/caddyserver/caddy/v2 => ./stub\n",
		"main.go":       "package main\nimport caddy \"github.com/caddyserver/caddy/v2\"\nfunc main() { caddy.Run() }\n",
		"stub/go.mod":   "module github.com/caddyserver/caddy/v2\n\ngo 1.24\n",
		"stub/caddy.go": "package caddy\nfunc Run() {}\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(dir, "caddy.exe")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Caddy metadata fixture: %v\n%s", err, output)
	}
	return binary
}

func TestServerServiceStartsUptimeClock(t *testing.T) {
	before := time.Now()
	svc := NewServerService(nil, nil, nil, nil, nil, [32]byte{}, "", "")
	if svc.startedAt.Before(before) || svc.startedAt.After(time.Now()) {
		t.Fatalf("controller uptime clock was not initialized: %v", svc.startedAt)
	}
}

func TestRemoteServerTelemetryPreserved(t *testing.T) {
	svc := NewServerService(nil, nil, nil, nil, nil, [32]byte{}, "", "")
	svc.startedAt = time.Now().Add(-2 * time.Hour)
	lastStatus := "2026-11-30T12:00:00Z"
	remote := &models.Server{
		ID: 2, Status: "online", CaddyVersion: "v2.10.2", UptimeSeconds: 456,
		ActiveRoutes: 3, LastStatusAt: &lastStatus,
	}
	svc.reconcileStatus(remote)
	if remote.CaddyVersion != "v2.10.2" || remote.UptimeSeconds != 456 || remote.ActiveRoutes != 3 || remote.LastStatusAt == nil || *remote.LastStatusAt != lastStatus {
		t.Fatalf("remote heartbeat telemetry was changed: %+v", remote)
	}
}
