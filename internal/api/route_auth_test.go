package api_test

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/api"
	"github.com/posternproxy/posternproxy/internal/database/dbtest"
	"github.com/posternproxy/posternproxy/internal/models"
)

// authClass is the declared authentication/authorization level of a route. Every
// route the router registers must appear in authRegistry with its class; the
// inventory test fails the build when a route is added without declaring one.
type authClass int

const (
	classPublic        authClass = iota // reachable without credentials
	classAuthenticated                  // any valid session or API token
	classSession                        // interactive user session only
	classAdmin                          // admin role required
	classAgentToken                     // agent bearer token, enforced in-handler
)

type routeAuth struct {
	method   string
	pattern  string // route pattern as chi.Walk reports it
	testPath string // concrete path for behavioral checks ({id} filled in)
	class    authClass
}

// hostRouteAuth returns the 7 standard host endpoints for a prefix: two reads
// open to any authenticated user, five mutations requiring admin.
func hostRouteAuth(prefix string) []routeAuth {
	base := "/api/" + prefix
	return []routeAuth{
		{"GET", base + "/", base + "/", classAuthenticated},
		{"GET", base + "/{id}", base + "/1", classAuthenticated},
		{"POST", base + "/", base + "/", classAdmin},
		{"PUT", base + "/{id}", base + "/1", classAdmin},
		{"DELETE", base + "/{id}", base + "/1", classAdmin},
		{"POST", base + "/{id}/enable", base + "/1/enable", classAdmin},
		{"POST", base + "/{id}/disable", base + "/1/disable", classAdmin},
	}
}

func authRegistry() []routeAuth {
	reg := []routeAuth{
		{"GET", "/api/auth/oidc/config", "/api/auth/oidc/config", classPublic},
		{"GET", "/api/auth/oidc/login", "/api/auth/oidc/login", classPublic},
		{"GET", "/api/auth/oidc/callback", "/api/auth/oidc/callback", classPublic},
		{"GET", "/api/settings/oidc", "/api/settings/oidc", classAdmin},
		{"PUT", "/api/settings/oidc", "/api/settings/oidc", classAdmin},
		{"PUT", "/api/settings/oidc/mappings", "/api/settings/oidc/mappings", classAdmin},
		{"POST", "/api/settings/oidc/test", "/api/settings/oidc/test", classAdmin},
		{"GET", "/api/users/{id}/identities", "/api/users/1/identities", classAdmin},
		{"POST", "/api/users/{id}/identities", "/api/users/1/identities", classAdmin},
		{"DELETE", "/api/users/{id}/identities/{identityId}", "/api/users/1/identities/1", classAdmin},
		{"POST", "/api/auth/mfa/verify", "/api/auth/mfa/verify", classPublic},
		{"GET", "/api/account/mfa/", "/api/account/mfa/", classSession},
		{"DELETE", "/api/account/mfa/", "/api/account/mfa/", classSession},
		{"POST", "/api/account/mfa/enroll", "/api/account/mfa/enroll", classSession},
		{"POST", "/api/account/mfa/confirm", "/api/account/mfa/confirm", classSession},
		{"POST", "/api/account/mfa/recovery-codes", "/api/account/mfa/recovery-codes", classSession},
		{"POST", "/api/users/{id}/mfa/reset", "/api/users/1/mfa/reset", classAdmin},
		{"GET", "/api/version", "/api/version", classPublic},
		{"POST", "/api/auth/login", "/api/auth/login", classPublic},
		{"POST", "/api/auth/refresh", "/api/auth/refresh", classPublic},
		{"POST", "/api/auth/logout", "/api/auth/logout", classAuthenticated},
		{"GET", "/api/auth/me", "/api/auth/me", classAuthenticated},

		{"GET", "/api/users/", "/api/users/", classAdmin},
		{"POST", "/api/users/", "/api/users/", classAdmin},
		{"GET", "/api/users/{id}", "/api/users/1", classAdmin},
		{"PUT", "/api/users/{id}", "/api/users/1", classAdmin},
		{"DELETE", "/api/users/{id}", "/api/users/1", classAdmin},
		{"PUT", "/api/users/{id}/password", "/api/users/1/password", classAdmin},

		{"GET", "/api/access-lists/providers", "/api/access-lists/providers", classAuthenticated},
		{"POST", "/api/access-lists/feed-preview", "/api/access-lists/feed-preview", classAdmin},
		{"GET", "/api/access-lists/", "/api/access-lists/", classAuthenticated},
		{"GET", "/api/access-lists/{id}", "/api/access-lists/1", classAuthenticated},
		{"POST", "/api/access-lists/", "/api/access-lists/", classAdmin},
		{"PUT", "/api/access-lists/{id}", "/api/access-lists/1", classAdmin},
		{"DELETE", "/api/access-lists/{id}", "/api/access-lists/1", classAdmin},
		{"POST", "/api/access-lists/{id}/feeds", "/api/access-lists/1/feeds", classAdmin},
		{"POST", "/api/access-lists/{id}/feeds/{feedID}/refresh", "/api/access-lists/1/feeds/1/refresh", classAdmin},
		{"PUT", "/api/access-lists/{id}/feeds/{feedID}", "/api/access-lists/1/feeds/1", classAdmin},
		{"DELETE", "/api/access-lists/{id}/feeds/{feedID}", "/api/access-lists/1/feeds/1", classAdmin},

		{"GET", "/api/certificates/managed", "/api/certificates/managed", classAdmin},
		{"GET", "/api/certificates/managed/environment", "/api/certificates/managed/environment", classAdmin},
		{"POST", "/api/certificates/managed/sync", "/api/certificates/managed/sync", classAdmin},
		{"POST", "/api/certificates/managed/{id}/reissue", "/api/certificates/managed/1/reissue", classAdmin},
		{"GET", "/api/certificates/", "/api/certificates/", classAuthenticated},
		{"GET", "/api/certificates/{id}", "/api/certificates/1", classAuthenticated},
		{"POST", "/api/certificates/upload", "/api/certificates/upload", classAdmin},
		{"DELETE", "/api/certificates/{id}", "/api/certificates/1", classAdmin},

		{"GET", "/api/servers/", "/api/servers/", classAdmin},
		{"GET", "/api/servers/capabilities", "/api/servers/capabilities", classAdmin},
		{"GET", "/api/servers/trusted-proxies", "/api/servers/trusted-proxies", classAdmin},
		{"GET", "/api/servers/trusted-proxy-providers", "/api/servers/trusted-proxy-providers", classAdmin},
		{"POST", "/api/servers/trusted-proxy-providers/{provider}/refresh", "/api/servers/trusted-proxy-providers/cloudflare/refresh", classAdmin},
		{"POST", "/api/servers/trusted-proxy-refresh-url", "/api/servers/trusted-proxy-refresh-url", classAdmin},
		{"POST", "/api/servers/", "/api/servers/", classAdmin},
		{"GET", "/api/servers/{id}", "/api/servers/1", classAdmin},
		{"PUT", "/api/servers/{id}", "/api/servers/1", classAdmin},
		{"DELETE", "/api/servers/{id}", "/api/servers/1", classAdmin},
		{"GET", "/api/servers/{id}/status", "/api/servers/1/status", classAdmin},
		{"POST", "/api/servers/{id}/resync", "/api/servers/1/resync", classAdmin},
		{"PUT", "/api/servers/{id}/http2", "/api/servers/1/http2", classAdmin},
		{"PUT", "/api/servers/{id}/tls-validation", "/api/servers/1/tls-validation", classAdmin},
		{"GET", "/api/servers/{id}/trusted-proxies", "/api/servers/1/trusted-proxies", classAdmin},
		{"PUT", "/api/servers/{id}/trusted-proxies", "/api/servers/1/trusted-proxies", classAdmin},
		{"GET", "/api/servers/{id}/access-log-settings", "/api/servers/1/access-log-settings", classAdmin},
		{"PUT", "/api/servers/{id}/access-log-settings", "/api/servers/1/access-log-settings", classAdmin},
		{"GET", "/api/servers/{id}/access-logs", "/api/servers/1/access-logs", classAdmin},
		{"POST", "/api/servers/{id}/provision", "/api/servers/1/provision", classAdmin},
		{"GET", "/api/servers/{id}/provision-log", "/api/servers/1/provision-log", classAdmin},
		{"POST", "/api/servers/{id}/join-token", "/api/servers/1/join-token", classAdmin},
		{"DELETE", "/api/servers/{id}/join-token", "/api/servers/1/join-token", classAdmin},
		{"POST", "/api/servers/{id}/reset-join", "/api/servers/1/reset-join", classAdmin},
		{"POST", "/api/servers/{id}/agent-credentials", "/api/servers/1/agent-credentials", classAdmin},

		{"GET", "/api/tokens/", "/api/tokens/", classAuthenticated},
		{"POST", "/api/tokens/", "/api/tokens/", classSession},
		{"DELETE", "/api/tokens/{id}", "/api/tokens/1", classAuthenticated},

		{"GET", "/api/audit-log", "/api/audit-log", classAdmin},
		{"GET", "/api/waf-events", "/api/waf-events", classAdmin},
		{"GET", "/api/security-events", "/api/security-events", classAdmin},
		{"GET", "/api/configuration", "/api/configuration", classAuthenticated},

		{"GET", "/api/health/upstreams", "/api/health/upstreams", classAuthenticated},
		{"GET", "/api/health/tls", "/api/health/tls", classAuthenticated},

		{"GET", "/api/dashboard/stats", "/api/dashboard/stats", classAuthenticated},

		{"GET", "/api/settings/", "/api/settings/", classAdmin},
		{"PUT", "/api/settings/", "/api/settings/", classAdmin},

		{"GET", "/api/system/environment", "/api/system/environment", classAdmin},

		{"GET", "/api/backup/export", "/api/backup/export", classAdmin},
		{"POST", "/api/backup/export", "/api/backup/export", classAdmin},
		{"POST", "/api/backup/restore", "/api/backup/restore", classAdmin},
		{"POST", "/api/backup/import", "/api/backup/import", classAdmin},

		{"GET", "/api/config-history/", "/api/config-history/", classAuthenticated},
		{"POST", "/api/config-history/{id}/rollback", "/api/config-history/1/rollback", classAdmin},

		{"POST", "/api/import/nginx/preview", "/api/import/nginx/preview", classAdmin},
		{"POST", "/api/import/nginx/confirm", "/api/import/nginx/confirm", classAdmin},

		{"GET", "/ws/agent", "/ws/agent", classAgentToken},
		{"GET", "/agent/verify", "/agent/verify", classAgentToken},

		{"GET", "/*", "/", classPublic},
	}
	for _, prefix := range []string{"proxy-hosts", "redirection-hosts", "dead-hosts", "stream-hosts"} {
		reg = append(reg, hostRouteAuth(prefix)...)
	}
	for _, prefix := range []string{"proxy-hosts", "redirection-hosts", "dead-hosts"} {
		reg = append(reg, routeAuth{"GET", "/api/" + prefix + "/{id}/access-logs", "/api/" + prefix + "/1/access-logs", classAdmin})
	}
	return reg
}

func registryKey(method, pattern string) string { return method + " " + pattern }

// TestRouteInventoryIsDeclared walks the real router and asserts that every
// registered route is declared in authRegistry, and that the registry has no
// stale entries. A new route added without a declared auth class fails here.
func TestRouteInventoryIsDeclared(t *testing.T) {
	db := dbtest.Open(t)
	t.Cleanup(func() { db.Close() })
	router := api.NewRouter(api.RouterConfig{
		DB:         db,
		JWTSecret:  "test-secret",
		FrontendFS: fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("ok")}},
	})

	declared := map[string]bool{}
	for _, r := range authRegistry() {
		declared[registryKey(r.method, r.pattern)] = true
	}

	walked := map[string]bool{}
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		walked[registryKey(method, route)] = true
		return nil
	})
	if err != nil {
		t.Fatalf("walk router: %v", err)
	}

	var undeclared, stale []string
	for key := range walked {
		if !declared[key] {
			undeclared = append(undeclared, key)
		}
	}
	for key := range declared {
		if !walked[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(undeclared)
	sort.Strings(stale)
	for _, key := range undeclared {
		t.Errorf("undeclared entry point %q: add it to authRegistry with its auth class", key)
	}
	for _, key := range stale {
		t.Errorf("stale authRegistry entry %q: no such route is registered", key)
	}
}

// TestDeclaredAuthIsEnforced drives each declared route through the router to
// confirm the declaration matches real behavior: authed routes reject missing
// credentials, and admin routes reject a non-admin session.
func TestDeclaredAuthIsEnforced(t *testing.T) {
	f := newAuthFixture(t)
	viewer, err := f.users.Create(context.Background(), nil, models.CreateUserInput{Email: "viewer@test.invalid", Name: "Viewer", Password: "test-password", Role: "viewer"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	viewerSession, err := f.sessions.Issue(context.Background(), viewer)
	if err != nil {
		t.Fatal(err)
	}

	for _, r := range authRegistry() {
		if r.class == classPublic || r.class == classAgentToken {
			continue
		}
		name := fmt.Sprintf("%s %s", r.method, r.pattern)
		t.Run("no-credential/"+name, func(t *testing.T) {
			rr := f.request(r.method, r.testPath, "", `{}`)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 without credentials, got %d %s", rr.Code, rr.Body)
			}
		})
		if r.class == classAdmin {
			t.Run("non-admin/"+name, func(t *testing.T) {
				rr := f.request(r.method, r.testPath, viewerSession.AccessToken, `{}`)
				if rr.Code != http.StatusForbidden {
					t.Fatalf("expected 403 for a viewer session, got %d %s", rr.Code, rr.Body)
				}
			})
		}
	}
}
