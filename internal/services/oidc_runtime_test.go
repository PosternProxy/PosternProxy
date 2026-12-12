package services

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestOIDCRoleClaimRejectsMixedArrays(t *testing.T) {
	config := &OIDCConfig{RoleClaim: "groups", Mappings: []OIDCMapping{{ClaimValue: "operators", Role: "admin"}}}
	for _, raw := range []string{`["operators",null]`, `[null,"operators"]`, `["operators",42]`, `["operators",{}]`} {
		if role := mappedOIDCRole(config, map[string]json.RawMessage{"groups": json.RawMessage(raw)}); role != "" {
			t.Errorf("malformed claim %s granted %s", raw, role)
		}
	}
}

func TestOIDCRedirectUsesRuntimeControllerURL(t *testing.T) {
	db := testDB(t)
	settings := NewSettingsService(db)
	settings.ConfigureRuntime("", "", "https://proxy.example.com")
	service := NewOIDCService(db, [32]byte{}, settings, NewUserService(db, NewAuditService(db)))
	config, err := service.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if config.RedirectURI != "https://proxy.example.com/api/auth/oidc/callback" {
		t.Fatalf("redirect did not use effective controller URL: %s", config.RedirectURI)
	}
}

func TestOIDCRoleSyncAuditsClientIP(t *testing.T) {
	f := newManagementOIDCFixture(t)
	f.login(t, "operators")
	if _, err := f.users.Create(context.Background(), nil, models.CreateUserInput{
		Email: "other-admin@example.com", Password: "other-password", Role: "admin",
	}, ""); err != nil {
		t.Fatal(err)
	}
	cookie, state := f.flow(t, "observers")
	if _, err := f.svc.Callback(context.Background(), cookie, state, "test-code", "192.0.2.25"); err != nil {
		t.Fatal(err)
	}
	var ip string
	if err := f.db.QueryRow(`SELECT ip_address FROM audit_log WHERE action='role_sync' ORDER BY id DESC LIMIT 1`).Scan(&ip); err != nil {
		t.Fatal(err)
	}
	if ip != "192.0.2.25" {
		t.Fatalf("role sync IP: %s", ip)
	}
}
