package services

import (
	"context"
	"errors"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

// signInAs completes a sign-in for subject-one with the given extra claims.
func (f managementOIDCFixture) signInAs(t *testing.T, role string, claims map[string]any) (*models.User, error) {
	t.Helper()
	cookie, state := f.flow(t, role)
	for name, value := range claims {
		f.provider.claims[name] = value
	}
	return f.svc.Callback(context.Background(), cookie, state, "test-code", "192.0.2.30")
}

func (f managementOIDCFixture) localUser(t *testing.T, email, role string) *models.User {
	t.Helper()
	user, err := f.users.Create(context.Background(), nil, models.CreateUserInput{Email: email, Password: "local-password", Role: role}, "")
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (f managementOIDCFixture) identityCount(t *testing.T, userID int64) int {
	t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM user_identities WHERE user_id=?`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOIDCLinksVerifiedEmailToExistingAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"email_verified", map[string]any{"email_verified": true}},
		{"Entra xms_edov", map[string]any{"xms_edov": true}},
		{"string true, different case", map[string]any{"email": "Operator@Example.com", "email_verified": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			f.localUser(t, "keep-admin@example.com", "admin")
			local := f.localUser(t, "operator@example.com", "viewer")
			user, err := f.signInAs(t, "operators", tc.claims)
			if err != nil {
				t.Fatal(err)
			}
			if user.ID != local.ID || user.AuthSource != "local" || user.Role != "admin" {
				t.Fatalf("signed in as %d (%s, %s), want local account %d with the mapped role", user.ID, user.AuthSource, user.Role, local.ID)
			}
			var details string
			if err := f.db.QueryRow(`SELECT details FROM audit_log WHERE action='oidc_identity_link' AND user_id=?`, local.ID).Scan(&details); err != nil {
				t.Fatalf("link not audited: %v", err)
			}
			if _, err := NewSessionService(f.db, "session-test-secret").Issue(context.Background(), user, "oidc"); err != nil {
				t.Fatalf("linked account cannot start an SSO session: %v", err)
			}
			again, err := f.signInAs(t, "operators", map[string]any{"email": "changed@example.com"})
			if err != nil || again.ID != local.ID {
				t.Fatalf("later sign-in did not use the linked identity: %v", err)
			}
		})
	}
}

func TestOIDCEmailLinkRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, f managementOIDCFixture, local *models.User)
		claims map[string]any
		reason string
	}{
		{"unverified", nil, map[string]any{}, "email_unverified"},
		{"verified false", nil, map[string]any{"email_verified": false, "xms_edov": "false"}, "email_unverified"},
		{"domain not allowed", func(t *testing.T, f managementOIDCFixture, _ *models.User) {
			c, err := f.svc.Config(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			c.AllowedEmailDomains = "corp.example.org"
			if err := f.svc.SaveConfig(context.Background(), *c); err != nil {
				t.Fatal(err)
			}
		}, map[string]any{"email_verified": true}, "email_domain"},
		{"already linked to this provider", func(t *testing.T, f managementOIDCFixture, local *models.User) {
			if _, err := f.db.Exec(`INSERT INTO user_identities(user_id,issuer,subject) VALUES(?,?,'subject-two')`, local.ID, f.provider.server.URL); err != nil {
				t.Fatal(err)
			}
		}, map[string]any{"email_verified": true}, "email_in_use"},
		{"inactive account", func(t *testing.T, f managementOIDCFixture, local *models.User) {
			if _, err := f.db.Exec(`UPDATE users SET is_active=0 WHERE id=?`, local.ID); err != nil {
				t.Fatal(err)
			}
		}, map[string]any{"email_verified": true}, "inactive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			local := f.localUser(t, "operator@example.com", "admin")
			if tc.setup != nil {
				tc.setup(t, f, local)
			}
			before := f.identityCount(t, local.ID)
			_, err := f.signInAs(t, "operators", tc.claims)
			if !errors.Is(err, ErrOIDCDenied) || err.Error() != "OIDC sign-in denied: "+tc.reason {
				t.Fatalf("got %v, want denial %s", err, tc.reason)
			}
			if f.identityCount(t, local.ID) != before {
				t.Fatal("refused sign-in linked an identity")
			}
		})
	}
}

func TestOIDCEmailLinkNeedsARoleMapping(t *testing.T) {
	f := newManagementOIDCFixture(t)
	local := f.localUser(t, "operator@example.com", "admin")
	if _, err := f.signInAs(t, "unmapped", map[string]any{"email_verified": true}); err == nil || err.Error() != "OIDC sign-in denied: no_role_mapping" {
		t.Fatalf("got %v", err)
	}
	if f.identityCount(t, local.ID) != 0 {
		t.Fatal("unmapped identity was linked")
	}
}

func TestOIDCProvisionsWhenNoAccountHasTheEmail(t *testing.T) {
	f := newManagementOIDCFixture(t)
	user, err := f.signInAs(t, "observers", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if user.AuthSource != "oidc" || user.Email != "operator@example.com" || user.Role != "viewer" {
		t.Fatalf("provisioned %+v", user)
	}
}
