package services

import (
	"context"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestManagementOIDCUnlinkBeforeSessionIssue(t *testing.T) {
	f := newManagementOIDCFixture(t)
	ctx := context.Background()
	local, err := f.users.Create(ctx, nil, models.CreateUserInput{Email: "linked@example.com", Password: "local-password", Role: "admin"}, "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := f.svc.Link(ctx, local.ID, f.provider.server.URL, "subject-one")
	if err != nil {
		t.Fatal(err)
	}
	resolved := f.login(t, "operators")
	if resolved.OIDCIdentityID != identity {
		t.Fatal("OIDC resolution did not retain verified identity")
	}
	if err := f.svc.Unlink(ctx, local.ID, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionService(f.db, "session-test-secret").Issue(ctx, resolved, "oidc"); err == nil {
		t.Fatal("unlinked identity issued a new session")
	}
}

func TestManagementMFAReenrollmentBeforeSessionIssue(t *testing.T) {
	f := newManagementMFAFixture(t)
	ctx := context.Background()
	verified, method, err := f.mfa.Verify(ctx, f.challenge(t), "", f.codes[0])
	if err != nil {
		t.Fatal(err)
	}
	if verified.MFAVerifiedSecret == "" {
		t.Fatal("MFA verification did not retain enrollment identity")
	}
	if err := f.mfa.Reset(ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	secret, _, err := f.mfa.Enroll(ctx, f.user.ID, managementMFAPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.mfa.Manage(ctx, f.user.ID, "", managementMFACode(t, secret, -30), "confirm"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionService(f.db, "session-test-secret").Issue(ctx, verified, method); err == nil {
		t.Fatal("replaced MFA enrollment issued a session from stale verification")
	}
}
