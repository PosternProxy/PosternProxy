package services

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/security"
	"github.com/pquerna/otp/totp"
)

type managementMFAFixture struct {
	db     *sql.DB
	users  *UserService
	mfa    *MFAService
	user   *models.User
	secret string
	codes  []string
}

const managementMFAPassword = "correct horse battery staple"

func newManagementMFAFixture(t *testing.T) managementMFAFixture {
	t.Helper()
	db := testDB(t)
	users := NewUserService(db, NewAuditService(db))
	user, err := users.Create(context.Background(), nil, models.CreateUserInput{
		Email: "operator@example.com", Name: "Operator", Password: managementMFAPassword, Role: "admin",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	mfa := NewMFAService(db, [32]byte{1, 2, 3}, users)
	secret, _, err := mfa.Enroll(context.Background(), user.ID, managementMFAPassword)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := mfa.Manage(context.Background(), user.ID, "", managementMFACode(t, secret, -30), "confirm")
	if err != nil {
		t.Fatal(err)
	}
	user, err = users.GetByID(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return managementMFAFixture{db: db, users: users, mfa: mfa, user: user, secret: secret, codes: codes}
}

func managementMFACode(t *testing.T, secret string, offset int64) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now().Add(time.Duration(offset)*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (f managementMFAFixture) challenge(t *testing.T) string {
	t.Helper()
	token, err := f.mfa.Challenge(context.Background(), f.user)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestManagementMFAEnrollmentAndReplay(t *testing.T) {
	f := newManagementMFAFixture(t)
	ctx := context.Background()
	status, err := f.mfa.Status(ctx, f.user.ID)
	if err != nil || !status.Enrolled || status.EnabledAt == nil || status.RecoveryCodesRemaining != 10 {
		t.Fatalf("unexpected enrolled status: %+v, %v", status, err)
	}
	var encrypted string
	if err := f.db.QueryRow(`SELECT totp_secret_encrypted FROM users WHERE id=?`, f.user.ID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if encrypted == f.secret || strings.Contains(encrypted, f.secret) {
		t.Fatal("TOTP secret persisted in plaintext")
	}
	if _, _, err := f.mfa.Enroll(ctx, f.user.ID, managementMFAPassword); err == nil {
		t.Fatal("allowed replacement of an enabled secret")
	}
	if _, _, err := f.mfa.Verify(ctx, f.challenge(t), managementMFACode(t, f.secret, -30), ""); err == nil {
		t.Fatal("confirmation code was replayed to sign in")
	}
	code := managementMFACode(t, f.secret, 30)
	token := f.challenge(t)
	user, method, err := f.mfa.Verify(ctx, token, code, "")
	if err != nil || user.ID != f.user.ID || method != "password+totp" {
		t.Fatalf("valid TOTP sign-in: user %+v, method %q, error %v", user, method, err)
	}
	if _, _, err := f.mfa.Verify(ctx, token, code, ""); err == nil {
		t.Fatal("successful challenge was reused")
	}
	if _, _, err := f.mfa.Verify(ctx, f.challenge(t), code, ""); err == nil {
		t.Fatal("accepted same TOTP through another challenge")
	}
}

func TestManagementMFAChallengeAttemptLimit(t *testing.T) {
	f := newManagementMFAFixture(t)
	token := f.challenge(t)
	for attempt := 1; attempt <= 5; attempt++ {
		if _, _, err := f.mfa.Verify(context.Background(), token, "invalid", ""); err == nil {
			t.Fatal("invalid code accepted")
		}
		var count, attempts int
		if err := f.db.QueryRow(`SELECT count(*), coalesce(max(attempts),0) FROM auth_mfa_challenges WHERE user_id=?`, f.user.ID).Scan(&count, &attempts); err != nil {
			t.Fatal(err)
		}
		if attempt < 5 && (count != 1 || attempts != attempt) {
			t.Fatalf("attempt %d: remaining=%d, attempts=%d", attempt, count, attempts)
		}
		if attempt == 5 && count != 0 {
			t.Fatal("challenge survived five failed attempts")
		}
	}
	if _, _, err := f.mfa.Verify(context.Background(), token, "", f.codes[0]); err == nil {
		t.Fatal("valid recovery code revived exhausted challenge")
	}
}

func TestManagementMFARecoverySingleUseAndHashing(t *testing.T) {
	f := newManagementMFAFixture(t)
	ctx := context.Background()
	var hash string
	if err := f.db.QueryRow(`SELECT code_hash FROM user_recovery_codes WHERE user_id=? ORDER BY id LIMIT 1`, f.user.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash != security.RecoveryCodeHash(f.codes[0]) {
		t.Fatal("recovery code not persisted as expected digest")
	}
	user, method, err := f.mfa.Verify(ctx, f.challenge(t), "", strings.ToUpper(strings.ReplaceAll(f.codes[0], "-", "")))
	if err != nil || user.ID != f.user.ID || method != "password+recovery" {
		t.Fatalf("recovery sign-in: user %+v, method %q, error %v", user, method, err)
	}
	if _, _, err := f.mfa.Verify(ctx, f.challenge(t), "", f.codes[0]); err == nil {
		t.Fatal("used recovery code was accepted")
	}
	status, err := f.mfa.Status(ctx, f.user.ID)
	if err != nil || status.RecoveryCodesRemaining != 9 {
		t.Fatalf("remaining codes: %+v, %v", status, err)
	}
}

func TestManagementMFAExpiredAndInvalidatedChallenges(t *testing.T) {
	for _, change := range []string{"expiry", "password", "role", "inactive"} {
		t.Run(change, func(t *testing.T) {
			f := newManagementMFAFixture(t)
			token := f.challenge(t)
			statements := map[string]string{
				"expiry":   `UPDATE auth_mfa_challenges SET expires_at=datetime('now','-1 second') WHERE user_id=?`,
				"password": `UPDATE users SET password_hash='changed' WHERE id=?`,
				"role":     `UPDATE users SET role='viewer' WHERE id=?`,
				"inactive": `UPDATE users SET is_active=0 WHERE id=?`,
			}
			if _, err := f.db.Exec(statements[change], f.user.ID); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.mfa.Verify(context.Background(), token, "", f.codes[0]); err == nil {
				t.Fatal("accepted invalidated challenge")
			}
		})
	}
}

func TestManagementMFADisableAndResetRevokeSessions(t *testing.T) {
	for _, action := range []string{"disable", "reset"} {
		t.Run(action, func(t *testing.T) {
			f := newManagementMFAFixture(t)
			ctx := context.Background()
			if _, err := NewSessionService(f.db, "test-session-secret").Issue(ctx, f.user); err != nil {
				t.Fatal(err)
			}
			token := f.challenge(t)
			var err error
			if action == "reset" {
				err = f.mfa.Reset(ctx, f.user.ID)
			} else {
				_, err = f.mfa.Manage(ctx, f.user.ID, managementMFAPassword, managementMFACode(t, f.secret, 30), "disable")
			}
			if err != nil {
				t.Fatal(err)
			}
			var count int
			if err := f.db.QueryRow(`SELECT count(*) FROM auth_sessions WHERE user_id=?`, f.user.ID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("MFA removal left active sessions")
			}
			status, err := f.mfa.Status(ctx, f.user.ID)
			if err != nil || status.Enrolled || status.EnabledAt != nil || status.RecoveryCodesRemaining != 0 {
				t.Fatalf("MFA removal left state: %+v, %v", status, err)
			}
			if _, _, err := f.mfa.Verify(ctx, token, "", f.codes[0]); err == nil {
				t.Fatal("MFA removal left usable challenge")
			}
		})
	}
}

func TestManagementMFAConcurrentConsumption(t *testing.T) {
	for _, sharedChallenge := range []bool{true, false} {
		name := "same recovery code"
		if sharedChallenge {
			name = "same challenge"
		}
		t.Run(name, func(t *testing.T) {
			f := newManagementMFAFixture(t)
			tokens := []string{f.challenge(t), ""}
			tokens[1] = tokens[0]
			if !sharedChallenge {
				tokens[1] = f.challenge(t)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			for _, token := range tokens {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, _, err := f.mfa.Verify(context.Background(), token, "", f.codes[0])
					results <- err
				}()
			}
			close(start)
			wg.Wait()
			close(results)
			successes := 0
			for err := range results {
				if err == nil {
					successes++
				}
			}
			if successes != 1 {
				t.Fatalf("concurrent verification succeeded %d times, want once", successes)
			}
		})
	}
}
