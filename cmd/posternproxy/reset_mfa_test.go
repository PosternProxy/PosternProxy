package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/database"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
	"github.com/pquerna/otp/totp"
)

func TestResetMFACommandClearsEnrollmentAndAuditsCLI(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "controller.db")
	t.Setenv("POSTERNPROXY_DATA_DIR", directory)
	t.Setenv("POSTERNPROXY_DB_PATH", path)
	t.Setenv("POSTERNPROXY_JWT_SECRET", "disposable-cli-test-secret")
	db, err := database.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	users := services.NewUserService(db, services.NewAuditService(db))
	user, err := users.Create(ctx, nil, models.CreateUserInput{Email: "operator@example.com", Password: "test-password", Role: "admin"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	mfa := services.NewMFAService(db, [32]byte{1}, users)
	secret, _, err := mfa.Enroll(ctx, user.ID, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mfa.Manage(ctx, user.ID, "", code, "confirm"); err != nil {
		t.Fatal(err)
	}
	if err = resetMFA([]string{"--email", user.Email}); err != nil {
		t.Fatal(err)
	}
	status, err := mfa.Status(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Enrolled || status.RecoveryCodesRemaining != 0 {
		t.Fatalf("reset left MFA enabled: %+v", status)
	}
	var details string
	if err = db.QueryRow(`SELECT details FROM audit_log WHERE action='mfa_reset' AND resource_id=?`, user.ID).Scan(&details); err != nil {
		t.Fatal(err)
	}
	var event map[string]string
	if err = json.Unmarshal([]byte(details), &event); err != nil {
		t.Fatal(err)
	}
	if event["actor"] != "cli" {
		t.Fatalf("missing CLI attribution: %s", details)
	}
}

func TestResetMFARequiresExplicitEmail(t *testing.T) {
	if err := resetMFA(nil); err == nil {
		t.Fatal("reset without email succeeded")
	}
}
