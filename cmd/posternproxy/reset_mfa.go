package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/posternproxy/posternproxy/internal/config"
	"github.com/posternproxy/posternproxy/internal/database"
	"github.com/posternproxy/posternproxy/internal/services"
)

func runResetMFA(args []string) {
	if err := resetMFA(args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func resetMFA(args []string) error {
	flags := flag.NewFlagSet("reset-mfa", flag.ContinueOnError)
	email := flags.String("email", "", "email address of the account to reset (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *email == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: posternproxy reset-mfa --email <address>")
	}
	cfg := config.Load()
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	ctx := context.Background()
	audit := services.NewAuditService(db)
	users := services.NewUserService(db, audit)
	user, err := findAdminUser(ctx, users, *email)
	if err != nil {
		return err
	}
	mfa := services.NewMFAService(db, cfg.EncryptionKey, users)
	if err = mfa.Reset(ctx, user.ID); err != nil {
		return fmt.Errorf("reset MFA: %w", err)
	}
	if err = audit.Log(ctx, nil, "mfa_reset", "user", &user.ID, map[string]string{"actor": "cli"}, "cli"); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "MFA reset. Existing sessions have been revoked.")
	return nil
}
