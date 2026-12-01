package services

import (
	"context"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func newTrustedProxyService(t *testing.T) (*ServerService, context.Context) {
	t.Helper()
	db := testDB(t)
	return &ServerService{db: db, audit: NewAuditService(db)}, context.Background()
}

func TestSetAndGetTrustedProxies(t *testing.T) {
	svc, ctx := newTrustedProxyService(t)

	err := svc.SetTrustedProxies(ctx, nil, 1, trustedProxyUpdate([]string{"10.0.0.0/8", "2001:db8::/32"}, "CF-Connecting-IP"), "test")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	cfg, err := svc.GetTrustedProxies(ctx, 1)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(cfg.Ranges) != 2 || cfg.Source != "custom" || cfg.ClientIPHeader != "CF-Connecting-IP" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	// Clearing returns an empty, non-null range list (edge-facing).
	if err := svc.SetTrustedProxies(ctx, nil, 1, trustedProxyUpdate(nil, ""), "test"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	cfg, _ = svc.GetTrustedProxies(ctx, 1)
	if cfg.Ranges == nil || len(cfg.Ranges) != 0 || cfg.ClientIPHeader != "X-Forwarded-For" {
		t.Fatalf("expected cleared config with default header, got %+v", cfg)
	}
}

func TestSetTrustedProxiesRejectsBadInput(t *testing.T) {
	svc, ctx := newTrustedProxyService(t)
	cases := map[string]struct {
		ranges []string
		header string
	}{
		"trust everything": {[]string{"0.0.0.0/0"}, ""},
		"invalid cidr":     {[]string{"not-a-cidr"}, ""},
		"invalid header":   {[]string{"10.0.0.0/8"}, "Bad Header!"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := svc.SetTrustedProxies(ctx, nil, 1, trustedProxyUpdate(tc.ranges, tc.header), "test"); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestSetTrustedProxiesUnknownServer(t *testing.T) {
	svc, ctx := newTrustedProxyService(t)
	if err := svc.SetTrustedProxies(ctx, nil, 999, trustedProxyUpdate([]string{"10.0.0.0/8"}, ""), "test"); err != ErrServerNotFound {
		t.Fatalf("expected ErrServerNotFound, got %v", err)
	}
}

func TestSeedTrustedProxiesFromEnvRunsOnce(t *testing.T) {
	svc, ctx := newTrustedProxyService(t)
	if err := svc.SeedTrustedProxiesFromEnv(ctx, map[int64][]string{1: {"192.0.2.1/32"}}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, _ := svc.GetTrustedProxies(ctx, 1)
	if len(cfg.Ranges) != 1 {
		t.Fatalf("expected seeded range, got %+v", cfg)
	}
	// A second run must not re-seed over a since-cleared value.
	if err := svc.SetTrustedProxies(ctx, nil, 1, trustedProxyUpdate(nil, ""), "test"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedTrustedProxiesFromEnv(ctx, map[int64][]string{1: {"192.0.2.1/32"}}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = svc.GetTrustedProxies(ctx, 1)
	if len(cfg.Ranges) != 0 {
		t.Fatalf("seed re-applied after clear: %+v", cfg)
	}
}

func trustedProxyUpdate(ranges []string, header string) models.TrustedProxyUpdate {
	return models.TrustedProxyUpdate{Ranges: ranges, ClientIPHeader: header}
}
