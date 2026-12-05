package services

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func newAccessListService(t *testing.T) (*AccessListService, *sql.DB, context.Context) {
	t.Helper()
	db := testDB(t)
	return NewAccessListService(db, NewAuditService(db)), db, context.Background()
}

func TestAccessListMatchModeAndManualRules(t *testing.T) {
	svc, _, ctx := newAccessListService(t)
	created, err := svc.Create(ctx, nil, CreateAccessListInput{
		Name:      "origin",
		MatchMode: models.MatchModePeer,
		Clients: []AccessListClientInput{
			{Address: "192.0.2.5", Directive: "allow"},
		},
	}, "198.51.100.10:1234")
	if err != nil {
		t.Fatal(err)
	}
	if created.MatchMode != models.MatchModePeer || len(created.Clients) != 1 || created.Clients[0].Address != "192.0.2.5/32" {
		t.Fatalf("created %+v", created)
	}
	if len(created.Feeds) != 0 {
		t.Fatalf("feeds should be empty, got %+v", created.Feeds)
	}

	updated, err := svc.Update(ctx, nil, created.ID, CreateAccessListInput{
		Name: "origin renamed",
		Clients: []AccessListClientInput{
			{Address: "192.0.2.5/32", Directive: "allow"},
			{Address: "192.0.2.6/32", Directive: "deny"},
		},
	}, "198.51.100.10:1234")
	if err != nil {
		t.Fatal(err)
	}
	if updated.MatchMode != models.MatchModePeer || updated.Name != "origin renamed" || len(updated.Clients) != 2 {
		t.Fatalf("empty match mode must keep peer, got %+v", updated)
	}

	for _, bad := range []CreateAccessListInput{
		{Name: "bad", MatchMode: "socket"},
		{Name: "wide", Clients: []AccessListClientInput{{Address: "0.0.0.0/0", Directive: "allow"}}},
		{Name: "junk", Clients: []AccessListClientInput{{Address: "not-a-cidr", Directive: "deny"}}},
	} {
		if _, err := svc.Create(ctx, nil, bad, "test"); err == nil {
			t.Fatalf("accepted bad input %+v", bad)
		}
	}
}

func TestAccessListFeedSnapshotRefreshAndManualEntries(t *testing.T) {
	svc, db, ctx := newAccessListService(t)
	list, err := svc.Create(ctx, nil, CreateAccessListInput{
		Name:      "lock",
		MatchMode: models.MatchModePeer,
		Clients:   []AccessListClientInput{{Address: "192.0.2.9/32", Directive: "deny"}},
	}, "203.0.113.4:9")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.PreviewFeed(ctx, FeedPreviewInput{Kind: "provider", Ref: "aws-cloudfront", Directive: "allow", UseSnapshot: true}); err == nil {
		t.Fatal("provider without a snapshot must be refused")
	}
	preview, err := svc.PreviewFeed(ctx, FeedPreviewInput{Kind: "provider", Ref: "cloudflare", Directive: "allow", UseSnapshot: true})
	if err != nil {
		t.Fatal(err)
	}
	if preview.AsOf == "" || preview.Count != len(preview.Ranges) || preview.Count < 2 || len(preview.Added) != preview.Count {
		t.Fatalf("preview %+v", preview)
	}

	saved, err := svc.SaveFeed(ctx, nil, list.ID, 0, SaveFeedInput{
		Kind: "provider", Ref: "cloudflare", Directive: "allow", AsOf: preview.AsOf, Ranges: preview.Ranges,
	}, "203.0.113.4:9")
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Feeds) != 1 || saved.Feeds[0].RangeCount != preview.Count || len(saved.Clients) != 1 {
		t.Fatalf("save mixed feed into manual rules: %+v", saved)
	}
	if saved.Clients[0].Address != "192.0.2.9/32" {
		t.Fatalf("manual entry changed: %+v", saved.Clients)
	}

	replaced, err := svc.SaveFeed(ctx, nil, list.ID, saved.Feeds[0].ID, SaveFeedInput{
		Kind: "provider", Ref: "cloudflare", Directive: "allow", AsOf: "2026-01-01", Ranges: []string{"192.0.2.0/24"},
	}, "203.0.113.4:9")
	if err != nil {
		t.Fatal(err)
	}
	if replaced.Feeds[0].RangeCount != 1 || len(replaced.Clients) != 1 {
		t.Fatalf("refresh touched manual entries: %+v", replaced)
	}
	again, err := svc.PreviewFeed(ctx, FeedPreviewInput{
		Kind: "provider", Ref: "cloudflare", Directive: "allow", UseSnapshot: true, FeedID: replaced.Feeds[0].ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Removed) != 1 || again.Removed[0] != "192.0.2.0/24" || again.Count < 2 {
		t.Fatalf("refresh preview did not diff the saved feed: %+v", again)
	}
	afterPreview, err := svc.GetByID(ctx, list.ID)
	if err != nil || afterPreview.Feeds[0].RangeCount != 1 || afterPreview.Feeds[0].AsOf != "2026-01-01" {
		t.Fatalf("preview persisted: %+v %v", afterPreview, err)
	}

	if _, err := svc.DeleteFeed(ctx, nil, list.ID, replaced.Feeds[0].ID, "203.0.113.4:9"); err != nil {
		t.Fatal(err)
	}
	gone, err := svc.GetByID(ctx, list.ID)
	if err != nil || len(gone.Feeds) != 0 || len(gone.Clients) != 1 {
		t.Fatalf("delete feed removed manual rules: %+v %v", gone, err)
	}

	var actions string
	if err := db.QueryRow(`SELECT GROUP_CONCAT(action, ',') FROM audit_log`).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"create", "create_feed", "update_feed", "delete_feed"} {
		if !strings.Contains(actions, action) {
			t.Fatalf("audit actions %q missing %s", actions, action)
		}
	}
	var details string
	if err := db.QueryRow(`SELECT details FROM audit_log WHERE action = 'create_feed'`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"before"`) || !strings.Contains(details, `"after"`) || !strings.Contains(details, "cloudflare") {
		t.Fatalf("feed audit missing before/after: %s", details)
	}
}

func TestAccessListFeedRejectsUnsafeSources(t *testing.T) {
	svc, _, ctx := newAccessListService(t)
	cases := []FeedPreviewInput{
		{Kind: "url", Ref: "http://example.com/list.txt", Directive: "deny"},
		{Kind: "url", Ref: "https://127.0.0.1/list.txt", Directive: "deny"},
		{Kind: "url", Ref: "https://10.1.2.3/list.txt", Directive: "allow"},
		{Kind: "url", Ref: "https://169.254.169.254/latest", Directive: "deny"},
		{Kind: "provider", Ref: "not-a-provider", Directive: "allow", UseSnapshot: true},
	}
	for _, in := range cases {
		t.Run(in.Ref, func(t *testing.T) {
			if _, err := svc.PreviewFeed(ctx, in); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}

	wide := make([]string, 0, maxAccessListFeedRanges+1)
	for i := 0; i < maxAccessListFeedRanges+1; i++ {
		wide = append(wide, fmt.Sprintf("2001:db8:%x:%x::/64", i>>8, i&0xff))
	}
	if _, err := validateFeedRanges(wide); err == nil || !strings.Contains(err.Error(), fmt.Sprint(maxAccessListFeedRanges+1)) {
		t.Fatalf("oversized feed error = %v", err)
	}
	if _, err := validateFeedRanges([]string{"0.0.0.0/0"}); err == nil {
		t.Fatal("0.0.0.0/0 should be rejected")
	}
	if _, err := validateFeedRanges([]string{"not-a-cidr"}); err == nil {
		t.Fatal("invalid CIDR should be rejected")
	}
}
