package services

// SecurityEventService contract exercised here:
//
//	NewSecurityEventService(db) uses DefaultSecurityEventLimits(): 30 days,
//	50,000 rows. SetLimits replaces the limits for later Record calls; tests
//	use it to make retention observable with a handful of rows. Retention runs
//	inside Record: rows older than MaxAge go first, then each category above
//	its PerCategory limit loses its oldest rows, then the table loses its
//	oldest rows above MaxRows.

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

func TestSecurityEventDefaultLimits(t *testing.T) {
	limits := DefaultSecurityEventLimits()
	if limits.MaxRows != 50_000 || limits.MaxAge != 30*24*time.Hour {
		t.Fatalf("defaults = %+v", limits)
	}
}

func TestSecurityEventRecordAttributesAndValidates(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	remoteID := insertServer(t, db, "Edge", "online")
	otherID := insertServer(t, db, "Other", "online")
	localHost := createHostOn(t, db, 1, `["APP.EXAMPLE.COM"]`)
	remoteHost := createHostOn(t, db, remoteID, `["edge.example.com"]`)
	createHostOn(t, db, otherID, `["foreign.example.com"]`)

	svc := NewSecurityEventService(db)
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	denied := secevent.Event{
		ObservedAt: when, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied,
		Domain: "edge.example.com", Path: "/admin", ClientIP: "203.0.113.10", Reason: "Access list", Detail: "Office only",
	}
	batch := []secevent.Event{
		denied,
		{ObservedAt: when, Category: "firewall", Outcome: secevent.OutcomeDenied, Domain: "edge.example.com", Path: "/"},
		{ObservedAt: when, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Domain: "edge.example.com", Path: "/login?token=secret"},
		{ObservedAt: when, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Domain: "foreign.example.com", Path: "/"},
		{ObservedAt: when, Category: secevent.CategoryRateLimit, Outcome: secevent.OutcomeDenied, Domain: "unknown.example.com", Path: "/files/0123456789abcdef0123456789abcdef", ClientIP: "2001:db8::5"},
	}
	if err := svc.Record(ctx, remoteID, batch); err != nil {
		t.Fatal(err)
	}
	if err := svc.Record(ctx, 1, []secevent.Event{{
		ObservedAt: when, Category: secevent.CategoryWAF, Outcome: secevent.OutcomeLogged, Domain: "app.example.com", Path: "/search", ClientIP: "192.0.2.4",
	}}); err != nil {
		t.Fatal(err)
	}

	remote := listSecurityEvents(t, svc, SecurityEventFilter{ServerID: remoteID})
	if len(remote) != 2 {
		t.Fatalf("stored %d remote events, want the valid access-list and rate-limit events: %+v", len(remote), remote)
	}
	for _, event := range remote {
		if event.ServerID != remoteID || event.ServerName != "Edge" {
			t.Fatalf("attribution = %+v", event)
		}
	}
	byCategory := map[string]SecurityEvent{}
	for _, event := range remote {
		byCategory[event.Category] = event
	}
	access := byCategory[secevent.CategoryAccessList]
	if access.ProxyHostID == nil || *access.ProxyHostID != remoteHost.ID || access.ProxyHost != "edge.example.com" {
		t.Fatalf("access-list host = %+v", access)
	}
	if access.Domain != denied.Domain || access.Path != denied.Path || access.ClientIP != denied.ClientIP ||
		access.Reason != denied.Reason || access.Detail != denied.Detail || access.Outcome != denied.Outcome ||
		access.Count != 1 || !access.ObservedAt.Equal(when) {
		t.Fatalf("access-list fields = %+v", access)
	}
	rate := byCategory[secevent.CategoryRateLimit]
	if rate.ProxyHostID != nil || rate.Domain != "unknown.example.com" {
		t.Fatalf("unknown domain must be kept without a host: %+v", rate)
	}
	if rate.Path != "/files/"+secevent.RedactedSegment {
		t.Fatalf("stored path = %q", rate.Path)
	}
	if foreign := listSecurityEvents(t, svc, SecurityEventFilter{ServerID: otherID}); len(foreign) != 0 {
		t.Fatalf("events attributed to the host's real server: %+v", foreign)
	}

	local := listSecurityEvents(t, svc, SecurityEventFilter{ServerID: 1})
	if len(local) != 1 || local[0].ProxyHostID == nil || *local[0].ProxyHostID != localHost.ID || local[0].ServerName != "Local" {
		t.Fatalf("local events = %+v", local)
	}
}

func TestSecurityEventRecordCapsBatch(t *testing.T) {
	db := testDB(t)
	svc := NewSecurityEventService(db)
	events := make([]secevent.Event, 0, secevent.BatchLimit+50)
	for i := range secevent.BatchLimit + 50 {
		events = append(events, recentSecurityEvent(secevent.CategoryRateLimit, i))
	}
	if err := svc.Record(context.Background(), 1, events); err != nil {
		t.Fatal(err)
	}
	if got := len(listSecurityEvents(t, svc, SecurityEventFilter{})); got != secevent.BatchLimit {
		t.Fatalf("stored %d events from one batch", got)
	}
}

func TestSecurityEventRetention(t *testing.T) {
	ctx := context.Background()
	t.Run("row limit removes oldest first", func(t *testing.T) {
		svc := NewSecurityEventService(testDB(t))
		svc.SetLimits(SecurityEventLimits{MaxRows: 5, MaxAge: 24 * time.Hour})
		for i := 8; i >= 1; i-- {
			if err := svc.Record(ctx, 1, []secevent.Event{recentSecurityEvent(secevent.CategoryAccessList, i)}); err != nil {
				t.Fatal(err)
			}
		}
		assertSecurityEventPaths(t, listSecurityEvents(t, svc, SecurityEventFilter{}), "/1", "/2", "/3", "/4", "/5")
	})
	t.Run("age limit", func(t *testing.T) {
		svc := NewSecurityEventService(testDB(t))
		svc.SetLimits(SecurityEventLimits{MaxRows: 100, MaxAge: 24 * time.Hour})
		old := recentSecurityEvent(secevent.CategoryAccessList, 0)
		old.ObservedAt = time.Now().UTC().Add(-48 * time.Hour)
		old.Path = "/old"
		if err := svc.Record(ctx, 1, []secevent.Event{old, recentSecurityEvent(secevent.CategoryAccessList, 1)}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Record(ctx, 1, []secevent.Event{recentSecurityEvent(secevent.CategoryAccessList, 2)}); err != nil {
			t.Fatal(err)
		}
		assertSecurityEventPaths(t, listSecurityEvents(t, svc, SecurityEventFilter{}), "/1", "/2")
	})
	t.Run("category limit protects other categories", func(t *testing.T) {
		svc := NewSecurityEventService(testDB(t))
		svc.SetLimits(SecurityEventLimits{
			MaxRows:     10,
			MaxAge:      24 * time.Hour,
			PerCategory: map[string]int{secevent.CategoryRateLimit: 3},
		})
		if err := svc.Record(ctx, 1, []secevent.Event{
			recentSecurityEvent(secevent.CategorySignIn, 100),
			recentSecurityEvent(secevent.CategorySignIn, 99),
		}); err != nil {
			t.Fatal(err)
		}
		var flood []secevent.Event
		for i := 50; i >= 1; i-- {
			flood = append(flood, recentSecurityEvent(secevent.CategoryRateLimit, i))
		}
		if err := svc.Record(ctx, 1, flood); err != nil {
			t.Fatal(err)
		}
		assertSecurityEventPaths(t, listSecurityEvents(t, svc, SecurityEventFilter{Category: secevent.CategoryRateLimit}), "/1", "/2", "/3")
		assertSecurityEventPaths(t, listSecurityEvents(t, svc, SecurityEventFilter{Category: secevent.CategorySignIn}), "/99", "/100")
	})
}

func TestSecurityEventListFilters(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	remoteID := insertServer(t, db, "Edge", "online")
	host := createHostOn(t, db, remoteID, `["edge.example.com"]`)
	svc := NewSecurityEventService(db)
	base := time.Now().UTC().Add(-10 * time.Hour).Truncate(time.Second)
	at := func(h int) time.Time { return base.Add(time.Duration(h) * time.Hour) }
	if err := svc.Record(ctx, remoteID, []secevent.Event{
		{ObservedAt: at(1), Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Domain: "edge.example.com", Path: "/a", ClientIP: "203.0.113.1"},
		{ObservedAt: at(3), Category: secevent.CategoryRateLimit, Outcome: secevent.OutcomeDenied, Domain: "edge.example.com", Path: "/b", ClientIP: "203.0.113.2"},
		{ObservedAt: at(5), Category: secevent.CategoryAgentConnection, Outcome: secevent.OutcomeDisconnected},
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Record(ctx, 1, []secevent.Event{
		{ObservedAt: at(7), Category: secevent.CategorySignIn, Outcome: secevent.OutcomeFailed, ClientIP: "198.51.100.9", Reason: "unknown account"},
		{ObservedAt: at(2), Category: secevent.CategoryCertificate, Outcome: secevent.OutcomeSucceeded, Domain: "local.example.com"},
	}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		filter SecurityEventFilter
		want   []string
	}{
		{"all, newest observed first", SecurityEventFilter{}, []string{"sign_in", "agent_connection", "rate_limit", "certificate", "access_list"}},
		{"server", SecurityEventFilter{ServerID: remoteID}, []string{"agent_connection", "rate_limit", "access_list"}},
		{"host", SecurityEventFilter{ProxyHostID: host.ID}, []string{"rate_limit", "access_list"}},
		{"category", SecurityEventFilter{Category: secevent.CategoryRateLimit}, []string{"rate_limit"}},
		{"outcome", SecurityEventFilter{Outcome: secevent.OutcomeDenied}, []string{"rate_limit", "access_list"}},
		{"since", SecurityEventFilter{Since: at(4)}, []string{"sign_in", "agent_connection"}},
		{"until", SecurityEventFilter{Until: at(4)}, []string{"rate_limit", "certificate", "access_list"}},
		{"window", SecurityEventFilter{Since: at(2).Add(30 * time.Minute), Until: at(6)}, []string{"agent_connection", "rate_limit"}},
		{"combined", SecurityEventFilter{ServerID: remoteID, Outcome: secevent.OutcomeDenied, Category: secevent.CategoryAccessList}, []string{"access_list"}},
		{"no match", SecurityEventFilter{ServerID: 1, ProxyHostID: host.ID}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, event := range listSecurityEvents(t, svc, tt.filter) {
				got = append(got, event.Category)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestSecurityEventCursorPagination(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewSecurityEventService(db)
	var events []secevent.Event
	for i := 1; i <= 5; i++ {
		events = append(events, recentSecurityEvent(secevent.CategoryAccessList, i))
	}
	if err := svc.Record(ctx, 1, events); err != nil {
		t.Fatal(err)
	}
	first, err := svc.List(ctx, SecurityEventFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	assertSecurityEventPaths(t, first.Events, "/1", "/2")
	if first.NextCursor == "" {
		t.Fatal("missing cursor")
	}
	if err := svc.Record(ctx, 1, []secevent.Event{recentSecurityEvent(secevent.CategoryAccessList, 0)}); err != nil {
		t.Fatal(err)
	}
	second, err := svc.List(ctx, SecurityEventFilter{Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	assertSecurityEventPaths(t, second.Events, "/3", "/4")
	third, err := svc.List(ctx, SecurityEventFilter{Limit: 2, Cursor: second.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	assertSecurityEventPaths(t, third.Events, "/5")
	if third.NextCursor != "" {
		t.Fatalf("last page cursor = %q", third.NextCursor)
	}

	for _, cursor := range []string{"not-a-cursor", "%%%", "eyJpZCI6LTF9"} {
		if _, err := svc.List(ctx, SecurityEventFilter{Cursor: cursor}); err == nil {
			t.Fatalf("accepted cursor %q", cursor)
		}
	}
}

func TestSecurityEventListClampsLimit(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewSecurityEventService(db)
	for batch := range 2 {
		var events []secevent.Event
		for i := range 60 {
			events = append(events, recentSecurityEvent(secevent.CategoryAccessList, batch*60+i))
		}
		if err := svc.Record(ctx, 1, events); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct{ limit, want int }{{0, 50}, {-5, 50}, {10, 10}, {1000, 100}} {
		page, err := svc.List(ctx, SecurityEventFilter{Limit: tt.limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Events) != tt.want {
			t.Fatalf("limit %d returned %d events", tt.limit, len(page.Events))
		}
	}
}

func TestSecurityEventsOfOfflineServerStayListed(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	edgeID := insertServer(t, db, "Edge", "online")
	svc := NewSecurityEventService(db)
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := svc.Record(ctx, edgeID, []secevent.Event{{
		ObservedAt: when, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Path: "/", ClientIP: "203.0.113.10",
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE servers SET status = 'offline' WHERE id = ?`, edgeID); err != nil {
		t.Fatal(err)
	}
	events := listSecurityEvents(t, svc, SecurityEventFilter{})
	if len(events) != 1 || events[0].ServerID != edgeID || events[0].ServerName != "Edge" || !events[0].ObservedAt.Equal(when) {
		t.Fatalf("events = %+v", events)
	}
}

// recentSecurityEvent returns a valid event observed i minutes ago with path "/i", so
// a smaller i is newer.
func recentSecurityEvent(category string, i int) secevent.Event {
	return secevent.Event{
		ObservedAt: time.Now().UTC().Add(-time.Duration(i) * time.Minute).Truncate(time.Second),
		Category:   category,
		Outcome:    secevent.OutcomeDenied,
		Path:       "/" + strconv.Itoa(i),
		ClientIP:   "192.0.2.1",
	}
}

func listSecurityEvents(t *testing.T, svc *SecurityEventService, filter SecurityEventFilter) []SecurityEvent {
	t.Helper()
	filter.Limit = 100
	var all []SecurityEvent
	for range 1000 {
		page, err := svc.List(context.Background(), filter)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, page.Events...)
		if page.NextCursor == "" {
			return all
		}
		filter.Cursor = page.NextCursor
	}
	t.Fatal("pagination did not terminate")
	return nil
}

func assertSecurityEventPaths(t *testing.T, events []SecurityEvent, want ...string) {
	t.Helper()
	if len(events) != len(want) {
		t.Fatalf("got %d events %+v, want paths %v", len(events), events, want)
	}
	for i, event := range events {
		if event.Path != want[i] {
			t.Fatalf("event %d path = %q, want %v", i, event.Path, want)
		}
	}
}

func insertServer(t *testing.T, db *sql.DB, name, status string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO servers (name, hostname, is_local, status) VALUES (?, ?, 0, ?)`, name, name+".example.com", status)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func createHostOn(t *testing.T, db *sql.DB, serverID int64, domains string) *models.ProxyHost {
	t.Helper()
	input := baseProxyHostInput()
	input.ServerID = serverID
	input.DomainNames = json.RawMessage(domains)
	host, err := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil).Create(context.Background(), nil, input, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return host
}

func TestDefaultLimitsLeaveRoomForLowVolumeCategories(t *testing.T) {
	limits := DefaultSecurityEventLimits()
	capped := 0
	for _, category := range []string{secevent.CategoryAccessList, secevent.CategoryRateLimit, secevent.CategoryWAF} {
		limit, ok := limits.PerCategory[category]
		if !ok || limit <= 0 {
			t.Fatalf("request-driven category %s has no cap", category)
		}
		capped += limit
	}
	for _, category := range []string{secevent.CategorySignIn, secevent.CategoryAgentConnection, secevent.CategoryCertificate} {
		if _, ok := limits.PerCategory[category]; ok {
			t.Fatalf("low-volume category %s is capped", category)
		}
	}
	if room := limits.MaxRows - capped; room < 5_000 {
		t.Fatalf("request-driven categories can fill all but %d rows", room)
	}
}
