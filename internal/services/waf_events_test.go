package services

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/waf"
)

func TestWAFEventsFilterAndStayOutOfAudit(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	res, err := db.Exec(`INSERT INTO servers (name, hostname, is_local, status) VALUES ('Remote', 'remote.example', 0, 'online')`)
	if err != nil {
		t.Fatal(err)
	}
	remoteID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	hosts := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil)
	local := baseProxyHostInput()
	local.DomainNames = json.RawMessage(`["APP.EXAMPLE"]`)
	localHost, err := hosts.Create(ctx, nil, local, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	remote := baseProxyHostInput()
	remote.ServerID = remoteID
	remote.DomainNames = json.RawMessage(`["other.example"]`)
	remoteHost, err := hosts.Create(ctx, nil, remote, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var auditBefore int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	svc := NewWAFEventService(db, t.TempDir())
	when := time.Date(2026, 12, 5, 15, 4, 5, 0, time.UTC)
	err = svc.Record(ctx, 1, []waf.Match{
		{ObservedAt: when, Domain: "app.example", Path: "/search", RuleID: "942100", Action: waf.ActionLogged},
		{ObservedAt: when, Domain: "missing.example", Path: "/", RuleID: "920100", Action: waf.ActionLogged},
		{ObservedAt: when, Domain: "app.example", Path: "/search", RuleID: "nope", Action: waf.ActionLogged},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Record(ctx, remoteID, []waf.Match{
		{ObservedAt: when, Domain: "other.example", Path: "/admin", RuleID: "949110", Action: waf.ActionDenied},
	}); err != nil {
		t.Fatal(err)
	}
	var auditAfter int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&auditAfter); err != nil {
		t.Fatal(err)
	}
	if auditAfter != auditBefore {
		t.Fatalf("audit rows %d -> %d", auditBefore, auditAfter)
	}
	for _, table := range tableOrder {
		if table == "waf_events" {
			t.Fatal("waf matches must stay out of backups")
		}
	}

	events, total, err := svc.List(ctx, 0, 0, 1, 50)
	if err != nil || total != 3 || len(events) != 3 {
		t.Fatalf("list total=%d len=%d err=%v", total, len(events), err)
	}
	matched, total, err := svc.List(ctx, 1, localHost.ID, 1, 50)
	if err != nil || total != 1 || matched[0].Domain != "app.example" || matched[0].ProxyHost != "APP.EXAMPLE" || matched[0].ServerName != "Local" {
		t.Fatalf("local filter %+v total=%d err=%v", matched, total, err)
	}
	denied, total, err := svc.List(ctx, remoteID, remoteHost.ID, 1, 50)
	if err != nil || total != 1 || denied[0].Action != waf.ActionDenied || denied[0].Path != "/admin" {
		t.Fatalf("remote filter %+v total=%d err=%v", denied, total, err)
	}
	unmatched, total, err := svc.List(ctx, 1, 0, 1, 50)
	if err != nil || total != 2 {
		t.Fatalf("server filter total=%d err=%v", total, err)
	}
	var blanks int
	for _, event := range unmatched {
		if event.ProxyHostID == nil {
			blanks++
			if event.Domain != "missing.example" {
				t.Fatalf("unmatched = %+v", event)
			}
		}
	}
	if blanks != 1 {
		t.Fatalf("unmatched rows = %d", blanks)
	}
}

func TestWAFEventRetentionKeepsNewest(t *testing.T) {
	db := testDB(t)
	svc := NewWAFEventService(db, t.TempDir())
	ctx := context.Background()
	when := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	var batch []waf.Match
	for i := 1; i <= 1100; i++ {
		batch = append(batch, waf.Match{
			ObservedAt: when,
			Domain:     "",
			Path:       "/" + strconv.Itoa(i),
			RuleID:     "942100",
			Action:     waf.ActionLogged,
		})
		if len(batch) == waf.BatchLimit {
			if err := svc.Record(ctx, 1, batch); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM waf_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != wafEventRetention {
		t.Fatalf("count = %d", count)
	}
	var oldest, newest string
	if err := db.QueryRow(`SELECT path FROM waf_events ORDER BY id ASC LIMIT 1`).Scan(&oldest); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT path FROM waf_events ORDER BY id DESC LIMIT 1`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if oldest != "/101" || newest != "/1100" {
		t.Fatalf("oldest %s newest %s", oldest, newest)
	}
}

func TestFollowReadsLocalLogOnce(t *testing.T) {
	db := testDB(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "matches.log")
	body := `{"level":"warn","ts":10,"logger":"http.handlers.waf","msg":"[id \"942100\"] [uri \"/local?q=1\"] [unique_id \"local.example\"]"}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := &WAFEventService{db: db, logPath: path}
	svc.follow(context.Background())
	svc.follow(context.Background())
	events, total, err := svc.List(context.Background(), 1, 0, 1, 50)
	if err != nil || total != 1 || events[0].Path != "/local" || events[0].Domain != "local.example" {
		t.Fatalf("events=%+v total=%d err=%v", events, total, err)
	}
}
