package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func newAccessLogServerService(t *testing.T) (*ServerService, *sql.DB, int64) {
	t.Helper()
	db := testDB(t)
	res, err := db.Exec(`INSERT INTO servers(name,hostname,is_local,status) VALUES('edge','edge.example.com',0,'offline')`)
	if err != nil {
		t.Fatal(err)
	}
	edgeID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return &ServerService{db: db, audit: NewAuditService(db)}, db, edgeID
}

func defaultAccessLogSettings(serverID int64) models.AccessLogSettings {
	return models.AccessLogSettings{
		ServerID:   serverID,
		MaxSizeMB:  models.AccessLogDefaultSizeMB,
		MaxAgeDays: models.AccessLogDefaultAgeDays,
	}
}

func readAccessLogSettings(t *testing.T, svc *ServerService, id int64) models.AccessLogSettings {
	t.Helper()
	got, err := svc.GetAccessLogSettings(context.Background(), id)
	if err != nil {
		t.Fatalf("get access-log settings for server %d: %v", id, err)
	}
	if got == nil {
		t.Fatalf("get access-log settings for server %d returned nil", id)
	}
	return *got
}

func desiredRevision(t *testing.T, db *sql.DB, id int64) int64 {
	t.Helper()
	var revision int64
	if err := db.QueryRow(`SELECT desired_revision FROM server_config_state WHERE server_id=?`, id).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	return revision
}

func TestAccessLogSettingsDefaultForEveryServer(t *testing.T) {
	svc, _, edgeID := newAccessLogServerService(t)
	for _, id := range []int64{1, edgeID} {
		if got := readAccessLogSettings(t, svc, id); got != defaultAccessLogSettings(id) {
			t.Fatalf("server %d settings = %+v, want defaults %+v", id, got, defaultAccessLogSettings(id))
		}
	}
	if _, err := svc.GetAccessLogSettings(context.Background(), 999); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("unknown server: %v, want ErrServerNotFound", err)
	}
}

func TestAccessLogSettingsStoreValuesWithinRange(t *testing.T) {
	svc, _, edgeID := newAccessLogServerService(t)
	ctx := context.Background()
	for _, want := range []models.AccessLogSettings{
		{ServerID: edgeID, MaxSizeMB: models.AccessLogMinSizeMB, MaxAgeDays: models.AccessLogMinAgeDays, MaskClientIP: true},
		{ServerID: edgeID, MaxSizeMB: models.AccessLogMaxSizeMB, MaxAgeDays: models.AccessLogMaxAgeDays},
		{ServerID: edgeID, MaxSizeMB: 4321, MaxAgeDays: 30, MaskClientIP: true},
	} {
		if err := svc.SetAccessLogSettings(ctx, nil, edgeID, want, "192.0.2.1"); err != nil {
			t.Fatalf("set %+v: %v", want, err)
		}
		if got := readAccessLogSettings(t, svc, edgeID); got != want {
			t.Fatalf("stored %+v, read back %+v", want, got)
		}
	}
	if err := svc.SetAccessLogSettings(ctx, nil, 999, defaultAccessLogSettings(999), "192.0.2.1"); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("unknown server: %v, want ErrServerNotFound", err)
	}
}

func TestAccessLogSettingsRefuseValuesOutsideTheRange(t *testing.T) {
	svc, _, edgeID := newAccessLogServerService(t)
	ctx := context.Background()
	kept := models.AccessLogSettings{ServerID: edgeID, MaxSizeMB: 500, MaxAgeDays: 14}
	if err := svc.SetAccessLogSettings(ctx, nil, edgeID, kept, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	sizeRange := []string{strconv.Itoa(models.AccessLogMinSizeMB), strconv.Itoa(models.AccessLogMaxSizeMB)}
	ageRange := []string{strconv.Itoa(models.AccessLogMinAgeDays), strconv.Itoa(models.AccessLogMaxAgeDays)}
	for _, tc := range []struct {
		name      string
		size, age int
		mentions  []string
	}{
		{"size below", models.AccessLogMinSizeMB - 1, 7, sizeRange},
		{"size above", models.AccessLogMaxSizeMB + 1, 7, sizeRange},
		{"size zero", 0, 7, sizeRange},
		{"size negative", -100, 7, sizeRange},
		{"age below", 100, models.AccessLogMinAgeDays - 1, ageRange},
		{"age above", 100, models.AccessLogMaxAgeDays + 1, ageRange},
		{"age negative", 100, -1, ageRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upd := models.AccessLogSettings{ServerID: edgeID, MaxSizeMB: tc.size, MaxAgeDays: tc.age, MaskClientIP: true}
			err := svc.SetAccessLogSettings(ctx, nil, edgeID, upd, "192.0.2.1")
			if err == nil {
				t.Fatalf("accepted %+v", upd)
			}
			for _, bound := range tc.mentions {
				if !strings.Contains(err.Error(), bound) {
					t.Fatalf("error %q does not name the allowed range %v", err, tc.mentions)
				}
			}
			if got := readAccessLogSettings(t, svc, edgeID); got != kept {
				t.Fatalf("refused update changed the settings to %+v", got)
			}
		})
	}
}

func TestAccessLogSettingsChangeOnlyTheirServer(t *testing.T) {
	svc, db, edgeID := newAccessLogServerService(t)
	ctx := context.Background()
	localBefore, edgeBefore := desiredRevision(t, db, 1), desiredRevision(t, db, edgeID)

	changed := models.AccessLogSettings{ServerID: edgeID, MaxSizeMB: 250, MaxAgeDays: 3, MaskClientIP: true}
	if err := svc.SetAccessLogSettings(ctx, nil, edgeID, changed, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if got := desiredRevision(t, db, edgeID); got <= edgeBefore {
		t.Fatalf("edge desired revision %d -> %d, want a new revision", edgeBefore, got)
	}
	if got := desiredRevision(t, db, 1); got != localBefore {
		t.Fatalf("controller desired revision %d -> %d after an edge-only change", localBefore, got)
	}
	if got := readAccessLogSettings(t, svc, 1); got != defaultAccessLogSettings(1) {
		t.Fatalf("controller settings changed with the edge's: %+v", got)
	}

	// Age alone also takes effect through a new revision (D4).
	edgeAfter := desiredRevision(t, db, edgeID)
	changed.MaxAgeDays = 4
	if err := svc.SetAccessLogSettings(ctx, nil, edgeID, changed, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if got := desiredRevision(t, db, edgeID); got <= edgeAfter {
		t.Fatalf("age change did not produce a new revision (%d -> %d)", edgeAfter, got)
	}
}

func TestAccessLogSettingsChangeIsAudited(t *testing.T) {
	svc, db, edgeID := newAccessLogServerService(t)
	ctx := context.Background()
	admin := int64(1)
	if _, err := db.Exec(`INSERT INTO users(id,email,name,password_hash,role) VALUES(1,'admin@example.com','Admin','x','admin')`); err != nil {
		t.Fatal(err)
	}
	upd := models.AccessLogSettings{ServerID: edgeID, MaxSizeMB: 4321, MaxAgeDays: 21, MaskClientIP: true}
	if err := svc.SetAccessLogSettings(ctx, &admin, edgeID, upd, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	var userID sql.NullInt64
	var details, ip string
	err := db.QueryRow(`SELECT user_id, details, ip_address FROM audit_log
		WHERE resource_type='server' AND resource_id=? ORDER BY id DESC LIMIT 1`, edgeID).Scan(&userID, &details, &ip)
	if err != nil {
		t.Fatalf("no audit row for the server: %v", err)
	}
	if !userID.Valid || userID.Int64 != admin || ip != "192.0.2.7" {
		t.Fatalf("audit actor=%v ip=%q", userID, ip)
	}
	for _, want := range []string{"4321", "21"} {
		if !strings.Contains(details, want) {
			t.Fatalf("audit details %s do not record the new value %s", details, want)
		}
	}
}

// accessLogFlagInput decodes the API's JSON into a host input, so the field is
// set the way the handlers set it.
func accessLogFlagInput[T any](t *testing.T, body string) T {
	t.Helper()
	var input T
	if err := json.Unmarshal([]byte(body), &input); err != nil {
		t.Fatal(err)
	}
	return input
}

func TestProxyHostAccessLogFlagPersists(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil)

	off, err := svc.Create(ctx, nil, baseProxyHostInput(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if off.AccessLogEnabled {
		t.Fatal("access logging defaults on")
	}
	input := baseProxyHostInput()
	input.DomainNames = json.RawMessage(`["logged.example.com"]`)
	input.AccessLogEnabled = true
	on, err := svc.Create(ctx, nil, input, "test")
	if err != nil {
		t.Fatal(err)
	}
	assertProxyAccessLog(t, svc, on.ID, true)
	assertProxyAccessLog(t, svc, off.ID, false)

	input.AccessLogEnabled = false
	if _, err := svc.Update(ctx, nil, on.ID, input, "test"); err != nil {
		t.Fatal(err)
	}
	assertProxyAccessLog(t, svc, on.ID, false)
	input.AccessLogEnabled = true
	if _, err := svc.Update(ctx, nil, on.ID, input, "test"); err != nil {
		t.Fatal(err)
	}
	assertProxyAccessLog(t, svc, on.ID, true)
}

func assertProxyAccessLog(t *testing.T, svc *ProxyHostService, id int64, want bool) {
	t.Helper()
	ctx := context.Background()
	host, err := svc.GetByID(ctx, id)
	if err != nil || host == nil {
		t.Fatalf("get proxy host %d: %v", id, err)
	}
	if host.AccessLogEnabled != want {
		t.Fatalf("proxy host %d GetByID access_log_enabled = %v, want %v", id, host.AccessLogEnabled, want)
	}
	for name, list := range map[string]func(context.Context) ([]models.ProxyHost, error){
		"List":         svc.List,
		"ListByServer": func(ctx context.Context) ([]models.ProxyHost, error) { return svc.ListByServer(ctx, host.ServerID) },
	} {
		hosts, err := list(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range hosts {
			if h.ID == id {
				found = true
				if h.AccessLogEnabled != want {
					t.Fatalf("proxy host %d %s access_log_enabled = %v, want %v", id, name, h.AccessLogEnabled, want)
				}
			}
		}
		if !found {
			t.Fatalf("proxy host %d missing from %s", id, name)
		}
	}
}

func TestPassthroughProxyHostRefusesAccessLogging(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewProxyHostService(db, nullCaddy(), NewAuditService(db), nil, nil)
	input := baseProxyHostInput()
	input.TLSPassthrough = true
	host, err := svc.Create(ctx, nil, input, "test")
	if err != nil {
		t.Fatalf("passthrough host without access logging: %v", err)
	}
	input.AccessLogEnabled = true
	if _, err := svc.Update(ctx, nil, host.ID, input, "test"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "passthrough") {
		t.Fatalf("update to passthrough with access logging: %v, want a refusal naming passthrough", err)
	}
	input.DomainNames = json.RawMessage(`["other.example.com"]`)
	if _, err := svc.Create(ctx, nil, input, "test"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "passthrough") {
		t.Fatalf("create passthrough with access logging: %v, want a refusal naming passthrough", err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM proxy_hosts`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("refused create stored a host: %d %v", count, err)
	}
	assertProxyAccessLog(t, svc, host.ID, false)
}

func TestRedirectionHostAccessLogFlagPersists(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewRedirectionHostService(db, nullCaddy(), NewAuditService(db), nil)
	const base = `"forward_scheme":"https","forward_domain_name":"new.example.com","status_code":301`
	off, err := svc.Create(ctx, nil, accessLogFlagInput[CreateRedirectionHostInput](t, `{"domain_names":["quiet.example.com"],`+base+`}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	on, err := svc.Create(ctx, nil, accessLogFlagInput[CreateRedirectionHostInput](t, `{"domain_names":["logged.example.com"],"access_log_enabled":true,`+base+`}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	check := func(id int64, want bool) {
		t.Helper()
		host, err := svc.GetByID(ctx, id)
		if err != nil || host == nil || host.AccessLogEnabled != want {
			t.Fatalf("redirection host %d GetByID = %+v %v, want access_log_enabled %v", id, host, err, want)
		}
		hosts, err := svc.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h.ID == id && h.AccessLogEnabled != want {
				t.Fatalf("redirection host %d List access_log_enabled = %v, want %v", id, h.AccessLogEnabled, want)
			}
		}
	}
	check(off.ID, false)
	check(on.ID, true)
	if _, err := svc.Update(ctx, nil, off.ID, accessLogFlagInput[CreateRedirectionHostInput](t, `{"domain_names":["quiet.example.com"],"access_log_enabled":true,`+base+`}`), "test"); err != nil {
		t.Fatal(err)
	}
	check(off.ID, true)
	if _, err := svc.Update(ctx, nil, on.ID, accessLogFlagInput[CreateRedirectionHostInput](t, `{"domain_names":["logged.example.com"],`+base+`}`), "test"); err != nil {
		t.Fatal(err)
	}
	check(on.ID, false)
}

func TestDeadHostAccessLogFlagPersists(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	svc := NewDeadHostService(db, nullCaddy(), NewAuditService(db), nil)
	off, err := svc.Create(ctx, nil, accessLogFlagInput[CreateDeadHostInput](t, `{"domain_names":["quiet.example.com"],"status_code":410}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	on, err := svc.Create(ctx, nil, accessLogFlagInput[CreateDeadHostInput](t, `{"domain_names":["logged.example.com"],"status_code":410,"access_log_enabled":true}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	check := func(id int64, want bool) {
		t.Helper()
		host, err := svc.GetByID(ctx, id)
		if err != nil || host == nil || host.AccessLogEnabled != want {
			t.Fatalf("parked host %d GetByID = %+v %v, want access_log_enabled %v", id, host, err, want)
		}
		hosts, err := svc.ListByServer(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h.ID == id && h.AccessLogEnabled != want {
				t.Fatalf("parked host %d ListByServer access_log_enabled = %v, want %v", id, h.AccessLogEnabled, want)
			}
		}
	}
	check(off.ID, false)
	check(on.ID, true)
	if _, err := svc.Update(ctx, nil, off.ID, accessLogFlagInput[CreateDeadHostInput](t, `{"domain_names":["quiet.example.com"],"status_code":410,"access_log_enabled":true}`), "test"); err != nil {
		t.Fatal(err)
	}
	check(off.ID, true)
	if _, err := svc.Update(ctx, nil, on.ID, accessLogFlagInput[CreateDeadHostInput](t, `{"domain_names":["logged.example.com"],"status_code":410}`), "test"); err != nil {
		t.Fatal(err)
	}
	check(on.ID, false)
}
