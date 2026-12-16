package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
)

func TestDisabled503PersistenceAndValidation(t *testing.T) {
	ctx := context.Background()
	svc := newProxyHostSvc(t)
	in := baseProxyHostInput()
	in.Disabled503 = true
	host, err := svc.Create(ctx, nil, in, "test")
	if err != nil || !host.Disabled503 {
		t.Fatalf("create: %+v %v", host, err)
	}
	if err := svc.SetEnabled(ctx, nil, host.ID, false, "test"); err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetByID(ctx, host.ID)
	if err != nil || got.Enabled || !got.Disabled503 {
		t.Fatalf("disable: %+v %v", got, err)
	}
	sync := NewCaddySyncService(svc.db, nil, nil, "")
	input, err := sync.buildInput(ctx, 1)
	if err != nil || len(input.ProxyHosts) != 1 || !input.ProxyHosts[0].Disabled503 {
		t.Fatalf("sync omitted disabled host: %+v %v", input, err)
	}
	if err := svc.SetEnabled(ctx, nil, host.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	response := false
	if err := svc.SetEnabledResponse(ctx, nil, host.ID, false, "test", &response); err != nil {
		t.Fatal(err)
	}
	input, err = sync.buildInput(ctx, 1)
	if err != nil || len(input.ProxyHosts) != 0 {
		t.Fatalf("removed host retained: %+v %v", input, err)
	}
	in.TLSPassthrough = true
	if _, err := svc.Update(ctx, nil, host.ID, in, "test"); err == nil {
		t.Fatal("accepted passthrough 503")
	}
	in.Disabled503 = false
	if _, err := svc.Update(ctx, nil, host.ID, in, "test"); err != nil {
		t.Fatal(err)
	}
	response = true
	if err := svc.SetEnabledResponse(ctx, nil, host.ID, false, "test", &response); err == nil {
		t.Fatal("disable accepted passthrough 503")
	}
}

func TestSystemPagesQueueEveryServerAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO servers(id,name,hostname) VALUES(2,'remote','remote.example.com'); UPDATE server_config_state SET status='applied', applied_revision=desired_revision`); err != nil {
		t.Fatal(err)
	}
	sync := NewCaddySyncService(db, nil, nil, "")
	before, err := sync.States(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings := NewSettingsService(db)
	updates := map[string]string{SettingErrorPage502: "system gateway", SettingErrorPage503: "system maintenance"}
	if err := settings.SetBulk(ctx, updates); err != nil {
		t.Fatal(err)
	}
	after, err := sync.States(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, state := range after {
		if state.Status != "queued" || state.DesiredRevision != before[i].DesiredRevision+2 || state.AppliedRevision != before[i].AppliedRevision {
			t.Fatalf("default change not queued: %+v", state)
		}
		input, err := sync.buildInput(ctx, state.ServerID)
		if err != nil || input.ErrorPages["502"] != updates[SettingErrorPage502] || input.ErrorPages["503"] != updates[SettingErrorPage503] {
			t.Fatalf("server defaults: %+v %v", input, err)
		}
	}
	if err := settings.SetBulk(ctx, map[string]string{SettingErrorPage502: "must not persist", SettingErrorPage503: strings.Repeat("x", maxSystemErrorPageBytes+1)}); err == nil {
		t.Fatal("oversize page accepted")
	}
	value, _, err := settings.Get(ctx, SettingErrorPage502)
	if err != nil || value != "system gateway" {
		t.Fatalf("invalid bulk edit partially persisted: %s %v", value, err)
	}
	hosts := NewProxyHostService(db, nil, NewAuditService(db), nil, nil)
	in := baseProxyHostInput()
	in.Disabled503 = true
	if _, err := hosts.Create(ctx, nil, in, "test"); err != nil {
		t.Fatal(err)
	}
	payload, err := NewBackupService(db, nil).Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dest := testDB(t)
	if _, err := NewBackupService(dest, nil).Import(ctx, payload); err != nil {
		t.Fatal(err)
	}
	pages, err := loadSystemErrorPages(ctx, dest)
	if err != nil || pages["503"] != "system maintenance" {
		t.Fatalf("restored system page: %+v %v", pages, err)
	}
	var enabled bool
	if err := dest.QueryRow(`SELECT disabled_503 FROM proxy_hosts`).Scan(&enabled); err != nil || !enabled {
		t.Fatal("restored host option", err)
	}
	row := payload.Tables["proxy_hosts"][0]
	delete(row, "disabled_503")
	if _, err := NewBackupService(dest, nil).Import(ctx, payload); err != nil {
		t.Fatal(err)
	}
	if err := dest.QueryRow(`SELECT disabled_503 FROM proxy_hosts`).Scan(&enabled); err != nil || enabled {
		t.Fatal("old backup default", err)
	}
}

func TestSystemPagesReachReconnectingAgent(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO servers(id,name,hostname) VALUES(2,'remote','remote.example.com'); INSERT INTO proxy_hosts(server_id,domain_names,forward_host,forward_port,http_only,enabled,disabled_503,caddy_id) VALUES(2,'["maintenance.example.com"]','127.0.0.1',8080,1,0,1,'maintenance'); INSERT INTO dead_hosts(server_id,domain_names,status_code,http_only,caddy_id) VALUES(2,'["parked.example.com"]',503,1,'parked')`); err != nil {
		t.Fatal(err)
	}
	var sync *CaddySyncService
	hub := agent.NewHub(nil, func(id int64) {
		if err := sync.Reconnect(ctx, id); err != nil {
			t.Errorf("reconnect: %v", err)
		}
	})
	sync = NewCaddySyncService(db, nil, hub, "")
	settings := NewSettingsService(db)
	settings.ConfigureSync(sync)
	updates := map[string]string{SettingErrorPage503: "offline system maintenance"}
	if err := settings.SetBulk(ctx, updates); err != nil {
		t.Fatal(err)
	}
	if err := sync.SyncServer(ctx, 2); err != nil {
		t.Fatal(err)
	}
	state, err := sync.State(ctx, 2)
	if err != nil || state.Status != "queued" || state.AppliedRevision != 0 {
		t.Fatalf("offline state: %+v %v", state, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hub.ServeWS(2, w, r, nil) }))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var command agent.Message
	if err := conn.ReadJSON(&command); err != nil {
		t.Fatal(err)
	}
	if command.Kind != agent.KindConfigFullSync || command.Revision != state.DesiredRevision {
		t.Fatalf("unexpected command: %+v", command)
	}
	var payload agent.ConfigFullSyncPayload
	if err := json.Unmarshal(command.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	var config caddy.Config
	if err := json.Unmarshal(payload.Config, &config); err != nil {
		t.Fatal(err)
	}
	var app caddy.HTTPApp
	if err := json.Unmarshal(config.Apps["http"], &app); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"maintenance.example.com", "parked.example.com"} {
		found := false
		for _, route := range app.Servers["http"].Routes {
			if len(route.Match) > 0 && len(route.Match[0].Host) > 0 && route.Match[0].Host[0] == domain {
				found = route.Handle[0].Body == "offline system maintenance" && route.Handle[0].StatusCode == 503
			}
		}
		if !found {
			t.Fatalf("remote page missing for %s", domain)
		}
	}
}

func TestSystemPagesApplyFailureStillQueuesRemote(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if _, err := db.Exec(`INSERT INTO servers(id,name,hostname) VALUES(2,'remote','remote.example.com')`); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer server.Close()
	sync := NewCaddySyncService(db, caddy.NewClient(server.URL), nil, "")
	settings := NewSettingsService(db)
	settings.ConfigureSync(sync)
	updates := map[string]string{SettingErrorPage503: "maintenance"}
	if err := settings.SetBulk(ctx, updates); err != nil {
		t.Fatal(err)
	}
	var apply *ConfigApplyError
	if err := settings.SyncErrorPages(ctx, updates); !errors.As(err, &apply) {
		t.Fatalf("application failure not reported: %v", err)
	}
	local, err := sync.State(ctx, 1)
	if err != nil || local.Status != "failed" {
		t.Fatalf("local failure: %+v %v", local, err)
	}
	remote, err := sync.State(ctx, 2)
	if err != nil || remote.Status != "queued" {
		t.Fatalf("remote update lost: %+v %v", remote, err)
	}
	pages, err := loadSystemErrorPages(ctx, db)
	if err != nil || pages["503"] != "maintenance" {
		t.Fatalf("saved page lost: %+v %v", pages, err)
	}
	updates[SettingErrorPage503] = ""
	if err := settings.SetBulk(ctx, updates); err != nil {
		t.Fatal(err)
	}
	after, err := sync.State(ctx, 2)
	if err != nil || after.DesiredRevision <= remote.DesiredRevision || after.Status != "queued" {
		t.Fatalf("reset not queued: %+v %v", after, err)
	}
}
