package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/api"
	"github.com/posternproxy/posternproxy/internal/database/dbtest"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
)

type accessLogSettingsFixture struct {
	*authFixture
	edgeID int64
}

func newAccessLogSettingsFixture(t *testing.T) *accessLogSettingsFixture {
	t.Helper()
	db := dbtest.Open(t)
	t.Cleanup(func() { db.Close() })
	audit := services.NewAuditService(db)
	users := services.NewUserService(db, audit)
	admin, err := users.Create(context.Background(), nil, models.CreateUserInput{Email: "admin@test.invalid", Name: "Admin", Password: "test-password", Role: "admin"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec(`INSERT INTO servers (name, hostname, is_local, status) VALUES ('Edge', 'edge.example.com', 0, 'offline')`)
	if err != nil {
		t.Fatal(err)
	}
	edgeID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	tokens := services.NewAPITokenService(db)
	sessions := services.NewSessionService(db, "test-secret")
	hub := agent.NewHub(nil, nil)
	router := api.NewRouter(api.RouterConfig{
		DB: db, JWTSecret: "test-secret", UserService: users, AuditService: audit, APITokenService: tokens,
		SessionService: sessions, Hub: hub,
		ServerService:    services.NewServerService(db, audit, hub, tokens, nil, [32]byte{3}, "", ""),
		CaddySyncService: services.NewCaddySyncService(db, nil, hub, "test"),
	})
	return &accessLogSettingsFixture{
		authFixture: &authFixture{router: router, users: users, tokens: tokens, sessions: sessions, admin: admin},
		edgeID:      edgeID,
	}
}

func (f *accessLogSettingsFixture) adminToken(t *testing.T) string {
	t.Helper()
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	return pair.AccessToken
}

func accessLogSettingsPath(id int64) string {
	return "/api/servers/" + strconv.FormatInt(id, 10) + "/access-log-settings"
}

func decodeAccessLogSettings(t *testing.T, status int, body []byte) models.AccessLogSettings {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, body)
	}
	var got models.AccessLogSettings
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("body is not access-log settings: %v %s", err, body)
	}
	return got
}

func TestAccessLogSettingsDefaultsForControllerAndEdge(t *testing.T) {
	f := newAccessLogSettingsFixture(t)
	token := f.adminToken(t)
	for _, id := range []int64{1, f.edgeID} {
		rr := f.request("GET", accessLogSettingsPath(id), token, "")
		got := decodeAccessLogSettings(t, rr.Code, rr.Body.Bytes())
		want := models.AccessLogSettings{ServerID: id, MaxSizeMB: 100, MaxAgeDays: 7}
		if got != want {
			t.Fatalf("server %d settings = %+v, want %+v", id, got, want)
		}
		var raw map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"server_id", "max_size_mb", "max_age_days", "mask_client_ip"} {
			if _, ok := raw[key]; !ok {
				t.Fatalf("server %d settings lack %q: %s", id, key, rr.Body)
			}
		}
	}
	if rr := f.request("GET", accessLogSettingsPath(999), token, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown server: %d %s", rr.Code, rr.Body)
	}
}

func TestAccessLogSettingsUpdateThroughTheAPI(t *testing.T) {
	f := newAccessLogSettingsFixture(t)
	token := f.adminToken(t)
	rr := f.request("PUT", accessLogSettingsPath(f.edgeID), token, `{"max_size_mb":500,"max_age_days":30,"mask_client_ip":true}`)
	want := models.AccessLogSettings{ServerID: f.edgeID, MaxSizeMB: 500, MaxAgeDays: 30, MaskClientIP: true}
	if got := decodeAccessLogSettings(t, rr.Code, rr.Body.Bytes()); got != want {
		t.Fatalf("PUT returned %+v, want %+v", got, want)
	}
	rr = f.request("GET", accessLogSettingsPath(f.edgeID), token, "")
	if got := decodeAccessLogSettings(t, rr.Code, rr.Body.Bytes()); got != want {
		t.Fatalf("GET after PUT = %+v, want %+v", got, want)
	}
	rr = f.request("GET", accessLogSettingsPath(1), token, "")
	if got := decodeAccessLogSettings(t, rr.Code, rr.Body.Bytes()); got.MaxSizeMB != 100 || got.MaxAgeDays != 7 || got.MaskClientIP {
		t.Fatalf("controller settings changed with the edge's: %+v", got)
	}
}

func TestAccessLogSettingsRejectOutOfRangeValues(t *testing.T) {
	f := newAccessLogSettingsFixture(t)
	token := f.adminToken(t)
	for _, tc := range []struct {
		name, body string
		mentions   []string
	}{
		{"size below", `{"max_size_mb":9,"max_age_days":7}`, []string{"10", "10240"}},
		{"size above", `{"max_size_mb":10241,"max_age_days":7}`, []string{"10", "10240"}},
		{"age below", `{"max_size_mb":100,"max_age_days":0}`, []string{"1", "90"}},
		{"age above", `{"max_size_mb":100,"max_age_days":91}`, []string{"1", "90"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := f.request("PUT", accessLogSettingsPath(f.edgeID), token, tc.body)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("error body: %v %s", err, rr.Body)
			}
			for _, bound := range tc.mentions {
				if !strings.Contains(body.Error, bound) {
					t.Fatalf("error %q does not name the range %v", body.Error, tc.mentions)
				}
			}
			get := f.request("GET", accessLogSettingsPath(f.edgeID), token, "")
			if got := decodeAccessLogSettings(t, get.Code, get.Body.Bytes()); got.MaxSizeMB != 100 || got.MaxAgeDays != 7 {
				t.Fatalf("refused update changed the settings: %+v", got)
			}
		})
	}
}

func TestAccessLogSettingsRequireAdmin(t *testing.T) {
	f := newAccessLogSettingsFixture(t)
	ctx := context.Background()
	viewer, err := f.users.Create(ctx, nil, models.CreateUserInput{Email: "viewer@test.invalid", Name: "Viewer", Password: "test-password", Role: "viewer"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	viewerSession, err := f.sessions.Issue(ctx, viewer)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := f.tokens.Create(ctx, viewer.ID, "viewer", models.CreateAPITokenInput{Name: "viewer-read", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	const update = `{"max_size_mb":20,"max_age_days":2,"mask_client_ip":true}`
	for _, id := range []int64{1, f.edgeID} {
		path := accessLogSettingsPath(id)
		for _, method := range []string{"GET", "PUT"} {
			if rr := f.request(method, path, "", update); rr.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s without credentials: %d %s", method, path, rr.Code, rr.Body)
			}
			for name, token := range map[string]string{"viewer session": viewerSession.AccessToken, "viewer token": viewerToken.Token} {
				if rr := f.request(method, path, token, update); rr.Code != http.StatusForbidden {
					t.Fatalf("%s %s as %s: %d %s", method, path, name, rr.Code, rr.Body)
				}
			}
		}
		rr := f.request("GET", path, f.adminToken(t), "")
		if got := decodeAccessLogSettings(t, rr.Code, rr.Body.Bytes()); got.MaxSizeMB != 100 || got.MaskClientIP {
			t.Fatalf("a refused request changed server %d settings: %+v", id, got)
		}
	}
}
