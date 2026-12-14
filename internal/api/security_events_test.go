package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/api"
	"github.com/posternproxy/posternproxy/internal/database"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/services"
)

type securityFixture struct {
	*authFixture
	db     *sql.DB
	events *services.SecurityEventService
	edgeID int64
}

func newSecurityFixture(t *testing.T) *securityFixture {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "security.db"))
	if err != nil {
		t.Fatal(err)
	}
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
	events := services.NewSecurityEventService(db)
	router := api.NewRouter(api.RouterConfig{
		DB: db, JWTSecret: "test-secret", UserService: users, AuditService: audit, APITokenService: tokens,
		SessionService: sessions, SecurityEventService: events, LoginRateLimit: 100,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	})
	return &securityFixture{
		authFixture: &authFixture{router: router, users: users, tokens: tokens, sessions: sessions, admin: admin},
		db:          db, events: events, edgeID: edgeID,
	}
}

func (f *securityFixture) adminToken(t *testing.T) string {
	t.Helper()
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	return pair.AccessToken
}

func (f *securityFixture) seed(t *testing.T) time.Time {
	t.Helper()
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, serverID := range []int64{1, f.edgeID} {
		if err := f.events.Record(context.Background(), serverID, []secevent.Event{
			{ObservedAt: when, Category: secevent.CategoryAccessList, Outcome: secevent.OutcomeDenied, Domain: "app.example.com", Path: "/admin", ClientIP: "203.0.113.10", Reason: "Access list", Detail: "access list 42"},
			{ObservedAt: when.Add(time.Second), Category: secevent.CategoryRateLimit, Outcome: secevent.OutcomeDenied, Domain: "app.example.com", Path: "/api", ClientIP: "2001:db8::5", Reason: "Rate limit"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	return when
}

type securityEventsBody struct {
	Events     []map[string]any `json:"events"`
	NextCursor *string          `json:"next_cursor"`
}

func decodeSecurityEvents(t *testing.T, rr *httptest.ResponseRecorder) securityEventsBody {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	var body securityEventsBody
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not the events page: %v %s", err, rr.Body)
	}
	if body.Events == nil || body.NextCursor == nil {
		t.Fatalf("body lacks events or next_cursor: %s", rr.Body)
	}
	return body
}

var securityEventFields = []string{
	"id", "server_id", "server_name", "proxy_host_id", "proxy_host", "observed_at", "category",
	"outcome", "domain", "path", "client_ip", "reason", "detail", "count",
}

func TestSecurityEventsListForControllerAndEdge(t *testing.T) {
	f := newSecurityFixture(t)
	f.seed(t)
	token := f.adminToken(t)

	all := decodeSecurityEvents(t, f.request("GET", "/api/security-events", token, ""))
	if len(all.Events) != 4 || *all.NextCursor != "" {
		t.Fatalf("all events = %d next=%q", len(all.Events), *all.NextCursor)
	}
	for _, event := range all.Events {
		keys := make([]string, 0, len(event))
		for key := range event {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		want := append([]string(nil), securityEventFields...)
		sort.Strings(want)
		if !slices.Equal(keys, want) {
			t.Fatalf("event fields = %v, want %v", keys, want)
		}
	}

	shape := func(serverID int64) [][5]any {
		page := decodeSecurityEvents(t, f.request("GET", "/api/security-events?server_id="+strconv.FormatInt(serverID, 10), token, ""))
		var out [][5]any
		for _, event := range page.Events {
			if id, _ := event["server_id"].(float64); int64(id) != serverID {
				t.Fatalf("server filter %d returned %v", serverID, event)
			}
			out = append(out, [5]any{event["category"], event["outcome"], event["path"], event["client_ip"], event["reason"]})
		}
		return out
	}
	controller, edge := shape(1), shape(f.edgeID)
	if len(controller) != 2 || !slices.Equal(controller, edge) {
		t.Fatalf("controller and edge pages differ:\n%v\n%v", controller, edge)
	}

	filtered := decodeSecurityEvents(t, f.request("GET", "/api/security-events?category=rate_limit&outcome=denied", token, ""))
	if len(filtered.Events) != 2 {
		t.Fatalf("category filter = %+v", filtered.Events)
	}
	for _, event := range filtered.Events {
		if event["category"] != "rate_limit" {
			t.Fatalf("category filter returned %v", event)
		}
	}
	none := decodeSecurityEvents(t, f.request("GET", "/api/security-events?category=sign_in", token, ""))
	if len(none.Events) != 0 {
		t.Fatalf("empty category = %+v", none.Events)
	}
}

func TestSecurityEventsTimeFiltersAndCursor(t *testing.T) {
	f := newSecurityFixture(t)
	when := f.seed(t)
	token := f.adminToken(t)

	q := url.Values{"since": {when.Add(time.Second).Format(time.RFC3339)}, "until": {when.Add(time.Minute).Format(time.RFC3339)}}
	ranged := decodeSecurityEvents(t, f.request("GET", "/api/security-events?"+q.Encode(), token, ""))
	if len(ranged.Events) != 2 {
		t.Fatalf("time range returned %d events, want the two rate-limit events", len(ranged.Events))
	}

	var seen []float64
	cursor := ""
	for range 10 {
		path := "/api/security-events?limit=3"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		page := decodeSecurityEvents(t, f.request("GET", path, token, ""))
		for _, event := range page.Events {
			seen = append(seen, event["id"].(float64))
		}
		cursor = *page.NextCursor
		if cursor == "" {
			break
		}
	}
	if len(seen) != 4 {
		t.Fatalf("paged ids = %v, want all four events once", seen)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i] == seen[i-1] {
			t.Fatalf("duplicate across pages: %v", seen)
		}
	}
}

func TestSecurityEventsRejectInvalidFilters(t *testing.T) {
	f := newSecurityFixture(t)
	f.seed(t)
	token := f.adminToken(t)
	for name, query := range map[string]string{
		"category":    "category=firewall",
		"outcome":     "outcome=exploded",
		"since":       "since=yesterday",
		"until":       "until=2026-13-40T00:00:00Z",
		"cursor":      "cursor=not-a-cursor",
		"server":      "server_id=edge",
		"proxy host":  "proxy_host_id=-",
		"sql in enum": "category=" + url.QueryEscape("waf' OR 1=1 --"),
	} {
		t.Run(name, func(t *testing.T) {
			rr := f.request("GET", "/api/security-events?"+query, token, "")
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", rr.Code, rr.Body)
			}
			var body map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
				t.Fatalf("error body is not JSON: %s", rr.Body)
			}
			text := strings.ToLower(rr.Body.String())
			for _, leak := range []string{"sql", "select", "base64", "illegal", "parsing time", "strconv", "invalid character", "runtime"} {
				if strings.Contains(text, leak) {
					t.Fatalf("error leaks %q: %s", leak, rr.Body)
				}
			}
		})
	}
}

func TestSecurityEventsAccess(t *testing.T) {
	f := newSecurityFixture(t)
	f.seed(t)
	viewer, err := f.users.Create(context.Background(), nil, models.CreateUserInput{Email: "viewer@test.invalid", Name: "Viewer", Password: "test-password", Role: "viewer"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	viewerSession, err := f.sessions.Issue(context.Background(), viewer)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := f.tokens.Create(context.Background(), viewer.ID, "viewer", models.CreateAPITokenInput{Name: "viewer-read", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if rr := f.request("GET", "/api/security-events", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d %s", rr.Code, rr.Body)
	}
	for name, token := range map[string]string{"viewer session": viewerSession.AccessToken, "non-admin token": viewerToken.Token} {
		rr := f.request("GET", "/api/security-events", token, "")
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", name, rr.Code, rr.Body)
		}
		if strings.Contains(rr.Body.String(), "203.0.113.10") {
			t.Fatalf("%s saw event data: %s", name, rr.Body)
		}
	}
	if rr := f.request("GET", "/api/security-events", f.adminToken(t), ""); rr.Code != http.StatusOK {
		t.Fatalf("admin: %d %s", rr.Code, rr.Body)
	}
}

func TestSecurityEventsHaveNoMutatingRoute(t *testing.T) {
	f := newSecurityFixture(t)
	var reads int
	err := chi.Walk(f.router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(route, "/api/security-events") {
			return nil
		}
		if method != http.MethodGet {
			t.Errorf("mutating security-events route %s %s", method, route)
		}
		reads++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if reads == 0 {
		t.Fatal("GET /api/security-events is not registered")
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		if rr := f.request(method, "/api/security-events", f.adminToken(t), `{}`); rr.Code < 400 {
			t.Fatalf("%s /api/security-events = %d", method, rr.Code)
		}
	}
}

// loginFrom posts credentials as if through a trusted proxy at 192.0.2.10
// forwarding for the visitor, which is the address fail2ban sees.
func (f *securityFixture) loginFrom(t *testing.T, email, password string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "password": password})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(string(body)))
	req.RemoteAddr = "192.0.2.10:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.50")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	f.router.ServeHTTP(rr, req)
	return rr.Code
}

// forwardedRequest sends a request as if through the trusted proxy at
// 192.0.2.10 forwarding for 203.0.113.50.
func (f *securityFixture) forwardedRequest(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.50")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	f.router.ServeHTTP(rr, req)
	return rr
}

// assertOneFailedSignIn checks that exactly one failed sign-in was recorded
// for the controller's own server from the forwarded client address, with a
// reason containing want, and returns it.
func (f *securityFixture) assertOneFailedSignIn(t *testing.T, want string) services.SecurityEvent {
	t.Helper()
	events := f.signInEvents(t)
	if len(events) != 1 {
		t.Fatalf("sign-in events = %+v, want one", events)
	}
	event := events[0]
	if event.ServerID != 1 || event.Outcome != secevent.OutcomeFailed || event.ClientIP != "203.0.113.50" {
		t.Fatalf("event = %+v, want server 1, failed, the forwarded client address", event)
	}
	if !strings.Contains(strings.ToLower(event.Reason), strings.ToLower(want)) {
		t.Fatalf("reason = %q, want it to mention %q", event.Reason, want)
	}
	return event
}

func (f *securityFixture) signInEvents(t *testing.T) []services.SecurityEvent {
	t.Helper()
	page, err := f.events.List(context.Background(), services.SecurityEventFilter{Category: secevent.CategorySignIn, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return page.Events
}

func TestFailedSignInsAreSecurityEvents(t *testing.T) {
	const password = "Wrong-Password-Value-917"
	t.Run("existing account", func(t *testing.T) {
		f := newSecurityFixture(t)
		if code := f.loginFrom(t, "admin@test.invalid", password); code != http.StatusUnauthorized {
			t.Fatalf("login status %d", code)
		}
		events := f.signInEvents(t)
		if len(events) != 1 {
			t.Fatalf("sign-in events = %+v, want one", events)
		}
		event := events[0]
		if event.ServerID != 1 || event.Outcome != secevent.OutcomeFailed || event.ClientIP != "203.0.113.50" {
			t.Fatalf("event = %+v, want server 1, failed, the forwarded client address", event)
		}
		if !strings.Contains(event.Reason+" "+event.Detail, "admin@test.invalid") {
			t.Fatalf("event does not name the existing account: %+v", event)
		}
		assertNoPassword(t, event, password)
	})
	t.Run("unknown account", func(t *testing.T) {
		f := newSecurityFixture(t)
		if code := f.loginFrom(t, "someone.else@test.invalid", password); code != http.StatusUnauthorized {
			t.Fatalf("login status %d", code)
		}
		events := f.signInEvents(t)
		if len(events) != 1 {
			t.Fatalf("sign-in events = %+v, want one", events)
		}
		event := events[0]
		if !strings.Contains(strings.ToLower(event.Reason+" "+event.Detail), "unknown account") {
			t.Fatalf("event = %+v, want unknown account", event)
		}
		raw, _ := json.Marshal(event)
		if strings.Contains(strings.ToLower(string(raw)), "someone.else") {
			t.Fatalf("event stores a submitted email that matches no account: %s", raw)
		}
		if event.ClientIP != "203.0.113.50" {
			t.Fatalf("client address = %q", event.ClientIP)
		}
		assertNoPassword(t, event, password)
	})
	t.Run("successful sign-in", func(t *testing.T) {
		f := newSecurityFixture(t)
		if code := f.loginFrom(t, "admin@test.invalid", "test-password"); code != http.StatusCreated {
			t.Fatalf("login status %d", code)
		}
		if events := f.signInEvents(t); len(events) != 0 {
			t.Fatalf("successful sign-in recorded security events: %+v", events)
		}
		page, err := f.events.List(context.Background(), services.SecurityEventFilter{Limit: 100})
		if err != nil || len(page.Events) != 0 {
			t.Fatalf("security events after success = %+v err=%v", page.Events, err)
		}
	})
}

func assertNoPassword(t *testing.T, event services.SecurityEvent, password string) {
	t.Helper()
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(password)) {
		t.Fatalf("event stores the password: %s", raw)
	}
}

func TestFailedManagementSignInStepsAreSecurityEvents(t *testing.T) {
	const password = "Wrong-Password-Value-917"
	t.Run("password sign-in to an OIDC account", func(t *testing.T) {
		f := newSecurityFixture(t)
		if _, err := f.db.Exec(`UPDATE users SET auth_source = 'oidc' WHERE id = ?`, f.admin.ID); err != nil {
			t.Fatal(err)
		}
		if code := f.loginFrom(t, "admin@test.invalid", password); code != http.StatusUnauthorized {
			t.Fatalf("login status %d", code)
		}
		event := f.assertOneFailedSignIn(t, "OIDC account")
		if !strings.Contains(event.Detail, "admin@test.invalid") {
			t.Fatalf("event does not name the existing account: %+v", event)
		}
		assertNoPassword(t, event, password)
	})
	t.Run("wrong MFA code", func(t *testing.T) {
		f := newSecurityFixture(t)
		const code = "000000"
		body := `{"mfa_token":"` + strings.Repeat("a", 64) + `","code":"` + code + `"}`
		if rr := f.forwardedRequest("POST", "/api/auth/mfa/verify", body); rr.Code != http.StatusUnauthorized {
			t.Fatalf("verify status %d: %s", rr.Code, rr.Body)
		}
		event := f.assertOneFailedSignIn(t, "MFA")
		raw, _ := json.Marshal(event)
		if strings.Contains(string(raw), strings.Repeat("a", 64)) {
			t.Fatalf("event stores the MFA challenge token: %s", raw)
		}
	})
	t.Run("rejected OIDC callback", func(t *testing.T) {
		f := newSecurityFixture(t)
		rr := f.forwardedRequest("GET", "/api/auth/oidc/callback?state=invalid&code=authorization-secret", "")
		if rr.Code != http.StatusFound {
			t.Fatalf("callback status %d", rr.Code)
		}
		event := f.assertOneFailedSignIn(t, "OIDC")
		raw, _ := json.Marshal(event)
		if strings.Contains(string(raw), "authorization-secret") {
			t.Fatalf("event stores the authorization code: %s", raw)
		}
	})
	t.Run("malformed MFA request records nothing", func(t *testing.T) {
		f := newSecurityFixture(t)
		if rr := f.forwardedRequest("POST", "/api/auth/mfa/verify", "not json"); rr.Code != http.StatusBadRequest {
			t.Fatalf("verify status %d", rr.Code)
		}
		if events := f.signInEvents(t); len(events) != 0 {
			t.Fatalf("malformed request recorded events: %+v", events)
		}
	})
}
