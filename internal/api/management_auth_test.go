package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/pquerna/otp/totp"
)

func managementJSON(t *testing.T, input any) string {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func assertNoManagementSession(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == "refresh_token" && cookie.Value != "" {
			t.Fatal("incomplete authentication issued a refresh cookie")
		}
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["access_token"]; ok {
		t.Fatal("incomplete authentication issued an access token")
	}
}

func TestManagementPasswordLoginRetainsExistingResponse(t *testing.T) {
	f := newAuthFixture(t)
	rr := f.request("POST", "/api/auth/login", "", `{"email":"admin@test.invalid","password":"test-password"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("password login: %d %s", rr.Code, rr.Body)
	}
	var body struct {
		AccessToken string      `json:"access_token"`
		User        models.User `json:"user"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.AccessToken == "" || body.User.ID != f.admin.ID {
		t.Fatal("password login response changed")
	}
}

func TestManagementMFARouterSessionBoundary(t *testing.T) {
	f := newAuthFixture(t)
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	rr := f.request("POST", "/api/account/mfa/enroll", pair.AccessToken, `{"current_password":"test-password"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("enrollment: %d %s", rr.Code, rr.Body)
	}
	var pending struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &pending); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(pending.Secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	rr = f.request("POST", "/api/account/mfa/confirm", pair.AccessToken, managementJSON(t, map[string]string{"code": code}))
	if rr.Code != http.StatusOK {
		t.Fatalf("confirmation: %d %s", rr.Code, rr.Body)
	}
	var confirmed struct {
		Codes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &confirmed); err != nil {
		t.Fatal(err)
	}
	if len(confirmed.Codes) != 10 {
		t.Fatalf("confirmation returned %d recovery codes", len(confirmed.Codes))
	}
	challenge := func() string {
		t.Helper()
		rr := f.request("POST", "/api/auth/login", "", `{"email":"admin@test.invalid","password":"test-password"}`)
		if rr.Code != http.StatusOK {
			t.Fatalf("challenge: %d %s", rr.Code, rr.Body)
		}
		assertNoManagementSession(t, rr)
		var body struct {
			Required bool   `json:"mfa_required"`
			Token    string `json:"mfa_token"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if !body.Required || len(body.Token) != 64 {
			t.Fatal("password login did not return an opaque MFA challenge")
		}
		return body.Token
	}
	token := challenge()
	rr = f.request("POST", "/api/auth/mfa/verify", "", managementJSON(t, map[string]string{"mfa_token": token, "code": "invalid"}))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d %s", rr.Code, rr.Body)
	}
	assertNoManagementSession(t, rr)
	rr = f.request("POST", "/api/auth/mfa/verify", "", managementJSON(t, map[string]string{"mfa_token": token, "recovery_code": confirmed.Codes[0]}))
	if rr.Code != http.StatusCreated {
		t.Fatalf("recovery verification: %d %s", rr.Code, rr.Body)
	}
	var refresh *http.Cookie
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == "refresh_token" {
			refresh = cookie
		}
	}
	if refresh == nil || refresh.Value == "" || !refresh.HttpOnly || refresh.SameSite != http.SameSiteStrictMode || refresh.Path != "/api/auth" {
		t.Fatalf("incorrect verified refresh cookie: %+v", refresh)
	}
	token = challenge()
	rr = f.request("POST", "/api/auth/mfa/verify", "", managementJSON(t, map[string]string{"mfa_token": token, "recovery_code": confirmed.Codes[0]}))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code: %d %s", rr.Code, rr.Body)
	}
	assertNoManagementSession(t, rr)
}

func TestManagementMFAAccountRoutesRejectAPITokensAndMissingCSRF(t *testing.T) {
	f := newAuthFixture(t)
	token, err := f.tokens.Create(context.Background(), f.admin.ID, "admin", models.CreateAPITokenInput{Name: "management boundary", Scopes: []string{"read", "write"}})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/account/mfa"}, {"POST", "/api/account/mfa/enroll"}, {"POST", "/api/account/mfa/confirm"},
		{"POST", "/api/account/mfa/recovery-codes"}, {"DELETE", "/api/account/mfa"},
	} {
		t.Run(route.method+route.path, func(t *testing.T) {
			if rr := f.request(route.method, route.path, token.Token, `{}`); rr.Code != http.StatusForbidden {
				t.Fatalf("API token reached session-only route: %d %s", rr.Code, rr.Body)
			}
			if route.method == "GET" {
				return
			}
			req := httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			f.router.ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("missing CSRF accepted: %d %s", rr.Code, rr.Body)
			}
		})
	}
}

func TestManagementOIDCPublicBoundary(t *testing.T) {
	f := newAuthFixture(t)
	rr := f.request("GET", "/api/auth/oidc/config", "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("public config: %d %s", rr.Code, rr.Body)
	}
	var public map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &public); err != nil {
		t.Fatal(err)
	}
	if len(public) != 2 || public["enabled"] == nil || public["display_name"] == nil {
		t.Fatalf("public config exposed unexpected fields: %s", rr.Body)
	}
	for _, path := range []string{"/api/auth/oidc/callback?error=provider-secret&error_description=raw-provider-error", "/api/auth/oidc/callback?state=invalid&code=authorization-secret"} {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "oidc_flow", Value: "invalid-flow"})
		rr := httptest.NewRecorder()
		f.router.ServeHTTP(rr, req)
		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/login?sso_error=invalid_response" {
			t.Fatalf("callback leaked failure detail: %d %s", rr.Code, rr.Header().Get("Location"))
		}
		if strings.Contains(rr.Body.String(), "provider-secret") || strings.Contains(rr.Body.String(), "authorization-secret") || strings.Contains(rr.Body.String(), "raw-provider-error") {
			t.Fatal("callback reflected provider inputs")
		}
		var cleared *http.Cookie
		for _, cookie := range rr.Result().Cookies() {
			if cookie.Name == "oidc_flow" {
				cleared = cookie
			}
		}
		if cleared == nil || cleared.Value != "" || cleared.MaxAge != -1 || !cleared.HttpOnly || cleared.SameSite != http.SameSiteLaxMode || cleared.Path != "/api/auth/oidc" {
			t.Fatalf("flow cookie not safely deleted: %+v", cleared)
		}
	}
}

func TestManagementSSOAndPasswordLimitsAreSeparate(t *testing.T) {
	f := newAuthFixture(t)
	const badLogin = `{"email":"admin@test.invalid","password":"wrong-password"}`
	limited := func(method, path, body string) bool {
		return f.request(method, path, "", body).Code == http.StatusTooManyRequests
	}
	for i := range 20 {
		path := "/api/auth/oidc/login"
		if i%2 == 1 {
			path = "/api/auth/oidc/callback?state=invalid&code=invalid"
		}
		if limited("GET", "/api/auth/oidc/config", "") || limited("GET", path, "") {
			t.Fatalf("SSO request %d was rate limited", i+1)
		}
	}
	for _, path := range []string{"/api/auth/oidc/login", "/api/auth/oidc/callback?state=invalid&code=invalid"} {
		if !limited("GET", path, "") {
			t.Fatalf("%s is not rate limited", path)
		}
	}
	for i := range 5 {
		if limited("POST", "/api/auth/login", badLogin) {
			t.Fatalf("SSO requests used up password attempt %d", i+1)
		}
	}
	if !limited("POST", "/api/auth/login", badLogin) {
		t.Fatal("sixth password attempt was allowed")
	}
	if !limited("POST", "/api/auth/mfa/verify", `{"mfa_token":"invalid","code":"000000"}`) {
		t.Fatal("MFA attempts no longer share the password limit")
	}
}

func TestManagementOIDCTestNamesMissingIssuer(t *testing.T) {
	f := newAuthFixture(t)
	pair, err := f.sessions.Issue(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	rr := f.request("POST", "/api/settings/oidc/test", pair.AccessToken, "")
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "No issuer URL is saved") {
		t.Fatalf("test without a saved issuer: %d %s", rr.Code, rr.Body)
	}
}
