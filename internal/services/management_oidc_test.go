package services

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/posternproxy/posternproxy/internal/auth"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/security"
)

type managementOIDCProvider struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	claims    jwt.MapClaims
	challenge string
}

func newManagementOIDCProvider(t *testing.T) *managementOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &managementOIDCProvider{key: key}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var response any
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			response = map[string]any{
				"issuer": p.server.URL, "authorization_endpoint": p.server.URL + "/authorize",
				"token_endpoint": p.server.URL + "/token", "jwks_uri": p.server.URL + "/jwks",
				"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
				"id_token_signing_alg_values_supported": []string{"RS256"},
			}
		case "/jwks":
			response = map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}}}
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			verifier := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "test-code" || base64.RawURLEncoding.EncodeToString(verifier[:]) != p.challenge {
				t.Error("code exchange omitted authorization code or valid PKCE verifier")
				http.Error(w, "invalid exchange", http.StatusBadRequest)
				return
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, p.claims)
			token.Header["kid"] = "test-key"
			signed, err := token.SignedString(p.key)
			if err != nil {
				t.Error(err)
				http.Error(w, "signing failed", http.StatusInternalServerError)
				return
			}
			response = map[string]any{"access_token": "unused-test-token", "token_type": "Bearer", "expires_in": 300, "id_token": signed}
		default:
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(p.server.Close)
	return p
}

type managementOIDCFixture struct {
	db       *sql.DB
	svc      *OIDCService
	users    *UserService
	provider *managementOIDCProvider
}

func newManagementOIDCFixture(t *testing.T) managementOIDCFixture {
	t.Helper()
	db := testDB(t)
	settings := NewSettingsService(db)
	if err := settings.Set(context.Background(), SettingControllerURL, "https://proxy.example.com"); err != nil {
		t.Fatal(err)
	}
	users := NewUserService(db, NewAuditService(db))
	p := newManagementOIDCProvider(t)
	svc := NewOIDCService(db, [32]byte{4, 5, 6}, settings, users)
	svc.allowHTTP = true
	if err := svc.SaveConfig(context.Background(), OIDCConfig{
		Enabled: true, DisplayName: "Test SSO", IssuerURL: p.server.URL,
		ClientID: "test-client", ClientSecret: "test-secret", Scopes: "openid profile email",
		RoleClaim: "groups", EmailClaim: "email", AutoProvision: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.SaveMappings(context.Background(), []OIDCMapping{{ClaimValue: "operators", Role: "admin"}, {ClaimValue: "observers", Role: "viewer"}}); err != nil {
		t.Fatal(err)
	}
	return managementOIDCFixture{db: db, svc: svc, users: users, provider: p}
}

func (f managementOIDCFixture) flow(t *testing.T, role any) (string, string) {
	t.Helper()
	redirect, cookie, err := f.svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatal("authorization URL omitted flow binding or PKCE")
	}
	f.provider.challenge = q.Get("code_challenge")
	f.provider.claims = jwt.MapClaims{
		"iss": f.provider.server.URL, "sub": "subject-one", "aud": "test-client",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		"nonce": q.Get("nonce"), "email": "operator@example.com", "name": "Operator", "groups": role,
	}
	return cookie, q.Get("state")
}

func (f managementOIDCFixture) login(t *testing.T, role any) *models.User {
	t.Helper()
	cookie, state := f.flow(t, role)
	u, err := f.svc.Callback(context.Background(), cookie, state, "test-code")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestManagementOIDCMappedRoles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim any
		role  string
	}{
		{"string admin", "operators", "admin"}, {"string viewer", "observers", "viewer"},
		{"array viewer", []string{"unknown", "observers"}, "viewer"},
		{"array admin wins", []string{"observers", "operators"}, "admin"},
		{"unmapped", "strangers", ""}, {"literal admin", "admin", ""},
		{"invalid claim type", 42, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			cookie, state := f.flow(t, tc.claim)
			u, err := f.svc.Callback(context.Background(), cookie, state, "test-code")
			if tc.role == "" {
				if !errors.Is(err, ErrOIDCDenied) || u != nil {
					t.Fatalf("unmapped identity received access: %+v, %v", u, err)
				}
				return
			}
			if err != nil || u == nil || u.Role != tc.role || u.AuthSource != "oidc" || u.PasswordHash != "!oidc" {
				t.Fatalf("unexpected provisioned user: %+v, %v", u, err)
			}
			identities, err := f.svc.Identities(context.Background(), u.ID)
			if err != nil || len(identities) != 1 || identities[0].Subject != "subject-one" || identities[0].Issuer != f.provider.server.URL {
				t.Fatalf("identity binding: %+v, %v", identities, err)
			}
		})
	}
}

func TestManagementOIDCRejectsInvalidResponses(t *testing.T) {
	for _, failure := range []string{"state", "nonce", "audience", "expiry", "issuer", "subject", "cookie", "signature", "flow expiry"} {
		t.Run(failure, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			cookie, state := f.flow(t, "operators")
			switch failure {
			case "state":
				state = strings.Repeat("0", 64)
			case "nonce":
				f.provider.claims["nonce"] = "wrong-nonce"
			case "audience":
				f.provider.claims["aud"] = "other-client"
			case "expiry":
				f.provider.claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "issuer":
				f.provider.claims["iss"] = "https://other.example.com"
			case "subject":
				f.provider.claims["sub"] = ""
			case "cookie":
				cookie = "invalid-encrypted-cookie"
			case "signature":
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				f.provider.key = key
			case "flow expiry":
				raw, err := security.Decrypt([32]byte{4, 5, 6}, cookie)
				if err != nil {
					t.Fatal(err)
				}
				var flow map[string]any
				if err := json.Unmarshal([]byte(raw), &flow); err != nil {
					t.Fatal(err)
				}
				flow["Expires"] = time.Now().Add(-time.Minute).Unix()
				data, err := json.Marshal(flow)
				if err != nil {
					t.Fatal(err)
				}
				cookie, err = security.Encrypt([32]byte{4, 5, 6}, string(data))
				if err != nil {
					t.Fatal(err)
				}
			}
			if u, err := f.svc.Callback(context.Background(), cookie, state, "test-code"); !errors.Is(err, ErrOIDCInvalid) || u != nil {
				t.Fatalf("invalid response accepted: %+v, %v", u, err)
			}
		})
	}
}

func TestManagementOIDCDoesNotLinkUnverifiedEmail(t *testing.T) {
	f := newManagementOIDCFixture(t)
	local, err := f.users.Create(context.Background(), nil, models.CreateUserInput{
		Email: "operator@example.com", Password: "local-password", Role: "admin", Name: "Local admin",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	cookie, state := f.flow(t, "operators")
	if user, err := f.svc.Callback(context.Background(), cookie, state, "test-code"); !errors.Is(err, ErrOIDCDenied) || user != nil {
		t.Fatalf("unverified email signed in: %+v, %v", user, err)
	}
	identities, err := f.svc.Identities(context.Background(), local.ID)
	if err != nil || len(identities) != 0 {
		t.Fatalf("unverified email linked identity: %+v, %v", identities, err)
	}
}

func TestManagementOIDCRoleSyncAndInactive(t *testing.T) {
	f := newManagementOIDCFixture(t)
	u := f.login(t, "observers")
	ctx := context.Background()
	if _, err := NewSessionService(f.db, "session-test-secret").Issue(ctx, u); err != nil {
		t.Fatal(err)
	}
	f.login(t, "observers")
	var count int
	if err := f.db.QueryRow(`SELECT count(*) FROM auth_sessions WHERE user_id=?`, u.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("unchanged mapped role revoked existing session")
	}
	u = f.login(t, "operators")
	if u.Role != "admin" {
		t.Fatal("mapped role did not synchronize")
	}
	if err := f.db.QueryRow(`SELECT count(*) FROM auth_sessions WHERE user_id=?`, u.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("changed role did not revoke existing session")
	}
	if _, err := f.db.Exec(`UPDATE users SET is_active=0 WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	cookie, state := f.flow(t, "operators")
	if user, err := f.svc.Callback(ctx, cookie, state, "test-code"); !errors.Is(err, ErrOIDCDenied) || user != nil {
		t.Fatalf("inactive user signed in: %+v, %v", user, err)
	}
}

func TestManagementOIDCConfigSecretsAndValidation(t *testing.T) {
	f := newManagementOIDCFixture(t)
	ctx := context.Background()
	c, err := f.svc.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientSecret != "" || !c.ClientSecretSet || strings.Contains(string(serialized), "test-secret") {
		t.Fatal("configuration response exposed client secret or lost set flag")
	}
	var encrypted string
	if err := f.db.QueryRow(`SELECT client_secret_encrypted FROM oidc_provider WHERE id=1`).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	plain, err := security.Decrypt([32]byte{4, 5, 6}, encrypted)
	if err != nil || plain != "test-secret" || encrypted == plain {
		t.Fatal("client secret not encrypted at rest")
	}
	if err := f.svc.SaveConfig(ctx, *c); err != nil {
		t.Fatal(err)
	}
	var preserved string
	if err := f.db.QueryRow(`SELECT client_secret_encrypted FROM oidc_provider WHERE id=1`).Scan(&preserved); err != nil {
		t.Fatal(err)
	}
	if preserved != encrypted {
		t.Fatal("empty client_secret replaced existing secret")
	}
	for _, change := range []string{"http issuer", "empty client", "bad claim", "missing controller"} {
		t.Run(change, func(t *testing.T) {
			invalid := *c
			switch change {
			case "http issuer":
				invalid.IssuerURL = "http://provider.example.com"
			case "empty client":
				invalid.ClientID = ""
			case "bad claim":
				invalid.RoleClaim = "groups bad"
			case "missing controller":
				if err := f.svc.settings.Set(ctx, SettingControllerURL, ""); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.svc.SaveConfig(ctx, invalid); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	for _, mappings := range [][]OIDCMapping{{{ClaimValue: "x", Role: "owner"}}, {{ClaimValue: "x", Role: "admin"}, {ClaimValue: "x", Role: "viewer"}}, {{ClaimValue: "", Role: "admin"}}} {
		if err := f.svc.SaveMappings(ctx, mappings); err == nil {
			t.Fatal("invalid role mapping accepted")
		}
	}
}

func TestManagementOIDCOutageRetainsLocalCredentials(t *testing.T) {
	f := newManagementOIDCFixture(t)
	local, err := f.users.Create(context.Background(), nil, models.CreateUserInput{Email: "local@example.com", Password: "local-password", Role: "admin"}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.provider.server.Close()
	if _, _, err := f.svc.Begin(context.Background()); !errors.Is(err, ErrOIDCUnavailable) {
		t.Fatalf("outage returned %v", err)
	}
	got, err := f.users.GetByEmail(context.Background(), local.Email)
	if err != nil || got == nil || !auth.CheckPassword(got.PasswordHash, "local-password") {
		t.Fatal("provider failure prevented local password verification")
	}
	if _, err := NewSessionService(f.db, "session-test-secret").Issue(context.Background(), got); err != nil {
		t.Fatal(err)
	}
}

func TestManagementOIDCExplicitLocalLinkSyncsMappedRole(t *testing.T) {
	f := newManagementOIDCFixture(t)
	ctx := context.Background()
	local, err := f.users.Create(ctx, nil, models.CreateUserInput{
		Email: "local@example.com", Password: "local-password", Role: "admin",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.users.Create(ctx, nil, models.CreateUserInput{
		Email: "other-admin@example.com", Password: "other-password", Role: "admin",
	}, ""); err != nil {
		t.Fatal(err)
	}
	identityID, err := f.svc.Link(ctx, local.ID, f.provider.server.URL, "subject-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionService(f.db, "session-test-secret").Issue(ctx, local); err != nil {
		t.Fatal(err)
	}
	got := f.login(t, "observers")
	if got.ID != local.ID || got.AuthSource != "local" || got.Role != "viewer" || !auth.CheckPassword(got.PasswordHash, "local-password") {
		t.Fatalf("linked login changed local credentials or did not synchronize role: %+v", got)
	}
	var count int
	if err := f.db.QueryRow(`SELECT count(*) FROM audit_log WHERE action='role_sync' AND resource_id=?`, local.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("linked local role sync was not audited")
	}
	if err := f.svc.Unlink(ctx, local.ID, identityID); err != nil {
		t.Fatal(err)
	}
	identities, err := f.svc.Identities(ctx, local.ID)
	if err != nil || len(identities) != 0 {
		t.Fatalf("identity not unlinked: %+v, %v", identities, err)
	}
}

func TestManagementOIDCProvisioningRefusals(t *testing.T) {
	for _, failure := range []string{"disabled provisioning", "disallowed domain"} {
		t.Run(failure, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			ctx := context.Background()
			c, err := f.svc.Config(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if failure == "disabled provisioning" {
				c.AutoProvision = false
			} else {
				c.AllowedEmailDomains = "other.example.com"
			}
			if err := f.svc.SaveConfig(ctx, *c); err != nil {
				t.Fatal(err)
			}
			cookie, state := f.flow(t, "operators")
			if user, err := f.svc.Callback(ctx, cookie, state, "test-code"); !errors.Is(err, ErrOIDCDenied) || user != nil {
				t.Fatalf("provisioning restriction bypassed: %+v, %v", user, err)
			}
			var count int
			if err := f.db.QueryRow(`SELECT count(*) FROM users WHERE auth_source='oidc'`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("denied provisioning left an account")
			}
		})
	}
}

func TestManagementOIDCRoleSyncKeepsLastAdmin(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		otherAdmin string // "", "active" or "inactive"
		wantDenied bool
		wantStored string
	}{
		{"only admin", "", true, "admin"},
		{"other admin inactive", "inactive", true, "admin"},
		{"other admin active", "active", false, "viewer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagementOIDCFixture(t)
			admin := f.login(t, "operators")
			if tc.otherAdmin != "" {
				other, err := f.users.Create(ctx, nil, models.CreateUserInput{
					Email: "other-admin@example.com", Password: "other-password", Role: "admin",
				}, "")
				if err != nil {
					t.Fatal(err)
				}
				if tc.otherAdmin == "inactive" {
					if _, err = f.db.Exec(`UPDATE users SET is_active=0 WHERE id=?`, other.ID); err != nil {
						t.Fatal(err)
					}
				}
			}
			cookie, state := f.flow(t, "observers")
			user, err := f.svc.Callback(ctx, cookie, state, "test-code")
			if tc.wantDenied {
				if !errors.Is(err, ErrOIDCDenied) || user != nil || !strings.Contains(err.Error(), "last_admin") {
					t.Fatalf("last admin demotion was not refused: %+v, %v", user, err)
				}
			} else if err != nil || user == nil || user.Role != "viewer" {
				t.Fatalf("demotion with another active admin failed: %+v, %v", user, err)
			}
			var stored string
			if err := f.db.QueryRow(`SELECT role FROM users WHERE id=?`, admin.ID).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if stored != tc.wantStored {
				t.Fatalf("stored role %q, want %q", stored, tc.wantStored)
			}
		})
	}
}
