package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/posternproxy/posternproxy/internal/security"
)

type OIDCMapping struct {
	ClaimValue string `json:"claim_value"`
	Role       string `json:"role"`
}
type OIDCConfig struct {
	Enabled             bool          `json:"enabled"`
	DisplayName         string        `json:"display_name"`
	IssuerURL           string        `json:"issuer_url"`
	ClientID            string        `json:"client_id"`
	ClientSecret        string        `json:"client_secret,omitempty"`
	ClientSecretSet     bool          `json:"client_secret_set"`
	Scopes              string        `json:"scopes"`
	RoleClaim           string        `json:"role_claim"`
	EmailClaim          string        `json:"email_claim"`
	AllowedEmailDomains string        `json:"allowed_email_domains"`
	AutoProvision       bool          `json:"auto_provision"`
	RedirectURI         string        `json:"redirect_uri"`
	Mappings            []OIDCMapping `json:"mappings"`
}

type OIDCService struct {
	db         *sql.DB
	key        [32]byte
	settings   *SettingsService
	users      *UserService
	mu         sync.Mutex
	provider   *oidc.Provider
	issuer     string
	discovered time.Time
	allowHTTP  bool
}

func NewOIDCService(db *sql.DB, key [32]byte, settings *SettingsService, users *UserService) *OIDCService {
	return &OIDCService{db: db, key: key, settings: settings, users: users}
}

func (s *OIDCService) Config(ctx context.Context) (*OIDCConfig, error) {
	c := &OIDCConfig{DisplayName: "Single sign-on", Scopes: "openid profile email", RoleClaim: "groups", EmailClaim: "email", AutoProvision: true, Mappings: []OIDCMapping{}}
	var encrypted string
	err := s.db.QueryRowContext(ctx, `SELECT enabled,display_name,issuer_url,client_id,client_secret_encrypted,scopes,role_claim,email_claim,allowed_email_domains,auto_provision FROM oidc_provider WHERE id=1`).Scan(&c.Enabled, &c.DisplayName, &c.IssuerURL, &c.ClientID, &encrypted, &c.Scopes, &c.RoleClaim, &c.EmailClaim, &c.AllowedEmailDomains, &c.AutoProvision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	c.ClientSecretSet = encrypted != ""
	if s.settings != nil {
		settings, err := s.settings.GetAll(ctx)
		if err != nil {
			return nil, err
		}
		if controller := settings[SettingControllerURL]; controller != "" {
			c.RedirectURI = strings.TrimRight(controller, "/") + "/api/auth/oidc/callback"
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT claim_value,role FROM oidc_role_mappings ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m OIDCMapping
		if err = rows.Scan(&m.ClaimValue, &m.Role); err != nil {
			return nil, err
		}
		c.Mappings = append(c.Mappings, m)
	}
	return c, rows.Err()
}

var oidcClaimName = regexp.MustCompile(`^[A-Za-z0-9_.:/\-]+$`)

func (s *OIDCService) validURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	return u.Scheme == "https" || (s.allowHTTP && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))
}

func (s *OIDCService) SaveConfig(ctx context.Context, c OIDCConfig) error {
	if len(c.DisplayName) > 100 || len(c.IssuerURL) > 2048 || len(c.ClientID) > 1024 || len(c.ClientSecret) > 8192 || len(c.Scopes) > 1024 {
		return fmt.Errorf("OIDC configuration is too long")
	}
	if !oidcClaimName.MatchString(c.RoleClaim) || !oidcClaimName.MatchString(c.EmailClaim) {
		return fmt.Errorf("invalid claim name")
	}
	if c.IssuerURL != "" && !s.validURL(c.IssuerURL) {
		return fmt.Errorf("issuer_url must be an HTTPS URL")
	}
	existing, err := s.Config(ctx)
	if err != nil {
		return err
	}
	if c.Enabled && (c.IssuerURL == "" || strings.TrimSpace(c.ClientID) == "") {
		return fmt.Errorf("issuer_url and client_id are required")
	}
	if c.Enabled && (existing.RedirectURI == "" || !s.validURL(existing.RedirectURI)) {
		return fmt.Errorf("configure a valid HTTPS controller_url before enabling OIDC")
	}
	if err = validateOIDCScopesAndDomains(c); err != nil {
		return err
	}
	encrypted := ""
	if c.ClientSecret != "" {
		encrypted, err = security.Encrypt(s.key, c.ClientSecret)
		if err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO oidc_provider(id,enabled,display_name,issuer_url,client_id,client_secret_encrypted,scopes,role_claim,email_claim,allowed_email_domains,auto_provision)
 VALUES(1,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,display_name=excluded.display_name,issuer_url=excluded.issuer_url,client_id=excluded.client_id,
 client_secret_encrypted=CASE WHEN excluded.client_secret_encrypted='' THEN oidc_provider.client_secret_encrypted ELSE excluded.client_secret_encrypted END,
 scopes=excluded.scopes,role_claim=excluded.role_claim,email_claim=excluded.email_claim,allowed_email_domains=excluded.allowed_email_domains,auto_provision=excluded.auto_provision,updated_at=datetime('now')`, c.Enabled, c.DisplayName, c.IssuerURL, c.ClientID, encrypted, c.Scopes, c.RoleClaim, c.EmailClaim, c.AllowedEmailDomains, c.AutoProvision)
	return err
}

func (s *OIDCService) SaveMappings(ctx context.Context, mappings []OIDCMapping) error {
	if len(mappings) > 100 {
		return fmt.Errorf("too many role mappings")
	}
	seen := map[string]bool{}
	for _, m := range mappings {
		if m.ClaimValue == "" || len(m.ClaimValue) > 1024 || seen[m.ClaimValue] || (m.Role != "admin" && m.Role != "viewer") {
			return fmt.Errorf("invalid or duplicate role mapping")
		}
		seen[m.ClaimValue] = true
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM oidc_role_mappings`); err != nil {
		return err
	}
	for _, m := range mappings {
		if _, err = tx.ExecContext(ctx, `INSERT INTO oidc_role_mappings(claim_value,role) VALUES(?,?)`, m.ClaimValue, m.Role); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func oidcClaimValues(raw json.RawMessage) []string {
	var claim any
	if json.Unmarshal(raw, &claim) != nil {
		return nil
	}
	switch value := claim.(type) {
	case string:
		return []string{value}
	case []any:
		values := make([]string, 0, len(value))
		for _, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil
			}
			values = append(values, text)
		}
		return values
	default:
		return nil
	}
}

func mappedOIDCRole(c *OIDCConfig, claims map[string]json.RawMessage) string {
	role := ""
	for _, value := range oidcClaimValues(claims[c.RoleClaim]) {
		for _, m := range c.Mappings {
			if value == m.ClaimValue {
				if m.Role == "admin" {
					return "admin"
				}
				if m.Role == "viewer" {
					role = "viewer"
				}
			}
		}
	}
	return role
}

func validateOIDCScopesAndDomains(c OIDCConfig) error {
	hasOpenID := false
	for _, scope := range strings.Fields(c.Scopes) {
		if scope == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		return fmt.Errorf("openid scope is required")
	}
	for _, domain := range strings.Split(c.AllowedEmailDomains, ",") {
		if domain != "" && (strings.ContainsAny(domain, " /@:") || !strings.Contains(domain, ".")) {
			return fmt.Errorf("invalid allowed email domain")
		}
	}
	return nil
}
