package services

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/security"
	"github.com/rs/zerolog/log"
	"golang.org/x/oauth2"
)

var ErrOIDCDenied = errors.New("OIDC sign-in denied")
var ErrOIDCInvalid = errors.New("invalid OIDC response")
var ErrOIDCUnavailable = errors.New("OIDC provider unavailable")

type oidcFlow struct {
	State       string
	Nonce       string
	Verifier    string
	Expires     int64
	Issuer      string
	ClientID    string
	RedirectURI string
}

func randomOIDCValue() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *OIDCService) discover(ctx context.Context, issuer string) (*oidc.Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider != nil && s.issuer == issuer && time.Since(s.discovered) < time.Hour {
		return s.provider, nil
	}
	if !s.validURL(issuer) {
		return nil, &OIDCDiscoveryError{Message: "The saved issuer URL is not a valid HTTPS URL."}
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || !s.validURL(req.URL.String()) {
			return errOIDCRedirect
		}
		return nil
	}}
	// The verifier's JWKS requests outlive a single HTTP login request.
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		failure := classifyDiscoveryError(issuer, err)
		log.Warn().Err(failure.Cause).Str("issuer", issuer).Str("reason", failure.Message).Msg("OIDC discovery failed")
		return nil, failure
	}
	var metadata struct {
		JWKS string `json:"jwks_uri"`
	}
	if err = provider.Claims(&metadata); err != nil {
		return nil, ErrOIDCUnavailable
	}
	endpoint := provider.Endpoint()
	if !s.validURL(endpoint.AuthURL) || !s.validURL(endpoint.TokenURL) || !s.validURL(metadata.JWKS) {
		return nil, &OIDCDiscoveryError{Message: "The provider's discovery document lists an endpoint that is missing or not HTTPS."}
	}
	s.provider = provider
	s.issuer = issuer
	s.discovered = time.Now()
	return provider, nil
}

func (s *OIDCService) oauthConfig(ctx context.Context, c *OIDCConfig, p *oidc.Provider) (oauth2.Config, error) {
	var encrypted string
	if err := s.db.QueryRowContext(ctx, `SELECT client_secret_encrypted FROM oidc_provider WHERE id=1`).Scan(&encrypted); err != nil {
		return oauth2.Config{}, err
	}
	secret := ""
	if encrypted != "" {
		var err error
		secret, err = security.Decrypt(s.key, encrypted)
		if err != nil {
			return oauth2.Config{}, ErrOIDCUnavailable
		}
	}
	return oauth2.Config{ClientID: c.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: c.RedirectURI, Scopes: strings.Fields(c.Scopes)}, nil
}

func (s *OIDCService) Begin(ctx context.Context) (string, string, error) {
	c, err := s.Config(ctx)
	if err != nil {
		return "", "", err
	}
	if !c.Enabled {
		return "", "", ErrOIDCUnavailable
	}
	p, err := s.discover(ctx, c.IssuerURL)
	if err != nil {
		return "", "", err
	}
	cfg, err := s.oauthConfig(ctx, c, p)
	if err != nil {
		return "", "", err
	}
	state, err := randomOIDCValue()
	if err != nil {
		return "", "", err
	}
	nonce, err := randomOIDCValue()
	if err != nil {
		return "", "", err
	}
	verifier := oauth2.GenerateVerifier()
	flow := oidcFlow{State: state, Nonce: nonce, Verifier: verifier, Expires: time.Now().Add(10 * time.Minute).Unix(), Issuer: c.IssuerURL, ClientID: c.ClientID, RedirectURI: c.RedirectURI}
	data, err := json.Marshal(flow)
	if err != nil {
		return "", "", err
	}
	cookie, err := security.Encrypt(s.key, string(data))
	if err != nil {
		return "", "", err
	}
	return cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), cookie, nil
}

func (s *OIDCService) Test(ctx context.Context) error {
	c, err := s.Config(ctx)
	if err != nil {
		return err
	}
	if c.IssuerURL == "" {
		return ErrOIDCNoIssuer
	}
	_, err = s.discover(ctx, c.IssuerURL)
	return err
}

func (s *OIDCService) Callback(ctx context.Context, cookie, state, code string, clientIP ...string) (*models.User, error) {
	raw, err := security.Decrypt(s.key, cookie)
	if err != nil {
		return nil, ErrOIDCInvalid
	}
	var flow oidcFlow
	if json.Unmarshal([]byte(raw), &flow) != nil || len(state) != 64 || subtle.ConstantTimeCompare([]byte(flow.State), []byte(state)) != 1 || time.Now().Unix() >= flow.Expires || code == "" {
		return nil, ErrOIDCInvalid
	}
	c, err := s.Config(ctx)
	if err != nil {
		return nil, err
	}
	if !c.Enabled || flow.Issuer != c.IssuerURL || flow.ClientID != c.ClientID || flow.RedirectURI != c.RedirectURI {
		return nil, ErrOIDCInvalid
	}
	p, err := s.discover(ctx, c.IssuerURL)
	if err != nil {
		return nil, err
	}
	cfg, err := s.oauthConfig(ctx, c, p)
	if err != nil {
		return nil, err
	}
	exchangeCtx := oidc.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }})
	token, err := cfg.Exchange(exchangeCtx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		return nil, ErrOIDCInvalid
	}
	rawToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, ErrOIDCInvalid
	}
	idToken, err := p.Verifier(&oidc.Config{ClientID: c.ClientID}).Verify(exchangeCtx, rawToken)
	if err != nil || idToken.Subject == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(flow.Nonce)) != 1 {
		return nil, ErrOIDCInvalid
	}
	var claims map[string]json.RawMessage
	if err = idToken.Claims(&claims); err != nil {
		return nil, ErrOIDCInvalid
	}
	ip := ""
	if len(clientIP) > 0 {
		ip = clientIP[0]
	}
	return s.resolveIdentity(ctx, c, idToken.Issuer, idToken.Subject, claims, ip)
}

func oidcDenial(reason string) error { return fmt.Errorf("%w: %s", ErrOIDCDenied, reason) }
