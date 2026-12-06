// Package acmeclient wraps golang.org/x/crypto/acme to drive RFC 8555 HTTP-01
// orders using an externally supplied CSR so private key custody stays on the
// serving node, with RFC 9773 ARI renewal-window polling and order replacement.
package acmeclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// DefaultDirectoryURL is the production Let's Encrypt ACME v2 directory.
const DefaultDirectoryURL = acme.LetsEncryptURL

const acmeUserAgent = "PosternProxy/distributed-cert-manager"

// MaxSANDomains is Let's Encrypt's per-certificate SAN ceiling.
const MaxSANDomains = 100

// ChallengePresenter installs and cleans up an HTTP-01 challenge response on a
// validation node.
type ChallengePresenter interface {
	Present(ctx context.Context, host, token, keyAuth string) error
	Clean(ctx context.Context, host, token string) error
}

// RateLimitInfo describes a CA rate-limit response extracted from an ACME error.
type RateLimitInfo struct {
	RetryAfter time.Duration
	Global     bool
}

// Client orchestrates ACME account registration, HTTP-01 BYO-CSR issuance, and
// RFC 9773 ARI queries.
type Client struct {
	raw          *acme.Client
	directoryURL string
	accountKey   crypto.Signer
	httpClient   *http.Client

	dirMu       sync.Mutex
	dirLoaded   bool
	ariURL      string
	newOrderURL string
	newNonceURL string
}

// New constructs a Client targeting directoryURL authenticated by accountKey.
func New(directoryURL string, accountKey crypto.Signer, httpClient *http.Client) *Client {
	if strings.TrimSpace(directoryURL) == "" {
		directoryURL = DefaultDirectoryURL
	}
	return &Client{
		directoryURL: directoryURL,
		accountKey:   accountKey,
		httpClient:   httpClient,
		raw: &acme.Client{
			Key:          accountKey,
			DirectoryURL: directoryURL,
			HTTPClient:   httpClient,
			UserAgent:    acmeUserAgent,
			RetryBackoff: acmeRetryBackoff,
		},
	}
}

// acmeRetryBackoff stops x/crypto/acme from sleeping or repeatedly retrying
// long-window HTTP 429 rate-limit responses so the caller's scheduler can apply
// durable backoff instead.
func acmeRetryBackoff(n int, _ *http.Request, resp *http.Response) time.Duration {
	if n > 3 {
		return 0
	}
	if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		if d := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); d > 0 && d <= 5*time.Second && n <= 2 {
			return d
		}
		return 0
	}
	return time.Duration(n) * time.Second
}

// SetAccountURL primes the client's cached ACME account KID when loading an
// already-registered account from storage.
func (c *Client) SetAccountURL(accountURL string) {
	if u := strings.TrimSpace(accountURL); u != "" {
		c.raw.KID = acme.KeyID(u)
	}
}

// GenerateAccountKey creates a new ECDSA P-256 ACME account key and returns it
// along with its PKCS#8 PEM encoding.
func GenerateAccountKey() (crypto.Signer, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal ACME account key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return key, keyPEM, nil
}

// ParseAccountKey decodes a PKCS#8 or EC private key PEM into a crypto.Signer.
func ParseAccountKey(keyPEM []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(bytes.TrimSpace(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("decode ACME account key PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("ACME account key does not implement crypto.Signer")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("unsupported ACME account key encoding")
}

// EnsureAccount registers the ACME account (accepting the directory TOS) or
// fetches the existing registration if the account key is already registered.
func (c *Client) EnsureAccount(ctx context.Context) (string, error) {
	reg, err := c.raw.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		reg, err = c.raw.GetReg(ctx, "")
		if err != nil {
			return "", fmt.Errorf("fetch existing ACME account: %w", err)
		}
		c.SetAccountURL(reg.URI)
		return reg.URI, nil
	}
	if err != nil {
		return "", fmt.Errorf("register ACME account: %w", err)
	}
	c.SetAccountURL(reg.URI)
	return reg.URI, nil
}

// InspectRateLimit reports whether err represents a CA rate-limit response,
// returning any Retry-After delay and whether the limit is account-wide rather
// than scoped to a single certificate or hostname.
func InspectRateLimit(err error) (RateLimitInfo, bool) {
	var acmeErr *acme.Error
	if !errors.As(err, &acmeErr) {
		return RateLimitInfo{}, false
	}
	retryAfter, isRL := acme.RateLimit(acmeErr)
	if !isRL && acmeErr.StatusCode != http.StatusTooManyRequests &&
		acmeErr.ProblemType != "urn:ietf:params:acme:error:rateLimited" {
		return RateLimitInfo{}, false
	}
	if retryAfter <= 0 && acmeErr.Header != nil {
		retryAfter = parseRetryAfter(acmeErr.Header.Get("Retry-After"), time.Now())
	}
	return RateLimitInfo{
		RetryAfter: retryAfter,
		Global:     isGlobalRateLimit(acmeErr),
	}, true
}

func isGlobalRateLimit(err *acme.Error) bool {
	detail := strings.ToLower(err.Detail)
	for _, scoped := range []string{
		"failed authorizations",
		"failed validation",
		"exact set of identifiers",
		"already been issued",
		"certificates for",
	} {
		if strings.Contains(detail, scoped) {
			return false
		}
	}
	return true
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// ObtainCert runs an HTTP-01 ACME order covering one or more domains using
// presenter to answer each authorization on the validation node, then finalizes
// with the caller-supplied DER-encoded CSR and returns the PEM certificate chain.
// When replacesCertID is non-empty and the CA advertises RFC 9773 ARI, the new
// order includes the "replaces" field for renewal-limit exemptions.
func (c *Client) ObtainCert(ctx context.Context, domains []string, csrDER []byte, presenter ChallengePresenter, replacesCertID string) ([]byte, error) {
	if presenter == nil {
		return nil, fmt.Errorf("challenge presenter is required")
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}
	if len(domains) > MaxSANDomains {
		return nil, fmt.Errorf("certificate requests are limited to %d SAN domains (got %d)", MaxSANDomains, len(domains))
	}
	order, err := c.createOrder(ctx, domains, replacesCertID)
	if err != nil {
		return nil, fmt.Errorf("authorize ACME order for %s: %w", strings.Join(domains, ", "), err)
	}
	for i, authzURL := range order.AuthzURLs {
		if err := c.fulfillHTTP01(ctx, authzURL, presenter); err != nil {
			c.deactivateAuthorizations(ctx, order.AuthzURLs[i:])
			return nil, err
		}
	}
	order, err = c.raw.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("wait for ACME order readiness for %s: %w", strings.Join(domains, ", "), err)
	}
	derChain, _, err := c.raw.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, fmt.Errorf("finalize ACME order for %s: %w", strings.Join(domains, ", "), err)
	}
	if len(derChain) == 0 {
		return nil, fmt.Errorf("ACME server returned an empty certificate chain for %s", strings.Join(domains, ", "))
	}
	var buf bytes.Buffer
	for _, certDER := range derChain {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
			return nil, fmt.Errorf("encode certificate PEM: %w", err)
		}
	}
	return buf.Bytes(), nil
}

func (c *Client) createOrder(ctx context.Context, domains []string, replacesCertID string) (*acme.Order, error) {
	if replacesCertID != "" {
		order, err := c.authorizeOrderWithReplaces(ctx, domains, replacesCertID)
		if err == nil {
			return order, nil
		}
		if !shouldFallbackFromReplaces(err) {
			return nil, err
		}
	}
	return c.raw.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
}

func (c *Client) deactivateAuthorizations(ctx context.Context, authzURLs []string) {
	if len(authzURLs) == 0 {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	for _, u := range authzURLs {
		if strings.TrimSpace(u) == "" {
			continue
		}
		_ = c.raw.RevokeAuthorization(cleanCtx, u)
	}
}

func (c *Client) fulfillHTTP01(ctx context.Context, authzURL string, presenter ChallengePresenter) error {
	authz, err := c.raw.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("get ACME authorization: %w", err)
	}
	domain := strings.ToLower(strings.TrimSpace(authz.Identifier.Value))
	if authz.Status == acme.StatusValid {
		return nil
	}
	var ch *acme.Challenge
	for _, candidate := range authz.Challenges {
		if candidate.Type == "http-01" {
			ch = candidate
			break
		}
	}
	if ch == nil {
		return fmt.Errorf("ACME server offered no http-01 challenge for %s", domain)
	}
	keyAuth, err := c.raw.HTTP01ChallengeResponse(ch.Token)
	if err != nil {
		return fmt.Errorf("compute HTTP-01 key authorization: %w", err)
	}
	if err := presenter.Present(ctx, domain, ch.Token, keyAuth); err != nil {
		return fmt.Errorf("present HTTP-01 challenge for %s on validator: %w", domain, err)
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = presenter.Clean(cleanCtx, domain, ch.Token)
	}()
	if _, err := c.raw.Accept(ctx, ch); err != nil {
		return fmt.Errorf("accept HTTP-01 challenge for %s: %w", domain, err)
	}
	if _, err := c.raw.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("validate HTTP-01 challenge for %s: %w", domain, err)
	}
	return nil
}
