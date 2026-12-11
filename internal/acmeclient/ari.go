package acmeclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// ErrARIUnsupported is returned when the ACME directory does not advertise an
// RFC 9773 renewalInfo endpoint.
var ErrARIUnsupported = errors.New("ACME directory does not advertise renewalInfo")

const (
	errTypeAlreadyReplaced = "urn:ietf:params:acme:error:alreadyReplaced"
	errTypeBadNonce        = "urn:ietf:params:acme:error:badNonce"
	errTypeMalformed       = "urn:ietf:params:acme:error:malformed"
	defaultARIRetryAfter   = 6 * time.Hour
)

// RenewalInfo carries the suggested renewal window returned by an ACME CA's
// RFC 9773 renewalInfo endpoint.
type RenewalInfo struct {
	WindowStart    time.Time
	WindowEnd      time.Time
	ExplanationURL string
	RetryAfter     time.Duration
}

// SelectRenewalTime picks a uniformly distributed timestamp inside the CA's
// suggested renewal window (RFC 9773 Section 4.2). If the window has already
// ended or is degenerate, it returns WindowStart so renewal runs immediately.
func (r *RenewalInfo) SelectRenewalTime(now time.Time) time.Time {
	if r == nil {
		return now
	}
	if !r.WindowEnd.After(r.WindowStart) || !r.WindowEnd.After(now) {
		return r.WindowStart.UTC()
	}
	span := r.WindowEnd.Sub(r.WindowStart)
	n, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return r.WindowStart.Add(span / 2).UTC()
	}
	return r.WindowStart.Add(time.Duration(n.Int64())).UTC()
}

// CertID computes the RFC 9773 Section 4.1 ARI certificate identifier
// ("base64url(AKI).base64url(DER serial value)") for leaf.
func CertID(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", fmt.Errorf("leaf certificate is required")
	}
	if len(leaf.AuthorityKeyId) == 0 {
		return "", fmt.Errorf("certificate has no Authority Key Identifier")
	}
	if leaf.SerialNumber == nil {
		return "", fmt.Errorf("certificate has no serial number")
	}
	derSerial, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("marshal certificate serial: %w", err)
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(derSerial, &raw); err != nil {
		return "", fmt.Errorf("decode DER serial value: %w", err)
	}
	aki := base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId)
	serial := base64.RawURLEncoding.EncodeToString(raw.Bytes)
	return aki + "." + serial, nil
}

func (c *Client) httpDo(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", acmeUserAgent)
	hc := c.httpClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return hc.Do(req)
}

func (c *Client) discoverExtended(ctx context.Context) (ariURL, newOrderURL, newNonceURL string, err error) {
	c.dirMu.Lock()
	if c.dirLoaded {
		ariURL, newOrderURL, newNonceURL = c.ariURL, c.newOrderURL, c.newNonceURL
		c.dirMu.Unlock()
		return ariURL, newOrderURL, newNonceURL, nil
	}
	c.dirMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return "", "", "", err
	}
	resp, err := c.httpDo(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", "", decodeACMEError(resp)
	}
	var dir struct {
		RenewalInfo string `json:"renewalInfo"`
		NewOrder    string `json:"newOrder"`
		NewNonce    string `json:"newNonce"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&dir); err != nil {
		return "", "", "", fmt.Errorf("decode ACME directory: %w", err)
	}

	c.dirMu.Lock()
	c.dirLoaded = true
	c.ariURL = strings.TrimSpace(dir.RenewalInfo)
	c.newOrderURL = strings.TrimSpace(dir.NewOrder)
	c.newNonceURL = strings.TrimSpace(dir.NewNonce)
	ariURL, newOrderURL, newNonceURL = c.ariURL, c.newOrderURL, c.newNonceURL
	c.dirMu.Unlock()
	return ariURL, newOrderURL, newNonceURL, nil
}

// GetRenewalInfo queries the CA's RFC 9773 renewalInfo endpoint for certID.
func (c *Client) GetRenewalInfo(ctx context.Context, certID string) (*RenewalInfo, error) {
	if strings.TrimSpace(certID) == "" {
		return nil, fmt.Errorf("ARI certificate identifier is empty")
	}
	ariURL, _, _, err := c.discoverExtended(ctx)
	if err != nil {
		return nil, err
	}
	if ariURL == "" {
		return nil, ErrARIUnsupported
	}
	endpoint := strings.TrimRight(ariURL, "/") + "/" + certID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpDo(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeACMEError(resp)
	}
	var wire struct {
		SuggestedWindow struct {
			Start string `json:"start"`
			End   string `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&wire); err != nil {
		return nil, fmt.Errorf("decode ARI response: %w", err)
	}
	start, err := time.Parse(time.RFC3339, wire.SuggestedWindow.Start)
	if err != nil {
		return nil, fmt.Errorf("parse ARI window start: %w", err)
	}
	end, err := time.Parse(time.RFC3339, wire.SuggestedWindow.End)
	if err != nil {
		return nil, fmt.Errorf("parse ARI window end: %w", err)
	}
	retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	if retryAfter <= 0 {
		retryAfter = defaultARIRetryAfter
	}
	return &RenewalInfo{
		WindowStart:    start.UTC(),
		WindowEnd:      end.UTC(),
		ExplanationURL: strings.TrimSpace(wire.ExplanationURL),
		RetryAfter:     retryAfter,
	}, nil
}

func shouldFallbackFromReplaces(err error) bool {
	if errors.Is(err, ErrARIUnsupported) {
		return true
	}
	var acmeErr *acme.Error
	if !errors.As(err, &acmeErr) {
		return false
	}
	switch acmeErr.ProblemType {
	case errTypeAlreadyReplaced, errTypeMalformed:
		return true
	}
	return acmeErr.StatusCode == http.StatusBadRequest
}

func (c *Client) authorizeOrderWithReplaces(ctx context.Context, domains []string, replacesCertID string) (*acme.Order, error) {
	ariURL, newOrderURL, newNonceURL, err := c.discoverExtended(ctx)
	if err != nil {
		return nil, err
	}
	if ariURL == "" || newOrderURL == "" || newNonceURL == "" {
		return nil, ErrARIUnsupported
	}
	ecKey, ok := c.accountKey.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() || c.raw.KID == "" {
		return nil, ErrARIUnsupported
	}

	nonce, err := c.fetchNonce(ctx, newNonceURL)
	if err != nil {
		return nil, err
	}
	orderBody := struct {
		Identifiers []acme.AuthzID `json:"identifiers"`
		Replaces    string         `json:"replaces"`
	}{
		Identifiers: acme.DomainIDs(domains...),
		Replaces:    replacesCertID,
	}

	for attempt := 0; attempt < 2; attempt++ {
		jwsBytes, err := signES256JWS(ecKey, string(c.raw.KID), nonce, newOrderURL, orderBody)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, newOrderURL, bytes.NewReader(jwsBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.httpDo(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
			order, parseErr := decodeOrderResponse(resp)
			resp.Body.Close()
			return order, parseErr
		}
		nextNonce := resp.Header.Get("Replay-Nonce")
		acmeErr := decodeACMEError(resp)
		resp.Body.Close()
		var ae *acme.Error
		if attempt == 0 && errors.As(acmeErr, &ae) && ae.ProblemType == errTypeBadNonce && nextNonce != "" {
			nonce = nextNonce
			continue
		}
		return nil, acmeErr
	}
	return nil, ErrARIUnsupported
}

func (c *Client) fetchNonce(ctx context.Context, newNonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, newNonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpDo(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if nonce == "" {
		return "", fmt.Errorf("ACME newNonce returned empty Replay-Nonce")
	}
	return nonce, nil
}

func signES256JWS(key *ecdsa.PrivateKey, kid, nonce, url string, payload any) ([]byte, error) {
	protJSON, err := json.Marshal(struct {
		Alg   string `json:"alg"`
		KID   string `json:"kid"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
	}{Alg: "ES256", KID: kid, Nonce: nonce, URL: url})
	if err != nil {
		return nil, err
	}
	payJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
	payB64 := base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(protB64 + "." + payB64))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Protected: protB64,
		Payload:   payB64,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
}

func decodeOrderResponse(resp *http.Response) (*acme.Order, error) {
	var wire struct {
		Status         string         `json:"status"`
		Expires        time.Time      `json:"expires"`
		Identifiers    []acme.AuthzID `json:"identifiers"`
		Authorizations []string       `json:"authorizations"`
		Finalize       string         `json:"finalize"`
		Certificate    string         `json:"certificate"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&wire); err != nil {
		return nil, fmt.Errorf("decode ACME order: %w", err)
	}
	return &acme.Order{
		URI:         resp.Header.Get("Location"),
		Status:      wire.Status,
		Expires:     wire.Expires,
		Identifiers: wire.Identifiers,
		AuthzURLs:   wire.Authorizations,
		FinalizeURL: wire.Finalize,
		CertURL:     wire.Certificate,
	}, nil
}

func decodeACMEError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var prob struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(body, &prob)
	detail := prob.Detail
	if detail == "" {
		detail = strings.TrimSpace(string(body))
	}
	return &acme.Error{
		StatusCode:  resp.StatusCode,
		ProblemType: prob.Type,
		Detail:      detail,
		Header:      resp.Header.Clone(),
	}
}
