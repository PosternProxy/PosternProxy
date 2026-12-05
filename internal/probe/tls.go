// Package probe holds the pure TLS-readiness and upstream-health checks shared
// by the controller and the remote agent, so both sides classify status with
// one implementation rather than a lookalike copy.
package probe

import (
	"crypto/tls"
	"net"
	"strings"
	"time"
)

// TLS readiness states. A hostname mismatch is reported as "pending" for API
// compatibility; it does not establish that an ACME order is in progress.
const (
	TLSValid   = "valid"
	TLSPending = "pending"
	TLSFailed  = "failed"
)

// TLSResult is the outcome of probing one SNI against a TLS listener.
type TLSResult struct {
	Status    string
	Detail    string
	ExpiresAt *time.Time
}

// TLS completes a TLS handshake against addr with the given SNI and evaluates
// the presented leaf certificate. The chain is intentionally not verified
// (InsecureSkipVerify) so internal/self-signed certs the operator chose are
// still reported as serving; expiry and hostname are checked explicitly here.
func TLS(addr, serverName string, timeout time.Duration) TLSResult {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp", addr,
		&tls.Config{ServerName: serverName, InsecureSkipVerify: true}, // #nosec G402 -- probe-only TLS to a local Caddy listener; reads the served cert, sends no data; expiry and hostname are checked explicitly
	)
	if err != nil {
		return TLSResult{Status: TLSFailed, Detail: "TLS handshake unavailable; certificate issuance may still be pending. Check Caddy logs for the exact issuer error."}
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return TLSResult{Status: TLSFailed, Detail: "no certificate presented"}
	}

	leaf := certs[0]
	exp := leaf.NotAfter
	res := TLSResult{ExpiresAt: &exp}
	switch {
	case time.Now().Before(leaf.NotBefore):
		res.Status = TLSFailed
		res.Detail = "certificate is not valid yet"
	case time.Now().After(leaf.NotAfter):
		res.Status = TLSFailed
		res.Detail = "certificate expired"
	case leaf.VerifyHostname(serverName) != nil:
		res.Status = TLSPending
		res.Detail = "presented certificate does not match this domain"
	default:
		res.Status = TLSValid
	}
	return res
}

// HostTLS probes every domain of a host against addr and reduces the per-domain
// results to one host-level status: failed outranks pending outranks valid, and
// the earliest expiry across domains is reported. A wildcard domain is probed
// via a synthetic label under its base so SNI selects the wildcard certificate.
// Both the controller and the agent call this so a host is judged identically
// wherever it is served.
func HostTLS(addr string, domains []string, timeout time.Duration) (status, detail string, perDomain []TLSDomain, expiresAt *time.Time) {
	status = TLSValid
	for _, domain := range domains {
		name := domain
		if strings.HasPrefix(name, "*.") {
			name = "tls-check." + strings.TrimPrefix(name, "*.")
		}
		r := TLS(addr, name, timeout)
		perDomain = append(perDomain, TLSDomain{Domain: domain, Status: r.Status, Detail: r.Detail, ExpiresAt: r.ExpiresAt})
		if r.ExpiresAt != nil && (expiresAt == nil || r.ExpiresAt.Before(*expiresAt)) {
			expiresAt = r.ExpiresAt
		}
		if r.Status == TLSFailed || (r.Status == TLSPending && status == TLSValid) {
			status = r.Status
			detail = domain + ": " + r.Detail
		}
	}
	return status, detail, perDomain, expiresAt
}
