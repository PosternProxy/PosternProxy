// Package secevent defines security events shared by the controller and the
// agents. An agent sanitizes a record before sending it, and the controller
// sanitizes it again because the wire payload is not trusted.
package secevent

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	CategoryAccessList      = "access_list"
	CategoryRateLimit       = "rate_limit"
	CategoryWAF             = "waf"
	CategorySignIn          = "sign_in"
	CategoryAgentConnection = "agent_connection"
	CategoryCertificate     = "certificate"

	OutcomeDenied       = "denied"
	OutcomeFailed       = "failed"
	OutcomeSucceeded    = "succeeded"
	OutcomeConnected    = "connected"
	OutcomeDisconnected = "disconnected"
	OutcomeLogged       = "logged"

	// BatchLimit is the most events one read or one agent report carries.
	BatchLimit = 100

	MaxPathLength   = 512
	MaxReasonLength = 200
	MaxDetailLength = 500

	// RedactedSegment replaces a path segment that looks like a secret.
	RedactedSegment          = "[redacted]"
	CertificateFailureReason = "Certificate attempt failed"

	// MaxClockSkew is how far ahead of the controller's clock an event may
	// be dated; a later one is refused so it cannot outlive retention.
	MaxClockSkew = 5 * time.Minute
	// MaxCount bounds an event's repeat count.
	MaxCount = 100_000
)

// Event is one security-relevant record. It never carries a query string,
// header, body or credential. Domain, Path, ClientIP, Reason and Detail are
// empty when the category has no such field.
type Event struct {
	ObservedAt time.Time `json:"observed_at"`
	Category   string    `json:"category"`
	Outcome    string    `json:"outcome"`
	Domain     string    `json:"domain,omitempty"`
	Path       string    `json:"path,omitempty"`
	ClientIP   string    `json:"client_ip,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Count      int       `json:"count,omitempty"`
}

var (
	categories = map[string]bool{
		CategoryAccessList: true, CategoryRateLimit: true, CategoryWAF: true,
		CategorySignIn: true, CategoryAgentConnection: true, CategoryCertificate: true,
	}
	outcomes = map[string]bool{
		OutcomeDenied: true, OutcomeFailed: true, OutcomeSucceeded: true,
		OutcomeConnected: true, OutcomeDisconnected: true, OutcomeLogged: true,
	}
	hexSecret   = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	jwtSecret   = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	tokenSecret = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
)

// ValidCategory reports whether category is a known event category.
func ValidCategory(category string) bool { return categories[category] }

// NodeCategory reports whether a server's own Caddy can produce category.
// Sign-in and agent-connection events come only from the controller.
func NodeCategory(category string) bool {
	switch category {
	case CategoryAccessList, CategoryRateLimit, CategoryWAF, CategoryCertificate:
		return true
	default:
		return false
	}
}

// ValidOutcome reports whether outcome is a known event outcome.
func ValidOutcome(outcome string) bool { return outcomes[outcome] }

// Sanitize returns the event in its stored form and whether it may be stored
// at all. A record that cannot be made safe is rejected whole rather than
// trimmed, so a forged field never reaches the controller's table.
func Sanitize(e Event) (Event, bool) {
	if !categories[e.Category] || !outcomes[e.Outcome] || e.ObservedAt.IsZero() || e.Count < 0 || e.Count > MaxCount || e.ObservedAt.After(time.Now().Add(MaxClockSkew)) {
		return Event{}, false
	}
	e.ObservedAt = e.ObservedAt.UTC()
	if e.Count == 0 {
		e.Count = 1
	}
	if e.Domain != "" && !ValidDomain(e.Domain) {
		return Event{}, false
	}
	path, ok := sanitizePath(e.Path)
	if !ok {
		return Event{}, false
	}
	e.Path = path
	if e.ClientIP != "" {
		addr, err := netip.ParseAddr(e.ClientIP)
		if err != nil || addr.Zone() != "" {
			return Event{}, false
		}
		e.ClientIP = addr.Unmap().String()
	}
	if !validText(e.Reason, MaxReasonLength) || !validText(e.Detail, MaxDetailLength) {
		return Event{}, false
	}
	if e.Category == CategoryCertificate {
		e.Reason, e.Detail = "", ""
		if e.Outcome == OutcomeFailed {
			e.Reason = CertificateFailureReason
		}
	}
	return e, true
}

func sanitizePath(path string) (string, bool) {
	if path == "" {
		return "", true
	}
	if len(path) > MaxPathLength || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\\\r\n") {
		return "", false
	}
	return RedactPath(path), true
}

// RedactPath replaces every secret-looking segment of path with
// RedactedSegment. The access-log reader shares it with events.
func RedactPath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if secretLooking(segment) {
			segments[i] = RedactedSegment
		}
	}
	return strings.Join(segments, "/")
}

// secretLooking matches long hex strings, JWTs and long mixed tokens. A long
// token must mix letters and digits, so word slugs and numbers are kept.
func secretLooking(segment string) bool {
	if hexSecret.MatchString(segment) || jwtSecret.MatchString(segment) {
		return true
	}
	if !tokenSecret.MatchString(segment) || strings.Count(segment, "-") > 1 {
		return false
	}
	return strings.ContainsAny(segment, "0123456789") &&
		strings.ContainsAny(strings.ToLower(segment), "abcdefghijklmnopqrstuvwxyz")
}

// ValidDomain reports whether domain is a lower-case DNS name with valid labels.
func ValidDomain(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func validText(text string, limit int) bool {
	if len(text) > limit {
		return false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
