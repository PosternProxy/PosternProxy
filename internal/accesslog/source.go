package accesslog

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
)

// MaxOutstanding is the most access-log requests one server has in flight.
// Further requests are refused with ErrBusy rather than queued, so log
// viewing never crowds configuration out of an agent's channel (AC 17).
const MaxOutstanding = 2

var (
	// ErrServerOffline: the server's agent is not connected. Returned at once.
	ErrServerOffline = errors.New("server offline")
	// ErrBusy: MaxOutstanding requests for this server are already in flight.
	ErrBusy = errors.New("access-log requests for this server are busy")
	// ErrAgentTooOld: the connected agent does not answer access-log requests.
	ErrAgentTooOld = errors.New("update this server's agent to view access logs")
	// ErrUnavailable: the server did not answer in time or could not read its log.
	ErrUnavailable = errors.New("access log unavailable")
)

// Request is one page request, as the controller sends it to any server.
// Hosts may hold exact names and one-label wildcards ("*.example.com").
type Request struct {
	Hosts      []string `json:"hosts,omitempty"`
	Before     Cursor   `json:"before,omitempty"`
	After      Cursor   `json:"after,omitempty"`
	Limit      int      `json:"limit,omitempty"`
	MaxAgeDays int      `json:"max_age_days,omitempty"`
}

// Answer reads one page for req from the log at path. The controller's own
// server and every agent answer with it, so their pages are built the same
// way.
func Answer(path string, req Request, now time.Time) (Page, error) {
	q := Query{Hosts: req.Hosts, Before: req.Before, After: req.After, Limit: req.Limit, Now: now}
	if req.MaxAgeDays > 0 {
		q.MaxAge = time.Duration(req.MaxAgeDays) * 24 * time.Hour
	}
	return Read(path, q)
}

// HostMatches reports whether host is pattern, or is one label under a
// "*." wildcard pattern.
func HostMatches(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		label, parent, found := strings.Cut(host, ".")
		return found && label != "" && parent == rest
	}
	return pattern == host
}

// hostPattern normalizes a requested host: a lower-case name without port,
// or a "*." wildcard over one.
func hostPattern(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if rest, ok := strings.CutPrefix(h, "*."); ok {
		if secevent.ValidDomain(rest) {
			return h
		}
		return ""
	}
	return normalizeHost(h)
}

// ValidRow re-validates a row received over the wire; the agent's payload is
// not trusted. Reading a line applies the same rules.
func ValidRow(r Row) (Row, bool) {
	host := normalizeHost(r.Host)
	// A row's path never carries a query or fragment; one that does was not
	// built by this package and is refused rather than cleaned.
	path, ok := cleanPath(r.Path)
	ok = ok && !strings.ContainsAny(r.Path, "?#")
	addr, err := netip.ParseAddr(strings.TrimSpace(r.ClientIP))
	if host == "" || !ok || err != nil || !validMethod(r.Method) || r.Time.IsZero() ||
		r.Status < 100 || r.Status > 599 || r.Bytes < 0 ||
		r.DurationMS < 0 || math.IsNaN(r.DurationMS) || math.IsInf(r.DurationMS, 0) {
		return Row{}, false
	}
	reason := ""
	if r.Status == 403 && r.Reason == "Upstream" {
		reason = r.Reason
	}
	return Row{
		Time: r.Time.UTC(), Host: host, Method: r.Method, Path: path, Status: r.Status,
		DurationMS: r.DurationMS, Bytes: r.Bytes, ClientIP: addr.Unmap().String(), Reason: reason,
	}, true
}

// SafeCursor reports whether c can be handed on to a browser: the
// controller does not interpret an edge's cursors (the edge checks them when
// they come back), but it bounds their length and characters.
func SafeCursor(c Cursor) bool {
	if len(c) > maxCursorLen {
		return false
	}
	for i := 0; i < len(c); i++ {
		b := c[i]
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '.' && b != '-' && b != '_' {
			return false
		}
	}
	return true
}
