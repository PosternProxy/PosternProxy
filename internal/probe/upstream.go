package probe

import (
	"net"
	"strings"
	"time"
)

const defaultUpstreamDialTimeout = 2 * time.Second

// Upstream health states. Caddy's /reverse_proxy/upstreams endpoint reports only
// observed request/failure counts, not reachability, so health cannot be claimed
// without a positive signal:
//   - "unhealthy": Caddy has recorded failures (passive health checks tripped) or
//     the upstream fails a reachability dial.
//   - "healthy":   requests have been served with zero recorded failures, or the
//     upstream accepts a TCP/Unix dial.
//   - "unknown":   no traffic observed and no address available to probe.
const (
	UpstreamHealthy   = "healthy"
	UpstreamUnhealthy = "unhealthy"
	UpstreamUnknown   = "unknown"
)

// Upstream maps Caddy's observed counters to a health state. Zero fails alone is
// not evidence of health — it only means nothing has failed, which is equally
// true of an upstream that has never been contacted. Reporting "unknown" rather
// than "healthy" for an idle upstream keeps a dead backend from showing green.
func Upstream(numRequests, fails int) string {
	switch {
	case fails > 0:
		return UpstreamUnhealthy
	case numRequests > 0:
		return UpstreamHealthy
	default:
		return UpstreamUnknown
	}
}

// CheckUpstream determines an upstream's health using Caddy's observed counters
// and falling back to a bounded reachability dial when Caddy reports the
// upstream as idle (0 in-flight requests, 0 passive failures).
func CheckUpstream(address string, numRequests, fails int) string {
	return CheckUpstreamWithTimeout(address, numRequests, fails, defaultUpstreamDialTimeout)
}

// CheckUpstreamWithTimeout is CheckUpstream with an explicit dial timeout.
func CheckUpstreamWithTimeout(address string, numRequests, fails int, timeout time.Duration) string {
	if status := Upstream(numRequests, fails); status != UpstreamUnknown {
		return status
	}
	if address == "" {
		return UpstreamUnknown
	}
	network, target := "tcp", address
	if strings.HasPrefix(address, "unix/") {
		network = "unix"
		target = strings.TrimPrefix(address, "unix/")
	}
	conn, err := net.DialTimeout(network, target, timeout)
	if err != nil {
		return UpstreamUnhealthy
	}
	_ = conn.Close()
	return UpstreamHealthy
}
