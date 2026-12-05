package probe

// Upstream health states. Caddy's /reverse_proxy/upstreams endpoint reports only
// observed request/failure counts, not reachability, so health cannot be claimed
// without a positive signal:
//   - "unhealthy": Caddy has recorded failures (passive health checks tripped).
//   - "healthy":   requests have been served with zero recorded failures.
//   - "unknown":   no traffic observed yet — no evidence either way.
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
