package caddy

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/posternproxy/posternproxy/internal/models"
)

// internalHTTPSAddr is the loopback address the HTTPS server listens on when a
// TLS-passthrough host has taken over :443 at Layer 4. caddy-l4 has no handler
// that serves the HTTP app in place, so the L4 fallthrough route proxies
// non-passthrough connections here (carrying PROXY protocol to preserve the
// client IP) where Caddy terminates TLS normally. Port 8443 is reserved for this
// bridge — the installer forbids it as a management port so the two cannot
// collide on a single host.
const internalHTTPSAddr = "127.0.0.1:8443"

// BuildFullConfig constructs the complete Caddy JSON configuration from all
// enabled entities. This is the DB → Caddy translation layer.
func BuildFullConfig(in *BuildInput) (*Config, error) {
	trusted, err := ValidateProxyRanges(in.TrustedProxies)
	if err != nil {
		return nil, err
	}
	httpRoutes := make([]*Route, 0)
	l4Servers := make(map[string]*L4Server)

	// Partition proxy hosts: passthrough (L4), HTTP-only (:80), or normal HTTPS
	passthroughHosts, httpOnlyHosts, normalHosts, err := partitionProxyHosts(in.ProxyHosts)
	if err != nil {
		return nil, err
	}

	// --- Normal proxy hosts ---
	// A host is served over HTTPS (:443) when it forces SSL (Caddy provisions a
	// cert via ACME) or when a certificate is explicitly assigned. A host that
	// does NOT force SSL is also served directly over plain HTTP (:80) so it
	// works immediately without any certificate. SSL-forced hosts are not put on
	// :80 directly — the :80 redirect catch-all sends them to HTTPS.
	normalHTTPS, http80Routes, err := buildNormalProxyRoutes(normalHosts, in)
	if err != nil {
		return nil, err
	}
	httpRoutes = append(httpRoutes, normalHTTPS...)

	// --- HTTP-only proxy hosts → plain :80 routes (no TLS, no redirect) ---
	httpOnly80, err := buildHTTPOnlyRoutes(httpOnlyHosts, in)
	if err != nil {
		return nil, err
	}
	http80Routes = append(http80Routes, httpOnly80...)

	// --- Redirection hosts ---
	// Same HTTP/HTTPS split as proxy hosts: served on :443 when SSL is forced or a
	// certificate is assigned, and directly on :80 when not forced so the redirect
	// works without a certificate. SSL-forced ones use the :80 redirect catch-all.
	redirHTTPS, redirHTTP80, err := buildRedirectionRoutes(in)
	if err != nil {
		return nil, err
	}
	httpRoutes = append(httpRoutes, redirHTTPS...)
	http80Routes = append(http80Routes, redirHTTP80...)

	// --- Dead hosts ---
	// A parked-domain response should answer over plain HTTP too, so serve dead
	// hosts on both the :443 and :80 servers.
	deadHTTPS, deadHTTP80, err := buildDeadHostRoutes(in)
	if err != nil {
		return nil, err
	}
	httpRoutes = append(httpRoutes, deadHTTPS...)
	http80Routes = append(http80Routes, deadHTTP80...)

	// --- Stream hosts (Layer 4) ---
	buildStreamL4Servers(in.StreamHosts, l4Servers)

	// --- TLS passthrough hosts → L4 server on :443 ---
	// When ANY passthrough host exists we take over port 443 at the L4 layer.
	// Non-passthrough traffic falls through to tls+http handlers which route
	// into the Caddy HTTP app without an explicit :443 listener on that app.
	hasTLSPassthrough := len(passthroughHosts) > 0
	if hasTLSPassthrough {
		server, err := buildPassthroughL4Server(passthroughHosts)
		if err != nil {
			return nil, err
		}
		l4Servers["tls_passthrough_443"] = server
	}

	// --- Build TLS app ---
	tlsApp, err := BuildTLSApp(in.Certificates, in.AgentCertDir)
	if err != nil {
		return nil, fmt.Errorf("build tls app: %w", err)
	}
	appendManagedCerts(tlsApp, in.ManagedCertificates)

	// --- Transient ACME HTTP-01 challenge routes (validator nodes only) ---
	challengeRoutes, err := buildACMEChallengeRoutes(in.ACMEChallenges)
	if err != nil {
		return nil, fmt.Errorf("build acme challenge routes: %w", err)
	}
	http80Routes = append(challengeRoutes, http80Routes...)

	// --- Assemble apps ---
	apps := make(map[string]json.RawMessage)

	// HTTP app listen strategy:
	// • No passthrough: HTTPS server explicitly listens on :443.
	// • Passthrough: L4 owns :443; HTTPS server receives connections from
	//   the L4 "http" handler and should NOT have an explicit :443 listener
	//   (the L4 internal bridge delivers connections to the HTTP app).
	httpsListen := []string{":443"}
	if hasTLSPassthrough {
		// L4 owns :443 and proxies non-passthrough traffic here over loopback.
		httpsListen = []string{internalHTTPSAddr}
	}

	// Build per-host custom error pages → server-level error routes.
	// All proxy hosts (passthrough and normal) are eligible.
	errorRoutes := BuildErrorRoutes(in.ProxyHosts, in.ControllerVersion, in.ErrorPages)
	var serverErrors *ServerErrors
	if len(errorRoutes) > 0 {
		serverErrors = &ServerErrors{Routes: errorRoutes}
	}

	httpApp := &HTTPApp{
		Servers: map[string]*HTTPServer{
			"https": {
				Listen:         httpsListen,
				Routes:         httpRoutes,
				Errors:         serverErrors,
				AutomaticHTTPS: buildAutoHTTPS(in, httpRoutes),
			},
			"http": {
				Listen: []string{":80"},
				Routes: buildHTTP80Routes(http80Routes),
				Errors: serverErrors,
			},
		},
	}

	for _, server := range httpApp.Servers {
		server.ReadHeaderTimeout = "10s"
		server.IdleTimeout = "2m"
		server.MaxHeaderBytes = 1 << 20
		if len(trusted) > 0 {
			header := in.ClientIPHeader
			if header == "" {
				header = "X-Forwarded-For"
			}
			server.TrustedProxies = &TrustedProxySource{Source: "static", Ranges: trusted}
			server.TrustedProxiesStrict = 1
			server.ClientIPHeaders = []string{header}
		}
	}

	if hasTLSPassthrough {
		// The L4 bridge hands non-passthrough connections to the loopback HTTPS
		// listener with a PROXY header; read it (only from loopback) to recover
		// the client IP, then terminate TLS. The tls wrapper must follow
		// proxy_protocol in the chain.
		httpApp.Servers["https"].ListenerWrappers = []ListenerWrapper{
			{Wrapper: "proxy_protocol", Allow: []string{"127.0.0.1/32"}},
			{Wrapper: "tls"},
		}
	}

	// HTTP/2 is a server-wide setting; restrict the HTTPS listener to HTTP/1.1
	// when disabled for this server. In passthrough mode the HTTPS server sits
	// behind a TCP-only L4 bridge, so HTTP/3 (QUIC/UDP) cannot reach it and would
	// otherwise advertise the private bridge port as its endpoint — offer h1/h2.
	switch {
	case in.HTTP2Disabled:
		httpApp.Servers["https"].Protocols = []string{"h1"}
	case hasTLSPassthrough:
		httpApp.Servers["https"].Protocols = []string{"h1", "h2"}
	}

	// Logging may map hosts on the HTTP servers, so it is built before they
	// are marshalled.
	logging, err := buildLogging(in, httpApp.Servers)
	if err != nil {
		return nil, err
	}

	httpRaw, err := json.Marshal(httpApp)
	if err != nil {
		return nil, fmt.Errorf("marshal http app: %w", err)
	}
	apps["http"] = httpRaw

	// TLS app
	tlsRaw, err := json.Marshal(tlsApp)
	if err != nil {
		return nil, fmt.Errorf("marshal tls app: %w", err)
	}
	apps["tls"] = tlsRaw

	// Layer4 app (stream hosts and/or TLS passthrough)
	if len(l4Servers) > 0 {
		l4App := &Layer4App{Servers: l4Servers}
		l4Raw, err := json.Marshal(l4App)
		if err != nil {
			return nil, fmt.Errorf("marshal layer4 app: %w", err)
		}
		apps["layer4"] = l4Raw
	}

	return &Config{
		Admin:   &AdminConfig{Listen: "127.0.0.1:2019"},
		Logging: logging,
		Apps:    apps,
	}, nil
}

// buildAutoHTTPS returns the :443 server's automatic HTTPS policy. Redirects stay
// off because the :80 server is ours (direct-serve + redirect catch-all) and
// Caddy's own would compete with it.
func buildAutoHTTPS(in *BuildInput, httpsRoutes []*Route) *AutoHTTPS {
	policy := &AutoHTTPS{DisableRedirects: true}
	if !in.DisableAutoHTTPSCerts {
		return policy
	}
	if len(in.HandoverDomains) == 0 {
		policy.DisableCertificates = true
		return policy
	}
	handover := make(map[string]bool, len(in.HandoverDomains))
	for _, domain := range in.HandoverDomains {
		handover[strings.ToLower(domain)] = true
	}
	skip := make(map[string]bool)
	for _, route := range httpsRoutes {
		for _, match := range route.Match {
			for _, host := range match.Host {
				if !handover[strings.ToLower(host)] {
					skip[host] = true
				}
			}
		}
	}
	policy.SkipCertificates = slices.Sorted(maps.Keys(skip))
	return policy
}

// buildStreamL4Servers adds the Layer-4 servers for every enabled stream host
// into l4Servers, keyed by listener.
func buildStreamL4Servers(hosts []models.StreamHost, l4Servers map[string]*L4Server) {
	for i := range hosts {
		h := hosts[i]
		if !h.Enabled {
			continue
		}
		for key, server := range BuildStreamServers(&h) {
			l4Servers[key] = server
		}
	}
}

// buildPassthroughL4Server builds the L4 server that owns :443 when TLS
// passthrough hosts exist: one SNI-matched raw-TCP route per passthrough host,
// then a fallthrough that proxies other SNI traffic to the loopback HTTPS app
// over PROXY protocol v2 (caddy-l4 has no "http" handler to terminate in place).
func buildPassthroughL4Server(passthroughHosts []models.ProxyHost) (*L4Server, error) {
	l4Routes := make([]*L4Route, 0, len(passthroughHosts)+1)
	for i := range passthroughHosts {
		r, err := BuildPassthroughL4Route(&passthroughHosts[i])
		if err != nil {
			return nil, fmt.Errorf("tls passthrough host %d: %w", passthroughHosts[i].ID, err)
		}
		l4Routes = append(l4Routes, r)
	}
	l4Routes = append(l4Routes, &L4Route{
		Handle: []L4Handler{{
			Handler:       "proxy",
			ProxyProtocol: "v2",
			Upstreams:     []L4Upstream{{Dial: []string{internalHTTPSAddr}}},
		}},
	})
	return &L4Server{
		Listen: []string{"0.0.0.0:443"},
		Routes: l4Routes,
	}, nil
}

// partitionProxyHosts splits enabled proxy hosts into TLS-passthrough (L4),
// HTTP-only (:80), and normal (HTTPS) groups, validating NTLM settings.
func partitionProxyHosts(hosts []models.ProxyHost) (passthrough, httpOnly, normal []models.ProxyHost, err error) {
	for _, h := range hosts {
		if !h.Enabled && !h.ServesHTTP() {
			continue
		}
		if err := validateHostNTLM(&h); err != nil {
			return nil, nil, nil, fmt.Errorf("proxy host %d: %w", h.ID, err)
		}
		if h.TLSPassthrough {
			passthrough = append(passthrough, h)
		} else if h.HTTPOnly {
			httpOnly = append(httpOnly, h)
		} else {
			normal = append(normal, h)
		}
	}
	return passthrough, httpOnly, normal, nil
}

// buildNormalProxyRoutes serves each host over HTTPS (:443) when it forces SSL
// or has a certificate, and directly over :80 when it does not force SSL so it
// works without a certificate; the shared @id is dropped from the :80 copy.
func buildNormalProxyRoutes(normalHosts []models.ProxyHost, in *BuildInput) ([]*Route, []*Route, error) {
	var https, http80 []*Route
	for i := range normalHosts {
		h := &normalHosts[i]
		var al *models.AccessList
		if h.AccessListID != nil {
			al = in.accessListByID(*h.AccessListID)
		}
		serveHTTPS := h.SSLForced || h.CertificateID != nil
		if serveHTTPS {
			route, err := buildProxyHostResponse(h, al, in)
			if err != nil {
				return nil, nil, fmt.Errorf("proxy host %d: %w", h.ID, err)
			}
			https = append(https, route)
		}
		if !h.SSLForced {
			route, err := buildProxyHostResponse(h, al, in)
			if err != nil {
				return nil, nil, fmt.Errorf("proxy host %d (http): %w", h.ID, err)
			}
			if serveHTTPS {
				route.ID = ""
			}
			http80 = append(http80, route)
		}
	}
	return https, http80, nil
}

func buildHTTPOnlyRoutes(httpOnlyHosts []models.ProxyHost, in *BuildInput) ([]*Route, error) {
	var http80 []*Route
	for i := range httpOnlyHosts {
		h := &httpOnlyHosts[i]
		var al *models.AccessList
		if h.AccessListID != nil {
			al = in.accessListByID(*h.AccessListID)
		}
		route, err := buildProxyHostResponse(h, al, in)
		if err != nil {
			return nil, fmt.Errorf("http-only proxy host %d: %w", h.ID, err)
		}
		http80 = append(http80, route)
	}
	return http80, nil
}

// buildRedirectionRoutes mirrors the proxy-host HTTP/HTTPS split for redirects.
func buildRedirectionRoutes(in *BuildInput) ([]*Route, []*Route, error) {
	var https, http80 []*Route
	for i := range in.RedirectionHosts {
		h := &in.RedirectionHosts[i]
		if !h.Enabled {
			continue
		}
		serveHTTPS := h.SSLForced || h.CertificateID != nil
		if serveHTTPS {
			route, err := BuildRedirectionHostRoute(h, in.optionalAccessList(h.AccessListID))
			if err != nil {
				return nil, nil, fmt.Errorf("redirection host %d: %w", h.ID, err)
			}
			https = append(https, route)
		}
		if !h.SSLForced {
			route, err := BuildRedirectionHostRoute(h, in.optionalAccessList(h.AccessListID))
			if err != nil {
				return nil, nil, fmt.Errorf("redirection host %d (http): %w", h.ID, err)
			}
			if serveHTTPS {
				route.ID = ""
			}
			http80 = append(http80, route)
		}
	}
	return https, http80, nil
}

// buildDeadHostRoutes serves parked-domain responses over both :443 and :80.
func buildDeadHostRoutes(in *BuildInput) ([]*Route, []*Route, error) {
	var https, http80 []*Route
	for i := range in.DeadHosts {
		host := in.DeadHosts[i]
		if strings.TrimSpace(host.CustomBody) == "" {
			if body := in.ErrorPages[fmt.Sprint(host.StatusCode)]; strings.TrimSpace(body) != "" {
				host.CustomBody = body
			}
		}
		h := &host
		if !h.Enabled {
			continue
		}
		if !h.HTTPOnly {
			route, err := BuildDeadHostRoute(h, in.ControllerVersion, in.optionalAccessList(h.AccessListID))
			if err != nil {
				return nil, nil, fmt.Errorf("dead host %d: %w", h.ID, err)
			}
			https = append(https, route)
		}
		httpRoute, err := BuildDeadHostRoute(h, in.ControllerVersion, in.optionalAccessList(h.AccessListID))
		if err != nil {
			return nil, nil, fmt.Errorf("dead host %d (http): %w", h.ID, err)
		}
		if !h.HTTPOnly {
			httpRoute.ID = ""
		}
		http80 = append(http80, httpRoute)
	}
	return https, http80, nil
}

// BuildInput holds all entities needed to generate the full Caddy config.
type BuildInput struct {
	ErrorPages     map[string]string
	TrustedProxies []string
	// ClientIPHeader is the header Caddy reads the real client IP from when
	// TrustedProxies is set. Empty means the default, X-Forwarded-For.
	ClientIPHeader      string
	ProxyHosts          []models.ProxyHost
	RedirectionHosts    []models.RedirectionHost
	StreamHosts         []models.StreamHost
	DeadHosts           []models.DeadHost
	Certificates        []*models.Certificate
	ManagedCertificates []*models.ManagedCertificate
	AccessLists         []models.AccessList
	// ACMEChallenges are transient HTTP-01 challenge responses served on :80
	// while this node acts as a validator for an in-flight order.
	ACMEChallenges []ACMEChallenge
	// DisableAutoHTTPSCerts is true for servers in remote TLS validation mode so
	// Caddy serves controller-delivered certificates and never runs local ACME.
	DisableAutoHTTPSCerts bool
	// HandoverDomains are hosts on a remote-validation server that Caddy keeps
	// serving with its own certificate until a managed one has been issued.
	HandoverDomains []string
	// AgentCertDir is set for remote servers. When non-empty, BuildTLSApp uses
	// predictable agent-side paths instead of the controller's local file paths.
	AgentCertDir string
	// CorazaDir is the ruleset directory on the server that will load this
	// config. Empty is valid when no host enables the WAF.
	CorazaDir string
	// WAFLogPath is the file that receives http.handlers.waf when a host
	// enables the WAF. Empty leaves logging unchanged.
	WAFLogPath string
	// SecurityLogPath is the file that receives access-list and rate-limit
	// refusals and self-managed certificate attempts. Empty leaves logging
	// unchanged.
	SecurityLogPath string
	// AccessLog is this server's access-log sink. Nil, or no enabled host with
	// access logging on, leaves the generated configuration unchanged.
	AccessLog *AccessLogSettings
	// HTTP2Disabled, when true, restricts the HTTPS server to HTTP/1.1. Inverted
	// (zero value = enabled) so callers that don't set it keep the Caddy default.
	HTTP2Disabled bool
	// ControllerVersion is rendered into generated operator-facing pages.
	ControllerVersion string
}

// buildHTTP80Routes returns the route list for the plain-HTTP (:80) server.
// HTTP-only proxy host routes come first (terminal, host-matched) so they are
// served directly without being redirected to HTTPS. The final catch-all route
// performs the 301 redirect for everything else.
func buildHTTP80Routes(httpOnlyRoutes []*Route) []*Route {
	redirectRoute := &Route{
		Handle: []Handler{{
			Handler:    "static_response",
			StatusCode: 301,
			StaticHeaders: map[string][]string{
				"Location": {"https://{http.request.host}{http.request.uri}"},
			},
		}},
	}
	routes := make([]*Route, 0, len(httpOnlyRoutes)+1)
	routes = append(routes, httpOnlyRoutes...)
	routes = append(routes, redirectRoute)
	return routes
}

func (b *BuildInput) accessListByID(id int64) *models.AccessList {
	for i := range b.AccessLists {
		if b.AccessLists[i].ID == id {
			return &b.AccessLists[i]
		}
	}
	return nil
}

func (b *BuildInput) optionalAccessList(id *int64) *models.AccessList {
	if id == nil {
		return nil
	}
	return b.accessListByID(*id)
}
