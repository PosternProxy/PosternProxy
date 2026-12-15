package caddy

import (
	"encoding/json"
	"maps"
)

// Config is the top-level Caddy JSON config structure.
type Config struct {
	Admin   *AdminConfig               `json:"admin,omitempty"`
	Logging *Logging                   `json:"logging,omitempty"`
	Apps    map[string]json.RawMessage `json:"apps,omitempty"`
}

type AdminConfig struct {
	Listen string `json:"listen"`
}

// HTTPApp is apps.http
type HTTPApp struct {
	Servers map[string]*HTTPServer `json:"servers"`
}

// HTTPServer is a single HTTP server.
type HTTPServer struct {
	TrustedProxies       *TrustedProxySource `json:"trusted_proxies,omitempty"`
	TrustedProxiesStrict int                 `json:"trusted_proxies_strict,omitempty"`
	ClientIPHeaders      []string            `json:"client_ip_headers,omitempty"`
	ReadHeaderTimeout    string              `json:"read_header_timeout,omitempty"`
	IdleTimeout          string              `json:"idle_timeout,omitempty"`
	MaxHeaderBytes       int                 `json:"max_header_bytes,omitempty"`
	Listen               []string            `json:"listen"`
	ListenerWrappers     []ListenerWrapper   `json:"listener_wrappers,omitempty"`
	Routes               []*Route            `json:"routes,omitempty"`
	Errors               *ServerErrors       `json:"errors,omitempty"`
	AutomaticHTTPS       *AutoHTTPS          `json:"automatic_https,omitempty"`
	// Protocols restricts the protocols the server offers, e.g. ["h1"] to disable
	// HTTP/2 and HTTP/3. Omitted = Caddy default (h1, h2, h3).
	Protocols []string `json:"protocols,omitempty"`
	// Logs maps hosts that opted in to the access logger; nil when none did.
	Logs *ServerLogs `json:"logs,omitempty"`
}

type TrustedProxySource struct {
	Source string   `json:"source"`
	Ranges []string `json:"ranges"`
}

// ServerErrors holds custom error-handling routes for an HTTP server.
// These routes are matched after normal routing fails or when a handler
// returns an error (e.g. 502 from reverse_proxy, or 404 from no route match).
type ServerErrors struct {
	Routes []*Route `json:"routes,omitempty"`
}

type AutoHTTPS struct {
	Disable bool `json:"disable,omitempty"`
	// DisableRedirects stops Caddy from auto-injecting HTTP→HTTPS redirect routes.
	// We build the :80 server ourselves (direct-serve routes for non-SSL-forced
	// hosts, plus an explicit redirect catch-all), so Caddy's automatic redirects
	// would shadow the direct routes and force HTTPS on hosts that opted out.
	DisableRedirects bool `json:"disable_redirects,omitempty"`
	// DisableCertificates stops Caddy from obtaining or renewing certificates via
	// ACME locally. Used when a server is in remote validation mode so the
	// serving node only presents certificates delivered by the controller.
	DisableCertificates bool `json:"disable_certificates,omitempty"`
	// SkipCertificates names hosts Caddy must not manage certificates for while
	// it keeps managing the rest.
	SkipCertificates []string `json:"skip_certificates,omitempty"`
}

// Route is a single route entry.
type Route struct {
	ID       string    `json:"@id,omitempty"`
	Match    []Matcher `json:"match,omitempty"`
	Handle   []Handler `json:"handle"`
	Terminal bool      `json:"terminal,omitempty"`

	// Extra holds a user-supplied "advanced config" JSON object whose keys are
	// shallow-merged over the generated route at marshal time (see MarshalJSON).
	// It is never emitted as its own field.
	Extra json.RawMessage `json:"-"`
}

// MarshalJSON renders the route and shallow-merges any Extra (advanced config)
// keys over it, letting operators override or add route-level fields. Invalid
// Extra JSON is ignored rather than failing the whole config push.
func (r Route) MarshalJSON() ([]byte, error) {
	type alias Route // no MarshalJSON; Extra is tagged "-" so it is skipped here
	raw, err := json.Marshal(alias(r))
	if err != nil {
		return nil, err
	}
	if len(r.Extra) == 0 {
		return raw, nil
	}
	var base map[string]json.RawMessage
	if err := json.Unmarshal(raw, &base); err != nil {
		return nil, err
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal(r.Extra, &extra); err != nil {
		return raw, nil
	}
	maps.Copy(base, extra)
	return json.Marshal(base)
}

// Matcher conditions. Fields in a single Matcher are AND'd together;
// multiple Matcher objects in a match array are OR'd.
type Matcher struct {
	Host     []string         `json:"host,omitempty"`
	Path     []string         `json:"path,omitempty"`
	Not      []Matcher        `json:"not,omitempty"`
	RemoteIP *RemoteIPMatcher `json:"remote_ip,omitempty"`
	ClientIP *RemoteIPMatcher `json:"client_ip,omitempty"`
	// Expression is a CEL matcher (http.matchers.expression). In errors.routes it
	// matches the error status code, e.g. "{http.error.status_code} == 502".
	// Caddy has no "error" matcher module, so error pages must match this way.
	Expression string `json:"expression,omitempty"`
}

type RemoteIPMatcher struct {
	Ranges []string `json:"ranges"`
}

// Handler wraps all handler types. Only one field should be set.
type Handler struct {
	// Common
	Handler string `json:"handler"`

	// log_append
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`

	// subroute
	Routes []*Route `json:"routes,omitempty"`

	// reverse_proxy
	Upstreams    []*Upstream   `json:"upstreams,omitempty"`
	Transport    *Transport    `json:"transport,omitempty"`
	Headers      *HeaderOps    `json:"headers,omitempty"`
	HealthChecks *HealthChecks `json:"health_checks,omitempty"`

	// headers (standalone handler — distinct from reverse_proxy's nested "headers" key)
	// These fields appear at the top level of the handler object when handler == "headers".
	Request  *HeaderMutation         `json:"request,omitempty"`
	Response *ResponseHeaderMutation `json:"response,omitempty"`

	// reverse_proxy load balancing
	LoadBalancing *LoadBalancing `json:"load_balancing,omitempty"`

	// error: Error is the message Caddy logs and exposes as
	// {http.error.message}; StatusCode is the response status.
	Error string `json:"error,omitempty"`

	// rate_limit (github.com/mholt/caddy-ratelimit)
	RateLimits map[string]*RateLimitZone `json:"rate_limits,omitempty"`

	// waf (github.com/corazawaf/coraza-caddy/v2, http.handlers.waf).
	// directives is SecLang. The module's include field is deprecated.
	Directives string `json:"directives,omitempty"`
	// TxIDReqHeader names a request header whose value becomes the Coraza
	// transaction id when it passes the module's id check.
	TxIDReqHeader string `json:"tx_id_req_header,omitempty"`

	// static_response
	// Caddy's static_response module names this field "headers" (an http.Header).
	// That JSON key is already taken by reverse_proxy's Headers (*HeaderOps)
	// above, and two Go fields cannot share a tag (the encoder would drop both).
	// The two handlers are mutually exclusive, so StaticHeaders is excluded from
	// default marshaling ("-") and emitted as "headers" by Handler.MarshalJSON.
	StatusCode    int                 `json:"status_code,omitempty"`
	StaticHeaders map[string][]string `json:"-"`
	Body          string              `json:"body,omitempty"`

	// authentication
	Providers map[string]*AuthProvider `json:"providers,omitempty"`

	// file_server
	Root string `json:"root,omitempty"`
}

// MarshalJSON renders the handler, mapping StaticHeaders onto the "headers" key
// that Caddy's static_response module expects. StaticHeaders shares that key
// with the reverse_proxy Headers field, but the two are never set on the same
// handler, so we inject StaticHeaders only when it is present.
func (h Handler) MarshalJSON() ([]byte, error) {
	type alias Handler // avoids recursion; StaticHeaders is tagged "-" so it is skipped here
	raw, err := json.Marshal(alias(h))
	if err != nil {
		return nil, err
	}
	if h.StaticHeaders == nil {
		return raw, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	hdrs, err := json.Marshal(h.StaticHeaders)
	if err != nil {
		return nil, err
	}
	obj["headers"] = hdrs
	return json.Marshal(obj)
}

// RateLimitZone configures a caddy-ratelimit zone.
// Zone name is the map key in Handler.RateLimits.
type RateLimitZone struct {
	Key       string `json:"key"`        // e.g. "{http.request.remote.host}"
	Window    string `json:"window"`     // Go duration: "1m", "30s"
	MaxEvents int    `json:"max_events"` // max requests per window
}

type Upstream struct {
	Dial string `json:"dial"`
}

// LoadBalancing configures how Caddy distributes requests across upstreams.
type LoadBalancing struct {
	SelectionPolicy *SelectionPolicy `json:"selection_policy,omitempty"`
	// Retries is the number of times to try another upstream on failure.
	// Defaults to the number of upstreams minus one when not set.
	Retries int `json:"retries,omitempty"`
}

// SelectionPolicy names the Caddy upstream-selection module.
// Simple policies (no extra fields): random, round_robin, least_conn,
// ip_hash, uri_hash, first.
type SelectionPolicy struct {
	Policy string `json:"policy"`
}

type Transport struct {
	Protocol string      `json:"protocol"`
	TLS      *TLSOptions `json:"tls,omitempty"`
}

type TLSOptions struct {
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	HandshakeTimeout   string `json:"handshake_timeout,omitempty"`
}

// HealthChecks configures active and/or passive health checking for a reverse_proxy handler.
type HealthChecks struct {
	Active  *ActiveHealthCheck  `json:"active,omitempty"`
	Passive *PassiveHealthCheck `json:"passive,omitempty"`
}

// ActiveHealthCheck polls upstreams on an interval.
type ActiveHealthCheck struct {
	URI          string `json:"uri,omitempty"`           // path to poll, e.g. "/health"
	Interval     string `json:"interval,omitempty"`      // Go duration, e.g. "30s"
	Timeout      string `json:"timeout,omitempty"`       // Go duration, e.g. "5s"
	ExpectStatus int    `json:"expect_status,omitempty"` // HTTP status to consider healthy, e.g. 200
}

// PassiveHealthCheck marks upstreams unhealthy based on observed responses.
type PassiveHealthCheck struct {
	FailDuration     string `json:"fail_duration,omitempty"`     // how long to mark unhealthy, e.g. "30s"
	MaxFails         int    `json:"max_fails,omitempty"`         // fails before marking down
	UnhealthyStatus  []int  `json:"unhealthy_status,omitempty"`  // status codes considered failures
	UnhealthyLatency string `json:"unhealthy_latency,omitempty"` // latency threshold, e.g. "500ms"
}

type HeaderOps struct {
	Request  *HeaderMutation `json:"request,omitempty"`
	Response *HeaderMutation `json:"response,omitempty"`
}

type HeaderMutation struct {
	Set    map[string][]string `json:"set,omitempty"`
	Add    map[string][]string `json:"add,omitempty"`
	Delete []string            `json:"delete,omitempty"`
}

// ResponseHeaderMutation is like HeaderMutation but includes the Deferred flag.
// When Deferred is true Caddy applies the mutations at response-write time,
// which is required for a standalone "headers" handler placed before a subroute.
type ResponseHeaderMutation struct {
	Set      map[string][]string `json:"set,omitempty"`
	Add      map[string][]string `json:"add,omitempty"`
	Delete   []string            `json:"delete,omitempty"`
	Deferred bool                `json:"deferred,omitempty"`
}

type AuthProvider struct {
	Accounts []BasicAuthAccount `json:"accounts,omitempty"`
}

type BasicAuthAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// TLSApp is apps.tls
type TLSApp struct {
	Certificates *TLSCertificates `json:"certificates,omitempty"`
}

type TLSCertificates struct {
	LoadFiles []CertFileLoader `json:"load_files,omitempty"`
}

type CertFileLoader struct {
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
	Tags        []string `json:"tags,omitempty"`
}

// Layer4App is apps.layer4
type Layer4App struct {
	Servers map[string]*L4Server `json:"servers"`
}

type L4Server struct {
	Listen []string   `json:"listen"`
	Routes []*L4Route `json:"routes,omitempty"`
}

type L4Route struct {
	Match  []L4Matcher `json:"match,omitempty"`
	Handle []L4Handler `json:"handle"`
}

type L4Matcher struct {
	TLS *L4TLSMatcher `json:"tls,omitempty"`
}

type L4TLSMatcher struct {
	SNI []string `json:"sni,omitempty"`
}

// L4Handler covers all Layer 4 handler types:
//
//	handler: "proxy"  — TCP/UDP forward (Upstreams required)
//	handler: "tls"    — terminate TLS, pass decrypted bytes to next handler
//	handler: "http"   — route connection to Caddy HTTP app
type L4Handler struct {
	Handler   string       `json:"handler"`
	Upstreams []L4Upstream `json:"upstreams,omitempty"`
	// ProxyProtocol, when set ("v1"/"v2"), makes a proxy handler send a PROXY
	// header to the upstream so a terminating server can recover the client IP.
	ProxyProtocol string `json:"proxy_protocol,omitempty"`
}

// ListenerWrapper is an entry in an HTTP server's listener_wrappers. The
// "proxy_protocol" wrapper reads a PROXY header from allowed sources; the "tls"
// wrapper is the placeholder that must follow it so Caddy still terminates TLS.
type ListenerWrapper struct {
	Wrapper string   `json:"wrapper"`
	Allow   []string `json:"allow,omitempty"`
}

type L4Upstream struct {
	Dial []string `json:"dial"`
}
