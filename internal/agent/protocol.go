// Package agent defines the wire protocol used between the controller hub
// and remote caddyproxy-agent processes.  Both sides import this package
// so the message types are always in sync.
package agent

import (
	"encoding/json"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/probe"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

// ── Message types ─────────────────────────────────────────────────────────────

// Message is the top-level envelope sent over the WebSocket connection in both
// directions.  The Payload field carries the JSON-encoded inner struct whose
// type is identified by Kind.
type Message struct {
	ID       string          `json:"id,omitempty"`
	Revision int64           `json:"revision,omitempty"`
	Kind     string          `json:"kind"`
	Payload  json.RawMessage `json:"payload,omitempty"`
}

// ── Controller → Agent commands ───────────────────────────────────────────────

const (
	KindConfigFullSync = "config_full_sync"
	KindConfigPatch    = "config_patch"
	KindConfigDelete   = "config_delete"
	KindHealthCheck    = "health_check"
	KindACMEChallenge  = "acme_challenge"
	KindGenerateCSR    = "generate_csr"
	// KindAccessLogRequest asks for one page of the server's access log; the
	// agent answers with KindAccessLogPage carrying the same command id.
	KindAccessLogRequest = "access_log_request"
)

// CapabilityAccessLog is reported in StatusPayload.Capabilities by agents that
// answer access-log requests. A connected agent without it is too old.
const CapabilityAccessLog = "access_log"

// AccessLogRequestPayload names hosts and a cursor only, never a file: the
// agent reads its own fixed access-log path.
type AccessLogRequestPayload = accesslog.Request

// Access-log page error codes. The text is fixed so no path or internal
// detail crosses the wire.
const (
	AccessLogErrInvalidCursor = "invalid_cursor"
	AccessLogErrInvalidQuery  = "invalid_query"
	AccessLogErrBusy          = "busy"
	AccessLogErrRead          = "read_failed"
)

// AccessLogPagePayload is the agent's answer to KindAccessLogRequest.
type AccessLogPagePayload struct {
	CommandID string           `json:"command_id"`
	Rows      []accesslog.Row  `json:"rows,omitempty"`
	Older     accesslog.Cursor `json:"older,omitempty"`
	Newer     accesslog.Cursor `json:"newer,omitempty"`
	Error     string           `json:"error,omitempty"`
}

// CertFile carries the PEM bytes for one certificate so the agent can stage
// them to disk before the config that references them is applied. For
// controller-orchestrated managed certificates (Provenance == "managed"),
// KeyPEM is empty and the agent pairs CertPEM with its node-local key under
// ManagedKeyID.
type CertFile struct {
	CertID       int64  `json:"cert_id"`
	CertPEM      []byte `json:"cert_pem"`
	KeyPEM       []byte `json:"key_pem,omitempty"`
	ManagedKeyID string `json:"managed_key_id,omitempty"`
	Provenance   string `json:"provenance,omitempty"`
}

// ACMEChallengePayload instructs a validation node to present or clean up a
// transient HTTP-01 challenge route on :80 for one hostname/token pair.
type ACMEChallengePayload struct {
	Action  string `json:"action"` // "present" | "clean"
	Host    string `json:"host"`
	Token   string `json:"token"`
	KeyAuth string `json:"key_auth,omitempty"`
}

// GenerateCSRPayload asks a serving node to generate a node-local private key
// under KeyID and return only the public PKCS#10 CSR for Domains.
type GenerateCSRPayload struct {
	KeyID   string   `json:"key_id"`
	Domains []string `json:"domains"`
}

// ProbeTarget tells the agent which host to run TLS checks for and under which
// identifiers to report the result. It carries identifiers and domains only —
// never certificate or key material.
type ProbeTarget struct {
	ResourceType string   `json:"resource_type"`
	HostID       int64    `json:"host_id"`
	Domains      []string `json:"domains"`
}

// RulesetFile is one controller-owned WAF ruleset file. Name is a relative
// slash path inside the agent's ruleset directory.
type RulesetFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// ConfigFullSyncPayload carries a complete Caddy JSON config, any custom
// certificate files needed by that config, the WAF ruleset, and the manifest of
// hosts the agent should run TLS checks for and report back. RetainManagedKeyIDs
// lists pending node-local key IDs whose issuance is still retrying so GC keeps
// them intact.
type ConfigFullSyncPayload struct {
	Config              json.RawMessage `json:"config"`
	Certs               []CertFile      `json:"certs,omitempty"`
	Ruleset             []RulesetFile   `json:"ruleset,omitempty"`
	Targets             []ProbeTarget   `json:"targets,omitempty"`
	RetainManagedKeyIDs []string        `json:"retain_managed_key_ids,omitempty"`
}

// ConfigPatchPayload carries a Caddy admin API path and replacement value.
type ConfigPatchPayload struct {
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// ConfigDeletePayload carries a Caddy admin API path to remove.
type ConfigDeletePayload struct {
	Path string `json:"path"`
}

// ── Agent → Controller responses ──────────────────────────────────────────────

const (
	KindStatus         = "status"
	KindCommandResult  = "command_result"
	KindHealthReport   = "health_report"
	KindTLSReport      = "tls_report"
	KindUpstreamReport = "upstream_report"
	KindWAFReport      = "waf_report"
	KindSecurityReport = "security_report"
	KindCSRResult      = "csr_result"
	KindAccessLogPage  = "access_log_page"
)

// CSRResultPayload carries the public CSR produced by a serving node. Private
// key material is never included.
type CSRResultPayload struct {
	CommandID string `json:"command_id"`
	KeyID     string `json:"key_id"`
	CSRPEM    []byte `json:"csr_pem,omitempty"`
	Success   bool   `json:"success"`
	Error     string `json:"error,omitempty"`
}

// TLSReportPayload carries the agent's TLS-readiness results for its own hosts,
// in the same per-host shape the controller produces for local hosts.
type TLSReportPayload struct {
	ServerID int64             `json:"server_id"`
	Statuses []probe.TLSStatus `json:"statuses"`
}

// UpstreamReportPayload carries the upstream health the agent observed from its
// own local Caddy.
type UpstreamReportPayload struct {
	ServerID  int64                  `json:"server_id"`
	Upstreams []probe.UpstreamHealth `json:"upstreams"`
}

// WAFEventReport is one rule match. It carries no query string, header,
// client address, or matched snippet. The hub attributes it to the
// authenticated connection rather than a server id in the payload.
type WAFEventReport struct {
	ObservedAt time.Time `json:"observed_at"`
	Domain     string    `json:"domain"`
	Path       string    `json:"path"`
	RuleID     string    `json:"rule_id"`
	Action     string    `json:"action"`
}

// WAFReportPayload is a batch of rule matches from one agent.
type WAFReportPayload struct {
	Events []WAFEventReport `json:"events"`
}

// SecurityReportPayload is a batch of security events read from the agent's
// own security log. The hub attributes it to the authenticated connection,
// and the controller sanitizes every event again.
type SecurityReportPayload struct {
	Events []secevent.Event `json:"events"`
}

// StatusPayload is the periodic heartbeat from the agent. AgentVersion is the
// agent's own build version; it is omitempty so a heartbeat from an older agent
// that predates the field decodes cleanly (the controller then keeps the last
// known value or leaves it blank).
type StatusPayload struct {
	ServerID     int64  `json:"server_id"`
	CaddyVersion string `json:"caddy_version"`
	AgentVersion string `json:"agent_version,omitempty"`
	Uptime       int64  `json:"uptime_seconds"`
	ActiveRoutes int    `json:"active_routes"`
	// Capabilities lists optional requests this agent answers, such as
	// CapabilityAccessLog. Older agents send none.
	Capabilities  []string                  `json:"capabilities,omitempty"`
	LogQueueStats LogQueueStats             `json:"log_queue_stats,omitempty"`
	HostSecurity  *probe.HostSecurityStatus `json:"host_security,omitempty"`
}

// ErrCodeMissingManagedKey is returned in CommandResultPayload.ErrorCode when
// a serving agent does not hold the node-local private key(s) referenced by a
// managed certificate in ConfigFullSync, allowing the controller to self-heal
// by scheduling fresh CSR issuance.
const ErrCodeMissingManagedKey = "missing_managed_key"

// CommandResultPayload reports success or failure of a command.
type CommandResultPayload struct {
	CommandID            string   `json:"command_id,omitempty"`
	Revision             int64    `json:"revision,omitempty"`
	CommandKind          string   `json:"command_kind"`
	Success              bool     `json:"success"`
	Error                string   `json:"error,omitempty"`
	ErrorCode            string   `json:"error_code,omitempty"`
	MissingManagedKeyIDs []string `json:"missing_managed_key_ids,omitempty"`
	// LogsOff names the logs left out of an applied configuration because
	// Caddy could not open their files. Older agents never send it.
	LogsOff []string `json:"logs_off,omitempty"`
}

// HealthReportPayload carries system metrics from the agent host.
type HealthReportPayload struct {
	ServerID int64   `json:"server_id"`
	CPUPct   float64 `json:"cpu_pct"`
	MemPct   float64 `json:"mem_pct"`
	DiskPct  float64 `json:"disk_pct"`
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// NewMessage encodes payload into a Message with the given kind.
func NewMessage(kind string, payload any) (Message, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return Message{}, err
	}
	return Message{Kind: kind, Payload: b}, nil
}
