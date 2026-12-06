// Package agent defines the wire protocol used between the controller hub
// and remote caddyproxy-agent processes.  Both sides import this package
// so the message types are always in sync.
package agent

import (
	"encoding/json"
	"time"

	"github.com/posternproxy/posternproxy/internal/probe"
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
)

// CertFile carries the PEM bytes for one custom certificate so the agent
// can write them to disk before the config that references them is applied.
type CertFile struct {
	CertID  int64  `json:"cert_id"`
	CertPEM []byte `json:"cert_pem"`
	KeyPEM  []byte `json:"key_pem"`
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
// certificate files needed by that config, the WAF ruleset, and the manifest
// of hosts the agent should run TLS checks for and report back.
type ConfigFullSyncPayload struct {
	Config  json.RawMessage `json:"config"`
	Certs   []CertFile      `json:"certs,omitempty"`
	Ruleset []RulesetFile   `json:"ruleset,omitempty"`
	Targets []ProbeTarget   `json:"targets,omitempty"`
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
)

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
}

// CommandResultPayload reports success or failure of a command.
type CommandResultPayload struct {
	CommandID   string `json:"command_id,omitempty"`
	Revision    int64  `json:"revision,omitempty"`
	CommandKind string `json:"command_kind"`
	Success     bool   `json:"success"`
	Error       string `json:"error,omitempty"`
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
