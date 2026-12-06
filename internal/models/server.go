package models

import "github.com/posternproxy/posternproxy/internal/agentconfig"

// Server represents a managed proxy server — either the local controller
// instance (is_local = true, id = 1) or a remote server managed via agent.
type Server struct {
	Enrollment     *agentconfig.Config `json:"enrollment,omitempty"`
	ID             int64               `json:"id"`
	Name           string              `json:"name"`
	Hostname       string              `json:"hostname"`
	SSHPort        int                 `json:"ssh_port"`
	SSHUser        string              `json:"ssh_user"`
	SSHAuthMethod  string              `json:"ssh_auth_method"`
	AgentTokenHash string              `json:"-"`
	Status         string              `json:"status"`
	ProvisionLog   string              `json:"provision_log,omitempty"`
	IsLocal        bool                `json:"is_local"`
	LastSeenAt     *string             `json:"last_seen_at"`
	CreatedAt      string              `json:"created_at"`
	UpdatedAt      string              `json:"updated_at"`

	// Online is populated at read-time from the hub, not stored in DB.
	Online bool `json:"online"`

	// Health fields — persisted from agent status heartbeats.
	CaddyVersion  string  `json:"caddy_version"`
	AgentVersion  string  `json:"agent_version"`
	UptimeSeconds int64   `json:"uptime_seconds"`
	ActiveRoutes  int     `json:"active_routes"`
	LastStatusAt  *string `json:"last_status_at"`

	// ControllerVersion is populated at read-time for the local controller row
	// only (the controller has no agent); it is never stored in the DB.
	ControllerVersion string `json:"controller_version,omitempty"`

	// DeploymentType controls how the agent is installed on a remote host.
	// "systemd" uses the native SSH installer; "docker" uses docker run.
	DeploymentType string `json:"deployment_type"`

	// HTTP2Enabled controls whether this server's HTTPS listener offers HTTP/2.
	// It is a server-wide property (not per-host); default on.
	HTTP2Enabled bool `json:"http2_enabled"`

	// SSHHostKey is the SHA256 fingerprint of the remote host's SSH public key,
	// stored on first successful provisioning (TOFU). Not exposed via API.
	SSHHostKey string `json:"-"`
}

// TrustedProxyConfig is a server's trusted-proxy configuration, returned to the
// Security UI. Ranges is the list of trusted upstream proxy CIDRs; empty means
// the server is edge-facing and trusts no forwarded client IP.
type TrustedProxyConfig struct {
	ServerID       int64    `json:"server_id"`
	ServerName     string   `json:"server_name"`
	IsLocal        bool     `json:"is_local"`
	Ranges         []string `json:"ranges"`
	Source         string   `json:"source"`
	SourceURL      string   `json:"source_url"`
	AsOf           *string  `json:"as_of"`
	ClientIPHeader string   `json:"client_ip_header"`
}

// TrustedProxyUpdate is the admin-supplied change to a server's trusted proxies.
// Source is "custom" (hand-entered ranges) or a built-in provider id; AsOf is the
// snapshot/refresh date for a provider source and is ignored for custom.
type TrustedProxyUpdate struct {
	Ranges         []string `json:"ranges"`
	ClientIPHeader string   `json:"client_ip_header"`
	Source         string   `json:"source"`
	SourceURL      string   `json:"source_url"`
	AsOf           string   `json:"as_of"`
}

// TrustedProxyProvider is a built-in preset source offered to the Security UI.
type TrustedProxyProvider struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	DefaultHeader  string   `json:"default_header"`
	SnapshotRanges []string `json:"snapshot_ranges"`
	SnapshotAsOf   string   `json:"snapshot_as_of"`
}

// TrustedProxyPreview is a refreshed-from-source range list the admin reviews
// before saving. It is not persisted until the admin applies it.
type TrustedProxyPreview struct {
	Ranges         []string `json:"ranges"`
	ClientIPHeader string   `json:"client_ip_header"`
	AsOf           string   `json:"as_of"`
}

// CreateServerInput is the payload for registering a new remote server.
type CreateServerInput struct {
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	SSHPort        int    `json:"ssh_port"`
	SSHUser        string `json:"ssh_user"`
	SSHAuthMethod  string `json:"ssh_auth_method"` // "password" | "key"
	SSHCredentials string `json:"ssh_credentials"` // password or private key PEM
	DeploymentType string `json:"deployment_type"` // "systemd" | "docker"
}
