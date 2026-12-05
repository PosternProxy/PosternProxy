package probe

import "time"

// TLSUnknown marks a host whose TLS status is not currently known — typically a
// remote server whose agent has not reported within the staleness window. It is
// distinct from "failed": the check did not run, rather than ran and failed.
const TLSUnknown = "unknown"

// TLSDomain is the observed TLS status for one domain of a host.
type TLSDomain struct {
	Domain    string     `json:"domain"`
	Status    string     `json:"status"`
	Detail    string     `json:"detail,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// TLSStatus summarizes the TLS checks for one managed host. The controller
// produces it for local hosts and the agent produces it for remote hosts; it is
// the shape the API returns to the UI unchanged, so both read identically.
type TLSStatus struct {
	ResourceType string      `json:"resource_type"`
	ServerID     int64       `json:"server_id"`
	Domains      []TLSDomain `json:"domains"`
	HostID       int64       `json:"host_id"`
	Domain       string      `json:"domain"`
	Status       string      `json:"status"`
	Detail       string      `json:"detail,omitempty"`
	ExpiresAt    *time.Time  `json:"expires_at,omitempty"`
	CheckedAt    time.Time   `json:"checked_at"`
}

// UpstreamHealth is a point-in-time snapshot of one upstream's health. ServerID
// distinguishes identical upstream addresses served by different servers.
type UpstreamHealth struct {
	ServerID    int64     `json:"server_id"`
	Address     string    `json:"address"`
	Status      string    `json:"status"`
	NumRequests int       `json:"num_requests"`
	Fails       int       `json:"fails"`
	CheckedAt   time.Time `json:"checked_at"`
}
