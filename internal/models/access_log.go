package models

import "errors"

// Access-log retention and masking limits for one server (owner decision D4,
// security-events slice 2). Size and age are set per server by an admin; the
// defaults apply to new and upgraded servers.
const (
	AccessLogDefaultSizeMB  = 100
	AccessLogMinSizeMB      = 10
	AccessLogMaxSizeMB      = 10240
	AccessLogDefaultAgeDays = 7
	AccessLogMinAgeDays     = 1
	AccessLogMaxAgeDays     = 90
)

// AccessLogSettings is one server's access-log retention and masking. The
// controller's own server and every edge have the same settings.
type AccessLogSettings struct {
	ServerID int64 `json:"server_id"`
	// MaxSizeMB bounds the server's access log across all hosts and rolled
	// files.
	MaxSizeMB int `json:"max_size_mb"`
	// MaxAgeDays is how long rows are kept.
	MaxAgeDays int `json:"max_age_days"`
	// MaskClientIP masks client addresses as rows are written (IPv4 to /24,
	// IPv6 to /48). Security events keep full addresses.
	MaskClientIP bool `json:"mask_client_ip"`
}

// ErrAccessLogPassthrough refuses access logging on a TLS passthrough host:
// its traffic never reaches the HTTP server, so there is nothing to log.
var ErrAccessLogPassthrough = errors.New("access logging is not available for TLS passthrough hosts")
