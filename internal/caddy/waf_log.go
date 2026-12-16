package caddy

import (
	"path/filepath"
	"strings"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// Logging is the top-level Caddy logging object. It is omitted unless a
// proxy host has the WAF enabled, so an all-disabled config stays unchanged.
type Logging struct {
	Logs map[string]*LogSink `json:"logs,omitempty"`
}

// LogSink is one named Caddy log. The default sink only excludes the WAF
// logger, so its writer stays stderr and the journal is not duplicated.
type LogSink struct {
	Include []string    `json:"include,omitempty"`
	Exclude []string    `json:"exclude,omitempty"`
	Level   string      `json:"level,omitempty"`
	Encoder *LogEncoder `json:"encoder,omitempty"`
	Writer  *LogWriter  `json:"writer,omitempty"`
}

type LogEncoder struct {
	Format string `json:"format"`
	// Wrap and Fields are used by the "filter" format only.
	Wrap   *LogEncoder          `json:"wrap,omitempty"`
	Fields map[string]LogFilter `json:"fields,omitempty"`
}

// LogFilter is one field filter of Caddy's filter encoder.
type LogFilter struct {
	Filter     string      `json:"filter"`
	Regexp     string      `json:"regexp,omitempty"`
	Value      string      `json:"value,omitempty"`
	IPv4CIDR   int         `json:"ipv4_cidr,omitempty"`
	IPv6CIDR   int         `json:"ipv6_cidr,omitempty"`
	Operations []LogRegexp `json:"operations,omitempty"`
}

type LogRegexp struct {
	Regexp string `json:"regexp"`
	Value  string `json:"value"`
}

// LogWriter is a Caddy file writer. Mode 0644 is required because the
// module otherwise creates the file as 0600, which the controller and the
// agent cannot read. The directory is not world-traversable.
type LogWriter struct {
	Output          string `json:"output"`
	Filename        string `json:"filename,omitempty"`
	Mode            string `json:"mode,omitempty"`
	RollSizeMB      int    `json:"roll_size_mb,omitempty"`
	RollKeep        int    `json:"roll_keep,omitempty"`
	RollKeepDays    int    `json:"roll_keep_days,omitempty"`
	RollCompression string `json:"roll_compression,omitempty"`
	RollInterval    string `json:"roll_interval,omitempty"`
}

func wafLogging(in *BuildInput) (*Logging, error) {
	if in == nil || strings.TrimSpace(in.WAFLogPath) == "" || !proxyHostsUseWAF(in.ProxyHosts) {
		return nil, nil
	}
	path := filepath.ToSlash(strings.TrimSpace(in.WAFLogPath))
	if err := waf.ValidLogPath(path); err != nil {
		return nil, err
	}
	return &Logging{Logs: map[string]*LogSink{
		"default": {Exclude: []string{"http.handlers.waf"}},
		"waf": {
			Include: []string{"http.handlers.waf"},
			Encoder: &LogEncoder{Format: "json"},
			Writer: &LogWriter{
				Output:          "file",
				Filename:        path,
				Mode:            "0644",
				RollSizeMB:      5,
				RollKeep:        1,
				RollKeepDays:    1,
				RollCompression: "none",
			},
		},
	}}, nil
}

func proxyHostsUseWAF(hosts []models.ProxyHost) bool {
	for i := range hosts {
		if hosts[i].WAFEnabled {
			return true
		}
	}
	return false
}
