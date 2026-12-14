package caddy

import (
	"path/filepath"
	"strings"

	"github.com/posternproxy/posternproxy/internal/logtail"
	"github.com/posternproxy/posternproxy/internal/seclog"
)

// buildLogging adds the WAF and security sinks a config needs. A config with
// neither source keeps Caddy's default logging untouched.
func buildLogging(in *BuildInput) (*Logging, error) {
	logging, err := wafLogging(in)
	if err != nil {
		return nil, err
	}
	sink, err := securityLogSink(in)
	if err != nil || sink == nil {
		return logging, err
	}
	if logging == nil {
		logging = &Logging{Logs: map[string]*LogSink{}}
	}
	logging.Logs["security"] = sink
	return logging, nil
}

// securityLogSink writes http.log.error at DEBUG, where Caddy logs 4xx handler
// errors such as access-list and rate-limit refusals, and the certificate
// loggers when this server's Caddy obtains certificates itself. The default
// logger stays at INFO, so these lines are not duplicated into the journal.
func securityLogSink(in *BuildInput) (*LogSink, error) {
	if in == nil || strings.TrimSpace(in.SecurityLogPath) == "" {
		return nil, nil
	}
	refusals := usesRefusals(in)
	certificates := managesOwnCertificates(in)
	if !refusals && !certificates {
		return nil, nil
	}
	path := filepath.ToSlash(strings.TrimSpace(in.SecurityLogPath))
	if err := logtail.ValidPath(path); err != nil {
		return nil, err
	}
	include := []string{seclog.Loggers[0]}
	if certificates {
		include = seclog.Loggers
	}
	return &LogSink{
		Include: include,
		Level:   "DEBUG",
		Encoder: &LogEncoder{Format: "json"},
		Writer: &LogWriter{
			Output:          "file",
			Filename:        path,
			Mode:            "0644",
			RollSizeMB:      5,
			RollKeep:        1,
			RollKeepDays:    7,
			RollCompression: "none",
		},
	}, nil
}

func usesRefusals(in *BuildInput) bool {
	for i := range in.ProxyHosts {
		h := &in.ProxyHosts[i]
		if h.Enabled && !h.TLSPassthrough && (h.AccessListID != nil || h.RateLimitEnabled) {
			return true
		}
	}
	for i := range in.RedirectionHosts {
		if in.RedirectionHosts[i].Enabled && in.RedirectionHosts[i].AccessListID != nil {
			return true
		}
	}
	for i := range in.DeadHosts {
		if in.DeadHosts[i].Enabled && in.DeadHosts[i].AccessListID != nil {
			return true
		}
	}
	return false
}

// managesOwnCertificates reports whether this server's Caddy may obtain a
// certificate: an HTTPS host without an uploaded certificate, on a server in
// self validation mode or with hosts still handed over to Caddy.
func managesOwnCertificates(in *BuildInput) bool {
	if in.DisableAutoHTTPSCerts && len(in.HandoverDomains) == 0 {
		return false
	}
	for i := range in.ProxyHosts {
		h := &in.ProxyHosts[i]
		if h.Enabled && !h.TLSPassthrough && h.SSLForced && h.CertificateID == nil {
			return true
		}
	}
	for i := range in.RedirectionHosts {
		h := &in.RedirectionHosts[i]
		if h.Enabled && h.SSLForced && h.CertificateID == nil {
			return true
		}
	}
	return false
}
