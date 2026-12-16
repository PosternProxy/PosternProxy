package caddy

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/logtail"
)

// AccessLogSettings is one server's access-log sink: where Caddy writes it,
// the retention limits (owner decision D4) and whether client addresses are
// masked as rows are written (D1).
type AccessLogSettings struct {
	Path         string
	MaxSizeMB    int
	MaxAgeDays   int
	MaskClientIP bool
}

// accessLoggerName is the name hosts map to in each server's logs block;
// Caddy logs them under accesslog.LoggerName.
var accessLoggerName = strings.TrimPrefix(accesslog.LoggerName, "http.log.access.")

const (
	// accessLogRollKeep rolled files plus the live file share the size limit.
	accessLogRollKeep = 9
	// accessLogRollInterval rolls a quiet log daily, so age-based deletion
	// also reaches rows in a file that never fills.
	accessLogRollInterval = "24h"
	maskIPv4Prefix        = 24
	maskIPv6Prefix        = 48
)

// ServerLogs maps opted-in hosts to the access logger. Unmapped hosts are not
// logged at all.
type ServerLogs struct {
	LoggerNames       map[string][]string `json:"logger_names"`
	SkipUnmappedHosts bool                `json:"skip_unmapped_hosts"`
}

// accessLogHosts lists the domains of opted-in hosts the HTTP servers answer
// for, including disabled hosts that return a 503 page. TLS passthrough hosts
// never reach the HTTP servers, so they are left out.
func accessLogHosts(in *BuildInput) []string {
	seen := map[string]bool{}
	add := func(raw json.RawMessage) {
		var domains []string
		if json.Unmarshal(raw, &domains) != nil {
			return
		}
		for _, d := range domains {
			if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
				seen[d] = true
			}
		}
	}
	for i := range in.ProxyHosts {
		h := &in.ProxyHosts[i]
		if h.ServesHTTP() && h.AccessLogEnabled {
			add(h.DomainNames)
		}
	}
	for i := range in.RedirectionHosts {
		h := &in.RedirectionHosts[i]
		if h.Enabled && h.AccessLogEnabled {
			add(h.DomainNames)
		}
	}
	for i := range in.DeadHosts {
		h := &in.DeadHosts[i]
		if h.Enabled && h.AccessLogEnabled {
			add(h.DomainNames)
		}
	}
	hosts := make([]string, 0, len(seen))
	for d := range seen {
		hosts = append(hosts, d)
	}
	sort.Strings(hosts)
	return hosts
}

// applyAccessLog maps opted-in hosts on every HTTP server and returns the
// sink to add. With no opted-in host the configuration is left untouched
// (AC 11).
func applyAccessLog(in *BuildInput, servers map[string]*HTTPServer) (*LogSink, error) {
	if in == nil || in.AccessLog == nil {
		return nil, nil
	}
	hosts := accessLogHosts(in)
	if len(hosts) == 0 {
		return nil, nil
	}
	path := filepath.ToSlash(strings.TrimSpace(in.AccessLog.Path))
	if err := logtail.ValidPath(path); err != nil {
		return nil, err
	}
	names := make(map[string][]string, len(hosts))
	for _, h := range hosts {
		names[h] = []string{accessLoggerName}
	}
	for _, server := range servers {
		server.Logs = &ServerLogs{LoggerNames: names, SkipUnmappedHosts: true}
		appendUpstreamReason(server.Routes)
	}
	return accessLogSink(path, in.AccessLog), nil
}

func appendUpstreamReason(routes []*Route) {
	for _, route := range routes {
		for _, handler := range route.Handle {
			appendUpstreamReason(handler.Routes)
			if handler.Handler == "reverse_proxy" {
				route.Handle = append([]Handler{{Handler: "log_append", Key: "reason", Value: "Upstream"}}, route.Handle...)
				break
			}
		}
	}
}

func accessLogSink(path string, s *AccessLogSettings) *LogSink {
	fields := requestLogFilters()
	if s.MaskClientIP {
		fields["request>client_ip"] = LogFilter{Filter: "ip_mask", IPv4CIDR: maskIPv4Prefix, IPv6CIDR: maskIPv6Prefix}
	}
	return &LogSink{
		Include: []string{accesslog.LoggerName},
		Encoder: &LogEncoder{Format: "filter", Wrap: &LogEncoder{Format: "json"}, Fields: fields},
		Writer: &LogWriter{
			Output:          "file",
			Filename:        path,
			Mode:            "0644",
			RollSizeMB:      max(1, s.MaxSizeMB/(accessLogRollKeep+1)),
			RollKeep:        accessLogRollKeep,
			RollKeepDays:    s.MaxAgeDays,
			RollCompression: "none",
			RollInterval:    accessLogRollInterval,
		},
	}
}

func requestLogFilters() map[string]LogFilter {
	return map[string]LogFilter{
		"request>remote_ip":   {Filter: "delete"},
		"request>remote_port": {Filter: "delete"},
		"request>proto":       {Filter: "delete"},
		"request>headers":     {Filter: "delete"},
		"request>tls":         {Filter: "delete"},
		// At write time, redact all long segments, including word slugs, so
		// secrets never have to reach disk for the reader to classify them.
		"request>uri": {Filter: "multi_regexp", Operations: []LogRegexp{
			{Regexp: `[?#].*$`, Value: ""},
			{Regexp: `/[^/]{20,}`, Value: "/[redacted]"},
		}},
		"bytes_read":   {Filter: "delete"},
		"user_id":      {Filter: "delete"},
		"resp_headers": {Filter: "delete"},
	}
}
