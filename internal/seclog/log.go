// Package seclog reads the security log every server's Caddy writes:
// access-list and rate-limit refusals from http.log.error, and certificate
// attempts from the TLS loggers. The controller reads its own server's file
// and agents read theirs, with the same parser and validation.
package seclog

import (
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/logtail"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/waf"
)

const (
	// LogFileName is the Caddy file the controller and agents tail. It sits in
	// the installer-created log directory beside the WAF log.
	LogFileName = "security.log"
	// RemoteLogPath is the path baked into config for a remote server.
	RemoteLogPath = waf.RemoteLogDir + "/" + LogFileName
	// EnvLog overrides the log file path for the controller and the agent.
	EnvLog = "POSTERNPROXY_SECURITY_LOG"

	// AccessListErrorPrefix starts the error message of an access-list
	// refusal; the list id follows it.
	AccessListErrorPrefix = "posternproxy access_list "

	rateLimitTracePrefix = "caddy-ratelimit."
)

// Loggers lists the Caddy loggers the security sink includes.
var Loggers = []string{"http.log.error", "tls.obtain", "tls.renew"}

var paths = logtail.Paths{Env: EnvLog, RemoteDir: waf.RemoteLogDir, FileName: LogFileName}

type logLine struct {
	TS         float64 `json:"ts"`
	Logger     string  `json:"logger"`
	Msg        string  `json:"msg"`
	Status     int     `json:"status"`
	ErrTrace   string  `json:"err_trace"`
	Identifier string  `json:"identifier"`
	Issuer     string  `json:"issuer"`
	Error      string  `json:"error"`
	Request    struct {
		ClientIP string `json:"client_ip"`
		Host     string `json:"host"`
		URI      string `json:"uri"`
	} `json:"request"`
}

// ParseLine turns one log line into an event. Only the request host, path
// and trusted client address are copied; headers, the query string and the
// socket peer are never read into the event.
func ParseLine(line string, now time.Time) (secevent.Event, bool) {
	var entry logLine
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &entry); err != nil {
		return secevent.Event{}, false
	}
	observed := logtail.Timestamp(entry.TS, now)
	var event secevent.Event
	switch entry.Logger {
	case "http.log.error":
		var ok bool
		if event, ok = refusal(entry); !ok {
			return secevent.Event{}, false
		}
	case "tls.obtain", "tls.renew":
		var ok bool
		if event, ok = certificateAttempt(entry); !ok {
			return secevent.Event{}, false
		}
	default:
		return secevent.Event{}, false
	}
	event.ObservedAt = observed
	return secevent.Sanitize(event)
}

func refusal(entry logLine) (secevent.Event, bool) {
	event := secevent.Event{
		Outcome:  secevent.OutcomeDenied,
		Domain:   requestDomain(entry.Request.Host),
		Path:     requestPath(entry.Request.URI),
		ClientIP: clientIP(entry.Request.ClientIP),
	}
	switch {
	case entry.Status == 403 && strings.HasPrefix(entry.Msg, AccessListErrorPrefix):
		id := strings.TrimPrefix(entry.Msg, AccessListErrorPrefix)
		if id == "" || strings.Trim(id, "0123456789") != "" {
			return secevent.Event{}, false
		}
		event.Category, event.Reason, event.Detail = secevent.CategoryAccessList, "Access list", "access list "+id
	case entry.Status == 429 && strings.HasPrefix(entry.ErrTrace, rateLimitTracePrefix):
		event.Category, event.Reason = secevent.CategoryRateLimit, "Rate limit"
	default:
		return secevent.Event{}, false
	}
	return event, true
}

// certificateAttempt maps certmagic's result messages. Its retry notices
// repeat a failure already logged, so they are not attempts.
func certificateAttempt(entry logLine) (secevent.Event, bool) {
	event := secevent.Event{Category: secevent.CategoryCertificate, Domain: requestDomain(entry.Identifier)}
	switch entry.Msg {
	case "certificate obtained successfully", "certificate renewed successfully":
		event.Outcome = secevent.OutcomeSucceeded
	case "could not get certificate from issuer":
		event.Outcome = secevent.OutcomeFailed
		event.Reason = OneLine(entry.Error, secevent.MaxReasonLength)
	default:
		return secevent.Event{}, false
	}
	if event.Domain == "" {
		return secevent.Event{}, false
	}
	event.Detail = OneLine(entry.Issuer, secevent.MaxDetailLength)
	return event, true
}

// OneLine collapses whitespace and control characters into single spaces and
// cuts the result to limit bytes on a rune boundary.
func OneLine(text string, limit int) string {
	text = strings.Join(strings.FieldsFunc(text, func(r rune) bool { return r <= ' ' || r == 0x7f }), " ")
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8Start(text[cut]) {
		cut--
	}
	return text[:cut]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// requestDomain keeps a lower-case host name without its port. An address
// literal or an invalid name gives an empty domain.
func requestDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(host); err == nil || !secevent.ValidDomain(host) {
		return ""
	}
	return host
}

func requestPath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/"
	}
	if strings.ContainsAny(uri, "\\\r\n") || !strings.HasPrefix(uri, "/") {
		return ""
	}
	if len(uri) > secevent.MaxPathLength {
		uri = uri[:secevent.MaxPathLength]
	}
	return uri
}

func clientIP(value string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// Consume reads security events after offset; see logtail.Consume.
func Consume(path string, offset int64, limit int) ([]secevent.Event, int64, error) {
	return logtail.Consume(path, offset, limit, ParseLine)
}

// ReadOffset returns the last consumed byte offset stored beside the log.
func ReadOffset(logPath string) (int64, error) { return logtail.ReadOffset(logPath) }

// WriteOffset stores offset beside the log.
func WriteOffset(logPath string, offset int64) error { return logtail.WriteOffset(logPath, offset) }

// ControllerLogPath is the file the controller's own Caddy writes.
func ControllerLogPath(dataDir string) string { return paths.Controller(dataDir) }

// AgentLogPath is the file a remote agent reads.
func AgentLogPath() string { return paths.Agent() }

// AlignLogPath rewrites the baked remote path when the agent uses another
// file.
func AlignLogPath(config []byte, localPath string) []byte { return paths.Align(config, localPath) }
