package waf

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/logtail"
)

const (
	// LogFileName is the Caddy file the controller and agents tail.
	LogFileName = "matches.log"
	// RemoteLogDir is created by the installer and writable by Caddy.
	RemoteLogDir = "/var/log/posternproxy-waf"
	// RemoteLogPath is the path baked into config for a remote server.
	// An agent rewrites it when POSTERNPROXY_WAF_LOG points somewhere else.
	RemoteLogPath = RemoteLogDir + "/" + LogFileName
	// EnvLog overrides the log file path for the controller and the agent.
	EnvLog = "POSTERNPROXY_WAF_LOG"
	// HostHeader carries the request host into the Coraza transaction id.
	// Rule messages usually leave the hostname field empty, and the
	// transaction id is the field every rule line does include.
	HostHeader = "X-Posternproxy-Waf-Host"
	// HostPlaceholder is the Caddy value copied into HostHeader. It is the
	// hostname without a port, which is what the transaction-id check accepts.
	HostPlaceholder = "{http.request.host}"

	ActionLogged = "logged"
	ActionDenied = "denied"

	// BatchLimit is the most matches one read or one agent report carries.
	BatchLimit = 100
)

// Match is one rule hit safe to store and show. It has no query string,
// header, client address, or matched snippet.
type Match struct {
	ObservedAt time.Time
	Domain     string
	Path       string
	RuleID     string
	Action     string
}

// Valid reports whether the match can be stored. Agent reports are checked
// again with this, because the wire payload is not the log file.
func (m Match) Valid() bool {
	if m.Action != ActionLogged && m.Action != ActionDenied {
		return false
	}
	if !ruleIDOnly.MatchString(m.RuleID) {
		return false
	}
	path, ok := cleanPath(m.Path)
	if !ok || path != m.Path {
		return false
	}
	if m.Domain != "" && requestDomain(m.Domain) != m.Domain {
		return false
	}
	return !m.ObservedAt.IsZero()
}

var (
	ruleIDPattern   = regexp.MustCompile(`\[id "([0-9]{1,10})"\]`)
	ruleIDOnly      = regexp.MustCompile(`^[0-9]{1,10}$`)
	uriPattern      = regexp.MustCompile(`\[uri "([^"]*)"\]`)
	uniqueIDPattern = regexp.MustCompile(`\[unique_id "([^"]*)"\]`)
)

type caddyLogLine struct {
	TS     float64 `json:"ts"`
	Logger string  `json:"logger"`
	Msg    string  `json:"msg"`
}

// ParseLine reads one Caddy JSON log line. Lines without a numeric rule id
// are skipped, including the blocking-mode interruption line, which has the
// request host and the query string but no rule id.
func ParseLine(line string, now time.Time) (Match, bool) {
	var entry caddyLogLine
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &entry); err != nil {
		return Match{}, false
	}
	if entry.Logger != "http.handlers.waf" {
		return Match{}, false
	}
	id := ruleIDPattern.FindStringSubmatch(entry.Msg)
	if id == nil {
		return Match{}, false
	}
	path, ok := requestPath(entry.Msg)
	if !ok {
		return Match{}, false
	}
	action := ActionLogged
	if strings.Contains(entry.Msg, "Access denied") {
		action = ActionDenied
	}
	match := Match{
		ObservedAt: logtail.Timestamp(entry.TS, now),
		Domain:     requestDomain(uniqueID(entry.Msg)),
		Path:       path,
		RuleID:     id[1],
		Action:     action,
	}
	if !match.Valid() {
		return Match{}, false
	}
	return match, true
}

func uniqueID(msg string) string {
	found := uniqueIDPattern.FindStringSubmatch(msg)
	if found == nil {
		return ""
	}
	return found[1]
}

func requestPath(msg string) (string, bool) {
	found := uriPattern.FindStringSubmatch(msg)
	uri := ""
	if found != nil {
		uri = found[1]
	}
	return cleanPath(uri)
}

func cleanPath(uri string) (string, bool) {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if uri == "" {
		return "/", true
	}
	if strings.ContainsAny(uri, "\\\r\n") || !strings.HasPrefix(uri, "/") {
		return "", false
	}
	if len(uri) > 512 {
		uri = uri[:512]
	}
	return uri, true
}

// requestDomain accepts the transaction id as a request host only when it
// looks like a dotted hostname. A random Coraza id, a single-label host, or
// a value with a colon or brackets stays blank so it is listed but does not
// match a host filter.
func requestDomain(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" || len(id) > 253 || !strings.Contains(id, ".") {
		return ""
	}
	if strings.HasPrefix(id, ".") || strings.HasSuffix(id, ".") || strings.Contains(id, "..") {
		return ""
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			continue
		}
		return ""
	}
	return id
}

// Consume reads complete log lines after offset and returns at most limit
// matches. See logtail.Consume for offset, partial-line and truncation rules.
func Consume(path string, offset int64, limit int) ([]Match, int64, error) {
	return logtail.Consume(path, offset, limit, ParseLine)
}

// ReadOffset returns the last consumed byte offset stored beside the log.
func ReadOffset(logPath string) (int64, error) { return logtail.ReadOffset(logPath) }

// WriteOffset stores offset beside the log.
func WriteOffset(logPath string, offset int64) error { return logtail.WriteOffset(logPath, offset) }

// ValidLogPath reports whether path can be embedded in Caddy JSON.
func ValidLogPath(path string) error { return logtail.ValidPath(path) }

var paths = logtail.Paths{Env: EnvLog, RemoteDir: RemoteLogDir, FileName: LogFileName}

// ControllerLogPath is the file the local Caddy writes and the controller
// tails.
func ControllerLogPath(dataDir string) string { return paths.Controller(dataDir) }

// AgentLogPath is the file a remote agent tails.
func AgentLogPath() string { return paths.Agent() }

// AlignLogPath rewrites the baked remote log path when the agent uses another
// file.
func AlignLogPath(config []byte, localPath string) []byte { return paths.Align(config, localPath) }
