package waf

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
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

const maxLogLine = 256 * 1024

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
		ObservedAt: observedAt(entry.TS, now),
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

func observedAt(ts float64, now time.Time) time.Time {
	if ts <= 0 || math.IsNaN(ts) || math.IsInf(ts, 0) {
		return now.UTC()
	}
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC()
}

// Consume reads complete log lines after offset and returns at most limit
// matches. next is the offset after the lines examined, including lines that
// were skipped. A trailing partial line is left for the next read. A file
// shorter than offset is read from the start. At most BatchLimit complete
// lines are examined per call.
func Consume(path string, offset int64, limit int) ([]Match, int64, error) {
	if limit < 1 || limit > BatchLimit {
		limit = BatchLimit
	}
	file, size, err := openLog(path)
	if err != nil || file == nil {
		return nil, offset, err
	}
	defer file.Close()
	if offset < 0 || size < offset {
		offset = 0
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	reader := bufio.NewReaderSize(file, 64*1024)
	matches := make([]Match, 0, limit)
	pos := offset
	now := time.Now().UTC()
	examined := 0
	for examined < BatchLimit && len(matches) < limit {
		text, complete, n, err := readLogicalLine(reader)
		if !complete {
			if err != nil && !errors.Is(err, io.EOF) {
				return matches, pos, err
			}
			break
		}
		pos += int64(n)
		examined++
		if text != "" {
			if match, ok := ParseLine(text, now); ok {
				matches = append(matches, match)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return matches, pos, err
		}
	}
	return matches, pos, nil
}

func openLog(path string) (*os.File, int64, error) {
	if err := rejectSymlink(path); err != nil {
		return nil, 0, err
	}
	file, err := os.Open(path) // #nosec G304 -- path is the configured WAF log, not request input
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, info.Size(), nil
}

// readLogicalLine returns one complete line and the bytes it occupied,
// including the newline. A line that has not ended yet is incomplete and
// must be read again later. A line longer than maxLogLine is discarded
// once its newline arrives.
func readLogicalLine(r *bufio.Reader) (text string, complete bool, n int, err error) {
	var buf []byte
	for {
		frag, readErr := r.ReadSlice('\n')
		copied := append([]byte(nil), frag...)
		if len(buf)+len(copied) > maxLogLine {
			return discardLongLine(r, len(buf), copied, readErr)
		}
		buf = append(buf, copied...)
		n += len(copied)
		if readErr == nil {
			return string(bytes.TrimRight(buf, "\r\n")), true, n, nil
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(readErr, io.EOF) {
			return "", false, 0, io.EOF
		}
		return "", false, 0, readErr
	}
}

func discardLongLine(r *bufio.Reader, have int, frag []byte, readErr error) (string, bool, int, error) {
	if readErr == nil || bytes.Contains(frag, []byte{'\n'}) {
		return "", true, have + len(frag), nil
	}
	skipped, err := discardUntilNewline(r)
	if err != nil {
		return "", false, 0, err
	}
	return "", true, have + len(frag) + skipped, nil
}

func discardUntilNewline(r *bufio.Reader) (int, error) {
	n := 0
	for {
		frag, err := r.ReadSlice('\n')
		n += len(frag)
		if err == nil {
			return n, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return 0, err
	}
}

// ReadOffset returns the last consumed byte offset stored beside the log.
// A missing file reads as zero.
func ReadOffset(logPath string) (int64, error) {
	pos := offsetPath(logPath)
	if err := rejectSymlink(pos); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(pos) // #nosec G304 -- path is the offset file beside the configured WAF log
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || n < 0 {
		return 0, nil
	}
	return n, nil
}

// WriteOffset stores offset beside the log. The file is mode 0600 because
// only the process that tails the log needs it.
func WriteOffset(logPath string, offset int64) error {
	if offset < 0 {
		return fmt.Errorf("negative waf log offset")
	}
	pos := offsetPath(logPath)
	if err := rejectSymlink(pos); err != nil {
		return err
	}
	dir := filepath.Dir(pos)
	tmp, err := os.CreateTemp(dir, ".matches-pos-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_, writeErr := tmp.WriteString(strconv.FormatInt(offset, 10))
	modeErr := tmp.Chmod(0o600)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	for _, err := range []error{writeErr, modeErr, syncErr, closeErr} {
		if err != nil {
			return err
		}
	}
	if err := os.Remove(pos); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(tmpName, pos)
}

func offsetPath(logPath string) string {
	return logPath + ".pos"
}

// ValidLogPath reports whether path can be embedded in Caddy JSON. The
// generated config uses forward slashes; a backslash would break the JSON
// string or the Include-style quoting used around the filename.
func ValidLogPath(path string) error {
	if strings.TrimSpace(path) == "" || strings.ContainsAny(path, "\"\\\r\n") {
		return fmt.Errorf("waf log path cannot be quoted safely")
	}
	return nil
}

// ControllerLogPath is the file the local Caddy writes and the controller
// tails. POSTERNPROXY_WAF_LOG wins. Otherwise the installer directory is
// used when this process can write it, and the data directory otherwise.
func ControllerLogPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv(EnvLog)); p != "" {
		return filepath.ToSlash(p)
	}
	if dirWritable(RemoteLogDir) {
		return RemoteLogPath
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "data"
	}
	return filepath.ToSlash(filepath.Join(dataDir, LogFileName))
}

// AgentLogPath is the file a remote agent tails. Generated config still
// names RemoteLogPath until the agent rewrites it.
func AgentLogPath() string {
	if p := strings.TrimSpace(os.Getenv(EnvLog)); p != "" {
		return filepath.ToSlash(p)
	}
	return RemoteLogPath
}

// AlignLogPath rewrites the baked remote log path when the agent uses
// another file. An unsafe replacement is left unchanged.
func AlignLogPath(config []byte, localPath string) []byte {
	to := filepath.ToSlash(strings.TrimSpace(localPath))
	if to == "" || to == RemoteLogPath || ValidLogPath(to) != nil {
		return config
	}
	return bytes.ReplaceAll(config, []byte(RemoteLogPath), []byte(to))
}

func dirWritable(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	file, err := os.CreateTemp(dir, ".waf-write-*")
	if err != nil {
		return false
	}
	name := file.Name()
	closeErr := file.Close()
	removeErr := os.Remove(name)
	return closeErr == nil && removeErr == nil
}
