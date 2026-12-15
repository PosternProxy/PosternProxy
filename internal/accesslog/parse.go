package accesslog

import (
	"bytes"
	"encoding/json"
	"math"
	"net"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
)

// maxRowPath bounds a row's path. Access-log paths are longer than event
// paths; a page still stays within PageByteLimit.
const maxRowPath = 4096

var (
	loggerField = []byte(`"logger":"` + LoggerName + `"`)
	tsField     = []byte(`"ts":`)
)

type logLine struct {
	TS       float64 `json:"ts"`
	Logger   string  `json:"logger"`
	Duration float64 `json:"duration"`
	Size     int64   `json:"size"`
	Status   int     `json:"status"`
	Reason   string  `json:"reason"`
	Request  struct {
		ClientIP string `json:"client_ip"`
		Method   string `json:"method"`
		Host     string `json:"host"`
		URI      string `json:"uri"`
	} `json:"request"`
}

// parseRow re-validates one line. Only the listed fields are read; anything
// else in the line, such as headers, is never decoded into the row.
func parseRow(line []byte) (Row, bool) {
	var e logLine
	if json.Unmarshal(line, &e) != nil || e.Logger != LoggerName {
		return Row{}, false
	}
	if !finitePositive(e.TS) || e.Status < 100 || e.Status > 599 || e.Size < 0 ||
		e.Duration < 0 || math.IsNaN(e.Duration) || math.IsInf(e.Duration, 0) {
		return Row{}, false
	}
	return ValidRow(Row{
		Time:       secondsToTime(e.TS),
		Host:       e.Request.Host,
		Method:     e.Request.Method,
		Path:       stripQuery(e.Request.URI),
		Status:     e.Status,
		Reason:     e.Reason,
		DurationMS: math.Round(e.Duration*1e6) / 1e3,
		Bytes:      e.Size,
		ClientIP:   e.Request.ClientIP,
	})
}

func finitePositive(v float64) bool { return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) }

func secondsToTime(ts float64) time.Time {
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC()
}

// normalizeHost keeps a lower-case DNS name without its port.
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !secevent.ValidDomain(host) {
		return ""
	}
	return host
}

// stripQuery drops the query string and fragment Caddy logs with the URI.
func stripQuery(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		return uri[:i]
	}
	return uri
}

// cleanPath drops the query string and fragment, redacts secret-looking
// segments, then bounds the length.
func cleanPath(uri string) (string, bool) {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if !strings.HasPrefix(uri, "/") || strings.ContainsAny(uri, "\\\r\n\x00") {
		return "", false
	}
	path := secevent.RedactPath(uri)
	if len(path) > maxRowPath {
		cut := maxRowPath
		for cut > 0 && path[cut]&0xC0 == 0x80 {
			cut--
		}
		path = path[:cut]
	}
	return path, true
}

func validMethod(m string) bool {
	if m == "" || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}

// candidate is a cheap, allocation-free check before decoding: the line is
// from the access logger and mentions one of the wanted hosts.
func candidate(line []byte, hosts []string) bool {
	if !bytes.Contains(line, loggerField) {
		return false
	}
	if len(hosts) == 0 {
		return true
	}
	for _, h := range hosts {
		if containsFold(line, h) {
			return true
		}
	}
	return false
}

// containsFold reports whether s (lower case ASCII) occurs in b, ignoring
// ASCII case in b.
func containsFold(b []byte, s string) bool {
	n := len(s)
	for i := 0; i+n <= len(b); i++ {
		j := 0
		for ; j < n; j++ {
			c := b[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != s[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return false
}

// lineTS reads the top-level "ts" as Unix nanoseconds without allocating.
// Caddy writes it in plain decimal notation.
func lineTS(line []byte) (int64, bool) {
	i := bytes.Index(line, tsField)
	if i < 0 {
		return 0, false
	}
	b := line[i+len(tsField):]
	var sec, frac, scale int64 = 0, 0, 1_000_000_000
	k, digits := 0, 0
	for ; k < len(b) && b[k] >= '0' && b[k] <= '9'; k++ {
		if digits++; digits > 12 {
			return 0, false
		}
		sec = sec*10 + int64(b[k]-'0')
	}
	if digits == 0 {
		return 0, false
	}
	if k < len(b) && b[k] == '.' {
		for k++; k < len(b) && b[k] >= '0' && b[k] <= '9'; k++ {
			if scale > 1 {
				scale /= 10
				frac += int64(b[k]-'0') * scale
			}
		}
	}
	if k < len(b) && (b[k] == 'e' || b[k] == 'E') {
		return 0, false
	}
	if sec == 0 && frac == 0 {
		return 0, false
	}
	return sec*1_000_000_000 + frac, true
}
