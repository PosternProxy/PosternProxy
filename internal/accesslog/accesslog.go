// Package accesslog reads the per-server access log each server's Caddy
// writes for hosts that opted in. The controller reads its own server's file
// and agents read theirs, with the same reader, so a page from the
// controller's server and a page from an edge are built the same way.
package accesslog

import (
	"errors"
	"time"

	"github.com/posternproxy/posternproxy/internal/logtail"
	"github.com/posternproxy/posternproxy/internal/waf"
)

const (
	// LogFileName is the live access log. Rolled files sit beside it as
	// access-<timestamp>.log (Caddy may add a suffix before ".log").
	LogFileName = "access.log"
	// EnvLog overrides the log file path for the controller and the agent.
	EnvLog = "POSTERNPROXY_ACCESS_LOG"
	// LoggerName is the Caddy logger the access sink includes.
	LoggerName = "http.log.access.posternproxy"

	// PageRowLimit is the most rows one page carries.
	PageRowLimit = 500
	// PageByteLimit bounds the JSON encoding of one page's rows.
	PageByteLimit = 1 << 20
	// ScanByteLimit is the most log bytes one Read examines. A page that
	// stops here carries an Older (or Newer) cursor to continue from.
	ScanByteLimit = 32 << 20
)

var (
	// ErrInvalidCursor is returned for a cursor this package did not issue.
	ErrInvalidCursor = errors.New("invalid access-log cursor")
	// ErrInvalidQuery is returned when both Before and After are set.
	ErrInvalidQuery = errors.New("invalid access-log query")
)

// Row is one access-log record, re-validated after it is read. Path has no
// query string and secret-looking segments are redacted. ClientIP is the
// trusted client address, or its masked form when masking was on.
type Row struct {
	Time       time.Time `json:"time"`
	Host       string    `json:"host"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	DurationMS float64   `json:"duration_ms"`
	Bytes      int64     `json:"bytes"`
	ClientIP   string    `json:"client_ip"`
}

// Cursor is an opaque position in a server's access log that stays valid
// when the live file is rolled.
type Cursor string

// Query selects one page.
type Query struct {
	// Hosts limits rows to these host names (lower case, no port). Empty
	// means every host on the server.
	Hosts []string
	// Before pages to older rows, newest first. After pages to newer rows,
	// oldest first (live tail). Neither gives the newest page. Both is
	// ErrInvalidQuery.
	Before Cursor
	After  Cursor
	// Limit is the most rows; values outside 1..PageRowLimit mean
	// PageRowLimit.
	Limit int
	// MaxAge drops rows older than Now-MaxAge. Zero keeps every row.
	MaxAge time.Duration
	// Now is the reference time for MaxAge; zero means time.Now().
	Now time.Time
}

// Page is one page of rows. Newest-first pages (no cursor, or Before) list
// rows newest first; After pages list them oldest first.
type Page struct {
	Rows []Row `json:"rows"`
	// Older continues to older rows; empty when the oldest data was reached.
	Older Cursor `json:"older,omitempty"`
	// Newer continues to rows written after this page; always set.
	Newer Cursor `json:"newer"`
}

var paths = logtail.Paths{Env: EnvLog, RemoteDir: waf.RemoteLogDir, FileName: LogFileName}

// RemoteLogPath is the path baked into config for a remote server.
var RemoteLogPath = paths.Remote()

// ControllerLogPath is the file the controller's own Caddy writes.
func ControllerLogPath(dataDir string) string { return paths.Controller(dataDir) }

// AgentLogPath is the file a remote agent reads.
func AgentLogPath() string { return paths.Agent() }

// AlignLogPath rewrites the baked remote path when the agent uses another
// file.
func AlignLogPath(config []byte, localPath string) []byte { return paths.Align(config, localPath) }
