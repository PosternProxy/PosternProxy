package accesslog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/posternproxy/posternproxy/internal/logtail"
)

// A cursor names a file by a signature of its first line, so it still finds
// the file after Caddy renames the live log to a rolled one, plus a byte
// offset and the time of the row at that boundary. The time is used only
// when the file is gone (deleted by retention, or the live file rewritten).
// The check digits reject cursors that were not issued here.
type cursorData struct {
	sig string // empty: no complete line existed anywhere
	off int64
	ts  int64 // Unix nanoseconds; 0 when unknown
}

const (
	cursorVersion = "1"
	maxCursorLen  = 128
	sigBytes      = 4096
)

func (c cursorData) encode() Cursor {
	sig := c.sig
	if sig == "" {
		sig = "-"
	}
	body := cursorVersion + "." + sig + "." + strconv.FormatInt(c.off, 10) + "." + strconv.FormatInt(c.ts, 10)
	return Cursor(body + "." + check(body))
}

func decodeCursor(c Cursor) (cursorData, error) {
	s := string(c)
	if len(s) > maxCursorLen {
		return cursorData{}, ErrInvalidCursor
	}
	parts := strings.Split(s, ".")
	if len(parts) != 5 || parts[0] != cursorVersion || check(strings.Join(parts[:4], ".")) != parts[4] {
		return cursorData{}, ErrInvalidCursor
	}
	off, err1 := strconv.ParseInt(parts[2], 10, 64)
	ts, err2 := strconv.ParseInt(parts[3], 10, 64)
	sig := parts[1]
	if err1 != nil || err2 != nil || off < 0 || ts < 0 || (sig != "-" && !isSig(sig)) {
		return cursorData{}, ErrInvalidCursor
	}
	if sig == "-" {
		sig = ""
	}
	return cursorData{sig: sig, off: off, ts: ts}, nil
}

func check(body string) string {
	sum := sha256.Sum256([]byte("posternproxy-access-log-cursor|" + body))
	return hex.EncodeToString(sum[:4])
}

func isSig(s string) bool {
	if len(s) != 16 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// logFile is one file of the log, oldest first; the live file is last.
type logFile struct {
	path string
	size int64
	sig  string
}

// listFiles returns the rolled files ordered by the timestamp in their names,
// then the live file. Compressed and unrelated files are ignored.
func listFiles(live string) ([]logFile, error) {
	dir, name := filepath.Split(live)
	ext := filepath.Ext(name)
	prefix := strings.TrimSuffix(name, ext) + "-"
	entries, err := os.ReadDir(filepath.Clean(dir + "."))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rolled []string
	for _, e := range entries {
		n := e.Name()
		rest := strings.TrimPrefix(n, prefix)
		if rest == n || !strings.HasSuffix(n, ext) || rest == "" || rest[0] < '0' || rest[0] > '9' || !e.Type().IsRegular() {
			continue
		}
		rolled = append(rolled, filepath.Join(dir, n))
	}
	sort.Strings(rolled)
	var files []logFile
	for _, p := range append(rolled, live) {
		f, ok, err := statFile(p)
		if err != nil {
			return nil, err
		}
		if ok {
			files = append(files, f)
		}
	}
	return files, nil
}

func statFile(path string) (logFile, bool, error) {
	if err := logtail.RejectSymlink(path); err != nil {
		return logFile{}, false, err
	}
	f, err := os.Open(path) // #nosec G304 -- the configured access log or a rolled file beside it
	if errors.Is(err, os.ErrNotExist) {
		return logFile{}, false, nil
	}
	if err != nil {
		return logFile{}, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return logFile{}, false, err
	}
	head := make([]byte, min(info.Size(), sigBytes))
	n, _ := f.ReadAt(head, 0)
	head = head[:n]
	sig := ""
	if i := bytes.IndexByte(head, '\n'); i >= 0 {
		sig = signature(head[:i])
	} else if len(head) == sigBytes {
		sig = signature(head)
	}
	return logFile{path: path, size: info.Size(), sig: sig}, true, nil
}

func signature(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// find returns the file a cursor names, if it still holds the offset.
func find(files []logFile, c cursorData) (int, bool) {
	if c.sig == "" {
		return 0, false
	}
	for i := len(files) - 1; i >= 0; i-- {
		if files[i].sig == c.sig && c.off <= files[i].size {
			return i, true
		}
	}
	return 0, false
}
