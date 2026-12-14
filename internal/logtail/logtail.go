// Package logtail follows a Caddy JSON log file that another process appends
// to. A byte offset stored beside the log advances only after the caller has
// delivered what it read, so a crash re-reads rather than loses records.
package logtail

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LineLimit is the most complete lines one Consume call examines.
const LineLimit = 100

const maxLogLine = 256 * 1024

// Consume reads complete lines after offset and returns at most limit parsed
// records. next is the offset after the lines examined, including skipped
// lines. A trailing partial line is left for the next read. A file shorter
// than offset is read from the start, and a missing file returns offset.
func Consume[T any](path string, offset int64, limit int, parse func(string, time.Time) (T, bool)) ([]T, int64, error) {
	if limit < 1 || limit > LineLimit {
		limit = LineLimit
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
	records := make([]T, 0, limit)
	pos := offset
	now := time.Now().UTC()
	for examined := 0; examined < LineLimit && len(records) < limit; examined++ {
		text, complete, n, err := readLogicalLine(reader)
		if !complete {
			if err != nil && !errors.Is(err, io.EOF) {
				return records, pos, err
			}
			break
		}
		pos += int64(n)
		if text != "" {
			if record, ok := parse(text, now); ok {
				records = append(records, record)
			}
		}
	}
	return records, pos, nil
}

func openLog(path string) (*os.File, int64, error) {
	if err := RejectSymlink(path); err != nil {
		return nil, 0, err
	}
	file, err := os.Open(path) // #nosec G304 -- path is a configured Caddy log, not request input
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
// must be read again later. A line longer than maxLogLine is discarded once
// its newline arrives.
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

// ReadOffset returns the last consumed byte offset stored beside the log. A
// missing or unreadable value reads as zero.
func ReadOffset(logPath string) (int64, error) {
	pos := offsetPath(logPath)
	if err := RejectSymlink(pos); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(pos) // #nosec G304 -- path is the offset file beside a configured log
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

// WriteOffset stores offset beside the log, mode 0600, replacing it
// atomically.
func WriteOffset(logPath string, offset int64) error {
	if offset < 0 {
		return fmt.Errorf("negative log offset")
	}
	pos := offsetPath(logPath)
	if err := RejectSymlink(pos); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(pos), ".log-pos-*")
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

// RejectSymlink refuses a path that is a symlink or a directory. A missing
// path is allowed.
func RejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return fmt.Errorf("log path is not a regular file")
	}
	return nil
}

// ValidPath reports whether path can be embedded in generated Caddy JSON.
func ValidPath(path string) error {
	if strings.TrimSpace(path) == "" || strings.ContainsAny(path, "\"\\\r\n") {
		return fmt.Errorf("log path cannot be quoted safely")
	}
	return nil
}

// Paths names one log: the environment variable that overrides it, the
// installer directory used on servers, and the file name.
type Paths struct {
	Env       string
	RemoteDir string
	FileName  string
}

// Remote is the path baked into configuration for a remote server.
func (p Paths) Remote() string {
	return p.RemoteDir + "/" + p.FileName
}

// Controller is the file the controller's own Caddy writes. The environment
// override wins; otherwise the installer directory when this process can
// write it, and the data directory otherwise.
func (p Paths) Controller(dataDir string) string {
	if v := strings.TrimSpace(os.Getenv(p.Env)); v != "" {
		return filepath.ToSlash(v)
	}
	if dirWritable(p.RemoteDir) {
		return p.Remote()
	}
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "data"
	}
	return filepath.ToSlash(filepath.Join(dataDir, p.FileName))
}

// Agent is the file a remote agent reads.
func (p Paths) Agent() string {
	if v := strings.TrimSpace(os.Getenv(p.Env)); v != "" {
		return filepath.ToSlash(v)
	}
	return p.Remote()
}

// Align rewrites the baked remote path in config when the agent uses another
// file. An unsafe replacement leaves config unchanged.
func (p Paths) Align(config []byte, localPath string) []byte {
	to := filepath.ToSlash(strings.TrimSpace(localPath))
	if to == "" || to == p.Remote() || ValidPath(to) != nil {
		return config
	}
	return bytes.ReplaceAll(config, []byte(p.Remote()), []byte(to))
}

func dirWritable(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	file, err := os.CreateTemp(dir, ".log-write-*")
	if err != nil {
		return false
	}
	name := file.Name()
	closeErr := file.Close()
	removeErr := os.Remove(name)
	return closeErr == nil && removeErr == nil
}

// Timestamp converts a Caddy "ts" value to UTC, using now when it is missing
// or not a finite positive number.
func Timestamp(ts float64, now time.Time) time.Time {
	if ts <= 0 || math.IsNaN(ts) || math.IsInf(ts, 0) {
		return now.UTC()
	}
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC()
}
