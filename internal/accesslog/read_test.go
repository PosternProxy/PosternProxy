package accesslog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Lines below follow the records the pinned Caddy wrote in the access-log
// encoder trial: one JSON object per line under the posternproxy access
// logger, with ts and duration in seconds. Rolled files sit beside the live
// file as access-<timestamp>-size.log; the timestamp in the name orders them.

const (
	baseTS    = 1_797_329_770.0
	hostA     = "a.example.test"
	hostB     = "b.example.test"
	maxWalked = 2000
)

func accessFields(host, uri string, ts float64) map[string]any {
	return map[string]any{
		"level":  "info",
		"ts":     ts,
		"logger": LoggerName,
		"msg":    "handled request",
		"request": map[string]any{
			"client_ip": "203.0.113.10",
			"method":    "GET",
			"host":      host,
			"uri":       uri,
		},
		"duration": 0.000412,
		"size":     9,
		"status":   200,
	}
}

func encodeLine(t *testing.T, fields map[string]any) string {
	t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func accessLine(t *testing.T, host, uri string, ts float64) string {
	return encodeLine(t, accessFields(host, uri, ts))
}

func rowPath(i int) string { return fmt.Sprintf("/n/%04d", i) }

// numbered returns lines for host with paths rowPath(from)..rowPath(to-1),
// one second apart.
func numbered(t *testing.T, host string, from, to int) []string {
	var lines []string
	for i := from; i < to; i++ {
		lines = append(lines, accessLine(t, host, rowPath(i), baseTS+float64(i)))
	}
	return lines
}

// seq lists rowPath(first)..rowPath(last), counting down when first > last.
func seq(first, last int) []string {
	var paths []string
	step := 1
	if first > last {
		step = -1
	}
	for i := first; ; i += step {
		paths = append(paths, rowPath(i))
		if i == last {
			return paths
		}
	}
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := file.WriteString(line + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func rolledName(stamp string) string { return "access-" + stamp + "-size.log" }

func writeRolled(t *testing.T, dir, stamp string, lines ...string) string {
	t.Helper()
	path := filepath.Join(dir, rolledName(stamp))
	appendLines(t, path, lines...)
	return path
}

// roll does what Caddy does when the live file reaches its size limit.
func roll(t *testing.T, live, stamp string) {
	t.Helper()
	if err := os.Rename(live, filepath.Join(filepath.Dir(live), rolledName(stamp))); err != nil {
		t.Fatal(err)
	}
}

func livePath(t *testing.T) string { return filepath.Join(t.TempDir(), LogFileName) }

func mustRead(t *testing.T, path string, q Query) Page {
	t.Helper()
	page, err := Read(path, q)
	if err != nil {
		t.Fatalf("Read(%+v): %v", q, err)
	}
	return page
}

func pathsOf(rows []Row) []string {
	paths := make([]string, 0, len(rows))
	for _, row := range rows {
		paths = append(paths, row.Path)
	}
	return paths
}

// walkOlder follows Older from q until it is empty and returns every path seen.
func walkOlder(t *testing.T, path string, q Query) []string {
	t.Helper()
	var paths []string
	for range maxWalked {
		page := mustRead(t, path, q)
		paths = append(paths, pathsOf(page.Rows)...)
		if page.Older == "" {
			return paths
		}
		q.Before = page.Older
	}
	t.Fatalf("walk did not end after %d pages; %d rows so far", maxWalked, len(paths))
	return nil
}

func assertPaths(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("paths:\n got %d %v\nwant %d %v", len(got), got, len(want), want)
	}
}

func TestReadMissingLogReturnsEmptyPageWithUsableNewer(t *testing.T) {
	path := livePath(t)
	page := mustRead(t, path, Query{Hosts: []string{hostA}})
	if len(page.Rows) != 0 || page.Older != "" {
		t.Fatalf("page for a missing log = %+v, want no rows and no Older", page)
	}
	if page.Newer == "" {
		t.Fatal("Newer is empty; it is always set")
	}

	appendLines(t, path, numbered(t, hostA, 0, 3)...)
	tail := mustRead(t, path, Query{Hosts: []string{hostA}, After: page.Newer})
	assertPaths(t, pathsOf(tail.Rows), seq(0, 2))
}

func TestReadNewestPageFiltersHostsAndCapsLimit(t *testing.T) {
	path := livePath(t)
	type written struct{ host, path string }
	var all []written
	var lines []string
	for i := range 700 {
		host, header := hostA, hostA
		switch {
		case i%3 == 2:
			host, header = hostB, hostB
		case i%5 == 0:
			header = "A.Example.Test:8443"
		case i%7 == 0:
			header = "c.example.test"
			host = header
		}
		lines = append(lines, accessLine(t, header, rowPath(i), baseTS+float64(i)))
		all = append(all, written{host, rowPath(i)})
	}
	appendLines(t, path, lines...)
	want := func(hosts []string, limit int) []string {
		var paths []string
		for i := len(all) - 1; i >= 0 && len(paths) < limit; i-- {
			if len(hosts) == 0 || slices.Contains(hosts, all[i].host) {
				paths = append(paths, all[i].path)
			}
		}
		return paths
	}

	tests := []struct {
		name      string
		hosts     []string
		limit     int
		wantLimit int
	}{
		{"one host", []string{hostA}, 20, 20},
		{"other host", []string{hostB}, 20, 20},
		{"two hosts", []string{hostA, hostB}, 30, 30},
		{"every host", nil, 25, 25},
		{"limit one", []string{hostA}, 1, 1},
		{"limit zero means the page limit", nil, 0, PageRowLimit},
		{"negative limit means the page limit", nil, -1, PageRowLimit},
		{"limit above the page limit is capped", nil, PageRowLimit + 1, PageRowLimit},
		{"fewer rows than the limit", []string{hostB}, 0, PageRowLimit},
		{"unknown host", []string{"unknown.example.test"}, 10, 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			page := mustRead(t, path, Query{Hosts: tt.hosts, Limit: tt.limit})
			assertPaths(t, pathsOf(page.Rows), want(tt.hosts, tt.wantLimit))
			for _, row := range page.Rows {
				if len(tt.hosts) > 0 && !slices.Contains(tt.hosts, row.Host) {
					t.Fatalf("row for host %q returned for %v", row.Host, tt.hosts)
				}
			}
			if page.Newer == "" {
				t.Fatal("Newer is empty")
			}
		})
	}
}

func TestReadNormalizesHostCaseAndPort(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, accessLine(t, "A.Example.Test:8443", "/upper", baseTS))
	page := mustRead(t, path, Query{Hosts: []string{hostA}})
	if len(page.Rows) != 1 || page.Rows[0].Host != hostA {
		t.Fatalf("rows = %+v, want one row with host %q", page.Rows, hostA)
	}
}

func TestReadOlderPagesWalkWithoutGapsOrDuplicates(t *testing.T) {
	for _, limit := range []int{1, 7, 25, 100, 0} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			path := livePath(t)
			var lines []string
			for i := range 100 {
				lines = append(lines, accessLine(t, hostA, rowPath(i), baseTS+float64(i)), accessLine(t, hostB, "/other", baseTS+float64(i)))
			}
			appendLines(t, path, lines...)
			got := walkOlder(t, path, Query{Hosts: []string{hostA}, Limit: limit})
			assertPaths(t, got, seq(99, 0))
		})
	}
}

func TestReadOlderPagesCrossIntoRolledFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LogFileName)
	// Interleave another host so page boundaries fall between files.
	mixed := func(from, to int) []string {
		var lines []string
		for i, line := range numbered(t, hostA, from, to) {
			lines = append(lines, line, accessLine(t, hostB, "/other", baseTS+float64(from+i)))
		}
		return lines
	}
	oldest := writeRolled(t, dir, "2026-12-15T08-00-00.000", mixed(0, 23)...)
	middle := writeRolled(t, dir, "2026-12-15T09-30-00.000", mixed(23, 40)...)
	writeRolled(t, dir, "2026-12-15T10-16-23.620", mixed(40, 61)...)
	appendLines(t, path, mixed(61, 75)...)
	// A compressed roll is not read, whatever it holds.
	appendLines(t, filepath.Join(dir, rolledName("2026-12-15T07-00-00.000")+".gz"), accessLine(t, hostA, "/compressed", baseTS-1))
	// The name orders rolled files, not the modification time.
	now := time.Now()
	if err := os.Chtimes(oldest, now, now); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(middle, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	for _, limit := range []int{1, 6, 14, 0} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			got := walkOlder(t, path, Query{Hosts: []string{hostA}, Limit: limit})
			assertPaths(t, got, seq(74, 0))
		})
	}
}

func TestCursorsSurviveRotation(t *testing.T) {
	tests := []struct {
		name               string
		appendedBeforeRoll int
		rolls              int
	}{
		{"rows written after the cursor, then one roll", 3, 1},
		{"nothing written before the roll", 0, 1},
		{"two rolls", 2, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, LogFileName)
			appendLines(t, path, numbered(t, hostA, 0, 20)...)
			first := mustRead(t, path, Query{Hosts: []string{hostA}, Limit: 5})
			assertPaths(t, pathsOf(first.Rows), seq(19, 15))

			next := 20
			appendLines(t, path, numbered(t, hostA, next, next+tt.appendedBeforeRoll)...)
			next += tt.appendedBeforeRoll
			for r := range tt.rolls {
				roll(t, path, fmt.Sprintf("2026-12-15T1%d-00-00.000", r))
				appendLines(t, path, numbered(t, hostA, next, next+4)...)
				next += 4
			}

			older := walkOlder(t, path, Query{Hosts: []string{hostA}, Limit: 4, Before: first.Older})
			assertPaths(t, older, seq(14, 0))

			newer := mustRead(t, path, Query{Hosts: []string{hostA}, After: first.Newer})
			assertPaths(t, pathsOf(newer.Rows), seq(20, next-1))
		})
	}
}

func TestAfterCursorSurvivesTruncation(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 50)...)
	page := mustRead(t, path, Query{Hosts: []string{hostA}, Limit: 5})

	// Rewrite the live file shorter than the cursor's position.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	appendLines(t, path, numbered(t, hostA, 100, 103)...)

	tail := mustRead(t, path, Query{Hosts: []string{hostA}, After: page.Newer})
	assertPaths(t, pathsOf(tail.Rows), seq(100, 102))
	if tail.Newer == "" {
		t.Fatal("Newer is empty after truncation")
	}
	appendLines(t, path, numbered(t, hostA, 103, 104)...)
	next := mustRead(t, path, Query{Hosts: []string{hostA}, After: tail.Newer})
	assertPaths(t, pathsOf(next.Rows), seq(103, 103))

	if _, err := Read(path, Query{Hosts: []string{hostA}, Before: page.Older}); err != nil {
		t.Fatalf("Before cursor after truncation: %v", err)
	}
}

func TestBeforeCursorIntoDeletedRolledFile(t *testing.T) {
	tests := []struct {
		name       string
		deleteAll  bool
		wantOldest []string
	}{
		{"older data remains", false, seq(9, 0)},
		{"no older data remains", true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, LogFileName)
			oldest := writeRolled(t, dir, "2026-12-15T08-00-00.000", numbered(t, hostA, 0, 10)...)
			middle := writeRolled(t, dir, "2026-12-15T09-00-00.000", numbered(t, hostA, 10, 20)...)
			appendLines(t, path, numbered(t, hostA, 20, 30)...)

			q := Query{Hosts: []string{hostA}, Limit: 5}
			var seen []string
			for range 3 {
				page := mustRead(t, path, q)
				seen = append(seen, pathsOf(page.Rows)...)
				q.Before = page.Older
			}
			assertPaths(t, seen, seq(29, 15))

			removed := []string{middle}
			if tt.deleteAll {
				removed = append(removed, oldest)
			}
			for _, name := range removed {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}

			rest := walkOlder(t, path, q)
			// Rows still on disk may follow; none may repeat or come from
			// the deleted file.
			if tt.deleteAll && len(rest) != 0 {
				t.Fatalf("rows after every older file was deleted: %v", rest)
			}
			if !tt.deleteAll && len(rest) != 0 {
				assertPaths(t, rest, tt.wantOldest)
			}
		})
	}
}

func TestAfterReturnsOnlyNewRowsOldestFirst(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 10)...)
	first := mustRead(t, path, Query{Hosts: []string{hostA}})
	q := Query{Hosts: []string{hostA}, After: first.Newer}

	idle := mustRead(t, path, q)
	if len(idle.Rows) != 0 || idle.Newer == "" {
		t.Fatalf("tail with nothing new = %+v, want no rows and a Newer cursor", idle)
	}

	appendLines(t, path, numbered(t, hostA, 10, 13)...)
	q.After = idle.Newer
	page := mustRead(t, path, q)
	assertPaths(t, pathsOf(page.Rows), seq(10, 12))

	appendLines(t, path, accessLine(t, hostB, "/other", baseTS+13))
	q.After = page.Newer
	other := mustRead(t, path, q)
	if len(other.Rows) != 0 {
		t.Fatalf("tail returned another host's rows: %+v", other.Rows)
	}

	appendLines(t, path, numbered(t, hostA, 13, 18)...)
	q.After, q.Limit = other.Newer, 2
	batch := mustRead(t, path, q)
	assertPaths(t, pathsOf(batch.Rows), seq(13, 14))
	q.After, q.Limit = batch.Newer, 0
	rest := mustRead(t, path, q)
	assertPaths(t, pathsOf(rest.Rows), seq(15, 17))

	q.After = rest.Newer
	if again := mustRead(t, path, q); len(again.Rows) != 0 {
		t.Fatalf("rows read twice: %v", pathsOf(again.Rows))
	}
}

func TestReadRejectsInvalidQueries(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 10)...)
	page := mustRead(t, path, Query{Hosts: []string{hostA}, Limit: 3})
	if page.Older == "" || page.Newer == "" {
		t.Fatalf("cursors = %q/%q, want both set", page.Older, page.Newer)
	}

	if _, err := Read(path, Query{Before: page.Older, After: page.Newer}); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("Before and After: err = %v, want ErrInvalidQuery", err)
	}

	garbage := []Cursor{
		"xyz",
		"not a cursor",
		"\x00",
		page.Older + "!",
		"!" + page.Newer,
		Cursor(strings.Repeat("A", 64<<10)),
	}
	for _, cursor := range garbage {
		name := string(cursor)
		if len(name) > 20 {
			name = name[:20]
		}
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			if _, err := Read(path, Query{Before: cursor}); !errors.Is(err, ErrInvalidCursor) {
				t.Fatalf("Before: err = %v, want ErrInvalidCursor", err)
			}
			if _, err := Read(path, Query{After: cursor}); !errors.Is(err, ErrInvalidCursor) {
				t.Fatalf("After: err = %v, want ErrInvalidCursor", err)
			}
		})
	}

	empty := mustRead(t, path, Query{Hosts: []string{hostA}, Before: "", After: "", Limit: 3})
	assertPaths(t, pathsOf(empty.Rows), seq(9, 7))
}
