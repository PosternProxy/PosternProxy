package accesslog

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

// variant returns an access line for hostA at uri, changed by mutate.
func variant(t *testing.T, uri string, mutate func(fields, request map[string]any)) string {
	fields := accessFields(hostA, uri, baseTS)
	mutate(fields, fields["request"].(map[string]any))
	return encodeLine(t, fields)
}

func TestReadSkipsInvalidLines(t *testing.T) {
	path := livePath(t)
	appendLines(t, path,
		accessLine(t, hostA, "/valid/0", baseTS),
		`{"level":"info","ts":`,
		accessLine(t, hostA, "/valid/1", baseTS),
		variant(t, "/oversized", func(_, request map[string]any) {
			request["headers"] = map[string][]string{"User-Agent": {strings.Repeat("x", 300<<10)}}
		}),
		accessLine(t, hostA, "/valid/2", baseTS),
		variant(t, "/other-logger", func(fields, _ map[string]any) { fields["logger"] = "http.log.error" }),
		variant(t, "/status-low", func(fields, _ map[string]any) { fields["status"] = 99 }),
		variant(t, "/status-high", func(fields, _ map[string]any) { fields["status"] = 600 }),
		variant(t, "/negative-size", func(fields, _ map[string]any) { fields["size"] = -1 }),
		variant(t, "/negative-duration", func(fields, _ map[string]any) { fields["duration"] = -0.5 }),
		variant(t, "/bad-ip", func(_, request map[string]any) { request["client_ip"] = "not-an-ip" }),
		variant(t, "relative", func(_, _ map[string]any) {}),
		variant(t, "", func(_, _ map[string]any) {}),
		`[]`,
		`"handled request"`,
		``,
		accessLine(t, hostA, "/valid/3", baseTS),
	)
	partial := accessLine(t, hostA, "/partial", baseTS)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(partial); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	want := []string{"/valid/3", "/valid/2", "/valid/1", "/valid/0"}
	for _, limit := range []int{0, 1, 3} {
		got := walkOlder(t, path, Query{Hosts: []string{hostA}, Limit: limit})
		assertPaths(t, got, want)
	}
}

func TestPartialTrailingLineIsReadOnceComplete(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 3)...)
	partial := accessLine(t, hostA, "/partial", baseTS+3)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.WriteString(partial[:len(partial)/2]); err != nil {
		t.Fatal(err)
	}

	page := mustRead(t, path, Query{Hosts: []string{hostA}})
	assertPaths(t, pathsOf(page.Rows), seq(2, 0))

	if _, err := file.WriteString(partial[len(partial)/2:] + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	tail := mustRead(t, path, Query{Hosts: []string{hostA}, After: page.Newer})
	assertPaths(t, pathsOf(tail.Rows), []string{"/partial"})
}

func TestReadReturnsOnlyListedFields(t *testing.T) {
	path := livePath(t)
	const ts = 1797329770.4145925
	fields := accessFields("A.Example.Test:8443", "/orders?token=query-value-must-not-leak#fragment-must-not-leak", ts)
	request := fields["request"].(map[string]any)
	request["method"] = "POST"
	request["remote_ip"] = "198.51.100.77"
	request["remote_port"] = "51514"
	request["proto"] = "HTTP/1.1"
	request["headers"] = map[string][]string{
		"Authorization": {"Bearer header-value-must-not-leak"},
		"Cookie":        {"session=cookie-value-must-not-leak"},
		"User-Agent":    {"Go-http-client/1.1"},
	}
	fields["status"] = 201
	fields["size"] = 1234
	fields["user_id"] = "user-id-must-not-leak"
	fields["bytes_read"] = 4321
	fields["resp_headers"] = map[string][]string{"Set-Cookie": {"resp-header-must-not-leak"}}
	appendLines(t, path, encodeLine(t, fields))

	page := mustRead(t, path, Query{Hosts: []string{hostA}})
	if len(page.Rows) != 1 {
		t.Fatalf("rows = %+v, want one", page.Rows)
	}
	row := page.Rows[0]
	sec, frac := math.Modf(ts)
	wantTime := time.Unix(int64(sec), int64(frac*float64(time.Second)))
	if d := row.Time.Sub(wantTime); d < -time.Microsecond || d > time.Microsecond {
		t.Fatalf("time = %v, want %v", row.Time, wantTime)
	}
	if row.Host != hostA || row.Method != "POST" || row.Path != "/orders" || row.Status != 201 ||
		row.Bytes != 1234 || row.ClientIP != "203.0.113.10" {
		t.Fatalf("row = %+v", row)
	}
	if math.Abs(row.DurationMS-0.412) > 1e-6 {
		t.Fatalf("duration = %v ms, want 0.412", row.DurationMS)
	}

	body, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{
		"query-value-must-not-leak", "fragment-must-not-leak", "header-value-must-not-leak",
		"cookie-value-must-not-leak", "Go-http-client", "198.51.100.77", "51514",
		"user-id-must-not-leak", "4321", "resp-header-must-not-leak", "HTTP/1.1",
	} {
		if strings.Contains(string(body), leaked) {
			t.Fatalf("page carries %q: %s", leaked, body)
		}
	}
}

func TestReadStripsQueryAndRedactsSecretSegments(t *testing.T) {
	jwt := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0", "c2lnbmF0dXJlLXZhbHVl"}, ".")
	hex40 := strings.Repeat("0123456789", 4)[:30] + "abcdefabcd"
	// Built at run time so secret scanners do not flag the fixture.
	token := strings.Join([]string{"Zx8Kq2Lm", "9Pn4Rt7V", "w1Ys5Ab3"}, "")
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{"ordinary path", "/api/v1/users/42", "/api/v1/users/42"},
		{"query string", "/page?token=abc", "/page"},
		{"fragment", "/page#section", "/page"},
		{"query and fragment", "/page?a=1#b", "/page"},
		{"40 hex characters", "/files/" + hex40 + "/download", "/files/[redacted]/download"},
		{"JWT", "/auth/" + jwt, "/auth/[redacted]"},
		{"mixed token", "/reset/" + token, "/reset/[redacted]"},
		{"token before a query", "/reset/" + token + "?next=/home", "/reset/[redacted]"},
		{"word slug", "/blog/my-first-post-about-caddy-servers", "/blog/my-first-post-about-caddy-servers"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := livePath(t)
			appendLines(t, path, accessLine(t, hostA, tt.uri, baseTS))
			page := mustRead(t, path, Query{Hosts: []string{hostA}})
			assertPaths(t, pathsOf(page.Rows), []string{tt.want})
		})
	}
}

func TestReadClientAddressForms(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want string
	}{
		{"full IPv4", "203.0.113.10", "203.0.113.10"},
		{"masked IPv4", "203.0.113.0", "203.0.113.0"},
		{"IPv4-mapped IPv6", "::ffff:203.0.113.10", "203.0.113.10"},
		{"IPv6", "2001:db8::1", "2001:db8::1"},
		{"masked IPv6", "2001:db8:abcd::", "2001:db8:abcd::"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := livePath(t)
			appendLines(t, path, variant(t, "/ip", func(_, request map[string]any) { request["client_ip"] = tt.ip }))
			page := mustRead(t, path, Query{Hosts: []string{hostA}})
			if len(page.Rows) != 1 || page.Rows[0].ClientIP != tt.want {
				t.Fatalf("rows = %+v, want client %q", page.Rows, tt.want)
			}
		})
	}
}

func TestReadMaxAgeDropsOldRows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LogFileName)
	now := time.Unix(int64(baseTS), 0)
	aged := func(from, to int, age time.Duration) []string {
		var lines []string
		for i := from; i < to; i++ {
			lines = append(lines, accessLine(t, hostA, rowPath(i), baseTS-age.Seconds()+float64(i)))
		}
		return lines
	}
	writeRolled(t, dir, "2026-12-15T08-00-00.000", aged(0, 10, 10*day)...)
	appendLines(t, path, aged(10, 15, 8*day)...)
	appendLines(t, path, aged(15, 20, day)...)

	for _, limit := range []int{0, 3} {
		got := walkOlder(t, path, Query{Hosts: []string{hostA}, Limit: limit, MaxAge: 7 * day, Now: now})
		assertPaths(t, got, seq(19, 15))
	}
	all := walkOlder(t, path, Query{Hosts: []string{hostA}, Now: now})
	assertPaths(t, all, seq(19, 0))
}

func TestPagesStayWithinByteLimit(t *testing.T) {
	path := livePath(t)
	start := mustRead(t, path, Query{Hosts: []string{hostA}})
	long := strings.Repeat("/abcdefgh", 280)
	var lines, written []string
	for i := range 600 {
		lines = append(lines, accessLine(t, hostA, rowPath(i)+long, baseTS+float64(i)))
		written = append(written, rowPath(i)+long)
	}
	appendLines(t, path, lines...)

	checkSize := func(page Page) {
		t.Helper()
		body, err := json.Marshal(page.Rows)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > PageByteLimit {
			t.Fatalf("page rows encode to %d bytes, limit %d", len(body), PageByteLimit)
		}
	}

	q := Query{Hosts: []string{hostA}}
	var older []string
	for pages := 0; ; pages++ {
		if pages == maxWalked {
			t.Fatal("older walk did not end")
		}
		page := mustRead(t, path, q)
		checkSize(page)
		if pages == 0 && (len(page.Rows) == 0 || len(page.Rows) >= PageRowLimit) {
			t.Fatalf("first page has %d rows; the byte limit should end it early", len(page.Rows))
		}
		older = append(older, pathsOf(page.Rows)...)
		if page.Older == "" {
			break
		}
		q.Before = page.Older
	}
	newestFirst := slices.Clone(written)
	slices.Reverse(newestFirst)
	assertPaths(t, older, newestFirst)

	q = Query{Hosts: []string{hostA}, After: start.Newer}
	var newer []string
	for pages := 0; len(newer) < 600; pages++ {
		if pages == maxWalked {
			t.Fatal("newer walk did not end")
		}
		page := mustRead(t, path, q)
		checkSize(page)
		if len(page.Rows) == 0 {
			break
		}
		newer = append(newer, pathsOf(page.Rows)...)
		q.After = page.Newer
	}
	assertPaths(t, newer, written)
}

func TestReadScanAndMemoryAreBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a 40 MiB log")
	}
	path := livePath(t)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(file, 1<<20)
	if _, err := w.WriteString(accessLine(t, hostA, "/found", baseTS) + "\n"); err != nil {
		t.Fatal(err)
	}
	other := variant(t, "/other", func(_, request map[string]any) {
		request["host"] = hostB
		request["headers"] = map[string][]string{"User-Agent": {strings.Repeat("u", 16<<10)}}
	}) + "\n"
	const fileSize = 40 << 20
	for written := 0; written < fileSize; written += len(other) {
		if _, err := w.WriteString(other); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	q := Query{Hosts: []string{hostA}}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	page, err := Read(path, q)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 8<<20 {
		t.Fatalf("one read of a %d MiB log allocated %d bytes", fileSize>>20, allocated)
	}

	for pages := 0; ; pages++ {
		if pages == 10 {
			t.Fatal("row not found after 10 pages")
		}
		if len(page.Rows) > 0 {
			assertPaths(t, pathsOf(page.Rows), []string{"/found"})
			return
		}
		if page.Older == "" {
			t.Fatal("empty page ended the walk before the matching row")
		}
		q.Before = page.Older
		if page, err = Read(path, q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadOrdersByFilePositionNotTimestamp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LogFileName)
	writeRolled(t, dir, "2026-12-15T08-00-00.000",
		accessLine(t, hostA, "/rolled-late", baseTS+1000),
		accessLine(t, hostA, "/rolled-early", baseTS-1000),
	)
	start := mustRead(t, path, Query{Hosts: []string{hostA}})
	appendLines(t, path,
		accessLine(t, hostA, "/first", baseTS+100),
		accessLine(t, hostA, "/second", baseTS),
		accessLine(t, hostA, "/third", baseTS+50),
	)

	got := walkOlder(t, path, Query{Hosts: []string{hostA}})
	assertPaths(t, got, []string{"/third", "/second", "/first", "/rolled-early", "/rolled-late"})

	tail := mustRead(t, path, Query{Hosts: []string{hostA}, After: start.Newer})
	assertPaths(t, pathsOf(tail.Rows), []string{"/first", "/second", "/third"})
}
