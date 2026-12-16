package accesslog

import (
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestAnswerBuildsTheSamePageAsRead(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 10)...)
	appendLines(t, path, numbered(t, hostB, 10, 12)...)
	now := time.Unix(int64(baseTS)+60, 0)

	got, err := Answer(path, Request{Hosts: []string{hostA}, Limit: 3}, now)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	want := mustRead(t, path, Query{Hosts: []string{hostA}, Limit: 3, Now: now})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Answer page = %+v\nRead page = %+v", got, want)
	}
	assertPaths(t, pathsOf(got.Rows), seq(9, 7))

	older, err := Answer(path, Request{Hosts: []string{hostA}, Before: got.Older, Limit: 3}, now)
	if err != nil {
		t.Fatalf("Answer(Before): %v", err)
	}
	assertPaths(t, pathsOf(older.Rows), seq(6, 4))

	appendLines(t, path, numbered(t, hostA, 12, 14)...)
	newer, err := Answer(path, Request{Hosts: []string{hostA}, After: got.Newer}, now)
	if err != nil {
		t.Fatalf("Answer(After): %v", err)
	}
	assertPaths(t, pathsOf(newer.Rows), seq(12, 13))
}

func TestAnswerAppliesTheServerAgeLimitInDays(t *testing.T) {
	path := livePath(t)
	now := time.Unix(int64(baseTS), 0)
	var lines []string
	for i := 0; i < 4; i++ {
		lines = append(lines, accessLine(t, hostA, rowPath(i), baseTS-(10*day).Seconds()+float64(i)))
	}
	for i := 4; i < 7; i++ {
		lines = append(lines, accessLine(t, hostA, rowPath(i), baseTS-day.Seconds()+float64(i)))
	}
	appendLines(t, path, lines...)

	limited, err := Answer(path, Request{Hosts: []string{hostA}, MaxAgeDays: 7}, now)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	assertPaths(t, pathsOf(limited.Rows), seq(6, 4))

	all, err := Answer(path, Request{Hosts: []string{hostA}}, now)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	assertPaths(t, pathsOf(all.Rows), seq(6, 0))
}

func TestAnswerMatchesWildcardHosts(t *testing.T) {
	path := livePath(t)
	appendLines(t, path,
		accessLine(t, "a.wild.example.test", "/one-label", baseTS),
		accessLine(t, "wild.example.test", "/apex", baseTS+1),
		accessLine(t, "a.b.wild.example.test", "/two-labels", baseTS+2),
		accessLine(t, "other.example.test", "/other", baseTS+3),
		accessLine(t, "B.Wild.Example.Test:8443", "/upper-with-port", baseTS+4),
	)
	page, err := Answer(path, Request{Hosts: []string{"*.wild.example.test"}}, time.Unix(int64(baseTS)+60, 0))
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	assertPaths(t, pathsOf(page.Rows), []string{"/upper-with-port", "/one-label"})

	mixed, err := Answer(path, Request{Hosts: []string{"*.wild.example.test", "other.example.test"}}, time.Unix(int64(baseTS)+60, 0))
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	assertPaths(t, pathsOf(mixed.Rows), []string{"/upper-with-port", "/other", "/one-label"})
}

func TestAnswerRejectsInvalidCursorsAndQueries(t *testing.T) {
	path := livePath(t)
	appendLines(t, path, numbered(t, hostA, 0, 5)...)
	now := time.Unix(int64(baseTS)+60, 0)
	first, err := Answer(path, Request{Hosts: []string{hostA}, Limit: 2}, now)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	if first.Older == "" || first.Newer == "" {
		t.Fatalf("cursors = %q/%q, want both", first.Older, first.Newer)
	}
	if _, err := Answer(path, Request{Before: "not a cursor"}, now); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("garbage Before: err = %v, want ErrInvalidCursor", err)
	}
	if _, err := Answer(path, Request{After: first.Newer + "x"}, now); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("tampered After: err = %v, want ErrInvalidCursor", err)
	}
	if _, err := Answer(path, Request{Before: first.Older, After: first.Newer}, now); !errors.Is(err, ErrInvalidQuery) {
		t.Fatalf("Before and After: err = %v, want ErrInvalidQuery", err)
	}
}

func TestHostMatches(t *testing.T) {
	tests := []struct {
		pattern, host string
		want          bool
	}{
		{"a.example.com", "a.example.com", true},
		{"a.example.com", "b.example.com", false},
		{"example.com", "a.example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "aexample.com", false},
		{"*.example.com", "a.example.com.evil.test", false},
		{"*.example.com", ".example.com", false},
		{"*.example.com", "", false},
		{"", "", false},
		{"*", "example.com", false},
	}
	for _, tt := range tests {
		if got := HostMatches(tt.pattern, tt.host); got != tt.want {
			t.Errorf("HostMatches(%q, %q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
		}
	}
}

func wireRow() Row {
	return Row{
		Time:       time.Unix(int64(baseTS), 0).UTC(),
		Host:       hostA,
		Method:     "GET",
		Path:       "/page",
		Status:     200,
		DurationMS: 0.412,
		Bytes:      9,
		ClientIP:   "203.0.113.10",
	}
}

func TestValidRowAcceptsAndCleansRowsFromTheWire(t *testing.T) {
	row := wireRow()
	got, ok := ValidRow(row)
	if !ok || !reflect.DeepEqual(got, row) {
		t.Fatalf("ValidRow(valid) = %+v, %v; want the row unchanged", got, ok)
	}

	for _, ip := range []string{"2001:db8::1", "203.0.113.0", "2001:db8:abcd::"} {
		r := wireRow()
		r.ClientIP = ip
		if got, ok := ValidRow(r); !ok || got.ClientIP != ip {
			t.Errorf("ValidRow(client %q) = %+v, %v", ip, got, ok)
		}
	}

	secret := wireRow()
	secret.Path = "/reset/Zx8Kq2Lm9Pn4Rt7Vw1Ys5Ab3"
	if got, ok := ValidRow(secret); !ok || got.Path != "/reset/[redacted]" {
		t.Fatalf("ValidRow(secret segment) = %+v, %v; want path redacted", got, ok)
	}

	mapped := wireRow()
	mapped.ClientIP = "::ffff:203.0.113.10"
	if got, ok := ValidRow(mapped); ok && got.ClientIP != "203.0.113.10" {
		t.Fatalf("ValidRow(mapped address) kept %q, want it unmapped or refused", got.ClientIP)
	}
}

func TestValidRowRefusesInvalidRows(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Row)
	}{
		{"empty host", func(r *Row) { r.Host = "" }},
		{"host with space", func(r *Row) { r.Host = "a example.test" }},
		{"host with path", func(r *Row) { r.Host = "a.example.test/x" }},
		{"lower-case method", func(r *Row) { r.Method = "get" }},
		{"empty method", func(r *Row) { r.Method = "" }},
		{"method with digit", func(r *Row) { r.Method = "G3T" }},
		{"method over 16", func(r *Row) { r.Method = "ABCDEFGHIJKLMNOPQ" }},
		{"empty path", func(r *Row) { r.Path = "" }},
		{"relative path", func(r *Row) { r.Path = "page" }},
		{"path with query", func(r *Row) { r.Path = "/page?token=abc" }},
		{"path with fragment", func(r *Row) { r.Path = "/page#frag" }},
		{"path with newline", func(r *Row) { r.Path = "/a\r\nb" }},
		{"status 99", func(r *Row) { r.Status = 99 }},
		{"status 600", func(r *Row) { r.Status = 600 }},
		{"negative bytes", func(r *Row) { r.Bytes = -1 }},
		{"negative duration", func(r *Row) { r.DurationMS = -1 }},
		{"NaN duration", func(r *Row) { r.DurationMS = math.NaN() }},
		{"infinite duration", func(r *Row) { r.DurationMS = math.Inf(1) }},
		{"empty client", func(r *Row) { r.ClientIP = "" }},
		{"client not an address", func(r *Row) { r.ClientIP = "not-an-ip" }},
		{"client out of range", func(r *Row) { r.ClientIP = "203.0.113.300" }},
		{"zero time", func(r *Row) { r.Time = time.Time{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			row := wireRow()
			tt.mutate(&row)
			if got, ok := ValidRow(row); ok {
				t.Fatalf("ValidRow accepted %+v", got)
			}
		})
	}
}
