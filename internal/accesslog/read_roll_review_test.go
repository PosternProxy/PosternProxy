package accesslog

import (
	"os"
	"slices"
	"testing"
)

// A live tail that polls across a roll must never replay rows it has already
// shown, whether the new live file is empty or holds only part of its first
// line when the poll lands.
func TestTailAcrossRollReplaysNothing(t *testing.T) {
	tests := []struct {
		name string
		// live is what the new live file holds right after the roll; rest
		// completes it into whole lines, the first being rowPath(20).
		live func(first string) string
		rest func(first string) string
	}{
		{
			name: "empty live file",
			live: func(string) string { return "" },
			rest: func(first string) string { return first + "\n" },
		},
		{
			name: "partial first line",
			live: func(first string) string { return first[:20] },
			rest: func(first string) string { return first[20:] + "\n" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := Query{Hosts: []string{hostA}}
			path := livePath(t)
			appendLines(t, path, numbered(t, hostA, 0, 20)...)
			before := mustRead(t, path, q)
			assertPaths(t, pathsOf(before.Rows)[:1], seq(19, 19))

			roll(t, path, "2026-12-15T10-00-00.000")
			firstNew := accessLine(t, hostA, rowPath(20), baseTS+20)
			if err := os.WriteFile(path, []byte(tt.live(firstNew)), 0o600); err != nil {
				t.Fatal(err)
			}

			names := []string{"pre-roll cursor", "fresh read after roll"}
			cursors := []Cursor{before.Newer, mustRead(t, path, q).Newer}
			for i := range cursors {
				// Poll twice: the second poll uses the cursor the first returned.
				for poll := 1; poll <= 2; poll++ {
					page := mustRead(t, path, Query{Hosts: q.Hosts, After: cursors[i]})
					if len(page.Rows) != 0 {
						t.Errorf("%s, poll %d: replayed %d old rows, first %v", names[i], poll, len(page.Rows), pathsOf(page.Rows)[:1])
					}
					cursors[i] = page.Newer
				}
			}
			if t.Failed() {
				t.FailNow()
			}

			file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.WriteString(tt.rest(firstNew)); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			appendLines(t, path, numbered(t, hostA, 21, 23)...)

			for i, cursor := range cursors {
				page := mustRead(t, path, Query{Hosts: q.Hosts, After: cursor})
				if got, want := pathsOf(page.Rows), seq(20, 22); !slices.Equal(got, want) {
					t.Errorf("%s: tail after new rows = %v, want %v", names[i], got, want)
				}
			}
		})
	}
}
