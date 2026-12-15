package accesslog

import (
	"encoding/json"
	"strings"
	"time"
)

// page collects rows within the row and byte caps.
type page struct {
	hosts []string // exact names and "*." wildcards
	// needles are cheap byte matches tried before decoding a line; nil when
	// there are too many hosts for that to pay off.
	needles []string
	exact   map[string]bool
	limit   int
	cutoff  int64 // Unix nanoseconds; 0 keeps every row
	rows    []Row
	bytes   int
}

func newPage(q Query) *page {
	p := &page{limit: q.Limit, bytes: 2}
	if p.limit < 1 || p.limit > PageRowLimit {
		p.limit = PageRowLimit
	}
	p.exact = map[string]bool{}
	for _, h := range q.Hosts {
		if h = hostPattern(h); h != "" && !contains(p.hosts, h) {
			p.hosts = append(p.hosts, h)
			p.exact[h] = true
		}
	}
	if len(q.Hosts) > 0 && len(p.hosts) == 0 {
		p.hosts = []string{"\x00"} // only invalid names asked for: match nothing
	}
	if len(p.hosts) <= maxNeedles {
		for _, h := range p.hosts {
			p.needles = append(p.needles, strings.TrimPrefix(h, "*"))
		}
	}
	if q.MaxAge > 0 {
		now := q.Now
		if now.IsZero() {
			now = time.Now()
		}
		p.cutoff = now.Add(-q.MaxAge).UnixNano()
	}
	return p
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// add reports whether row fits; a row that would break the byte cap is not
// added.
func (p *page) add(row Row) bool {
	b, err := json.Marshal(row)
	if err != nil {
		return true // unencodable rows are dropped, not counted
	}
	size := len(b)
	if len(p.rows) > 0 {
		size++ // comma
	}
	if p.bytes+size > PageByteLimit {
		return false
	}
	p.bytes += size
	p.rows = append(p.rows, row)
	return true
}

func (p *page) match(line []byte) (Row, bool) {
	if !candidate(line, p.needles) {
		return Row{}, false
	}
	row, ok := parseRow(line)
	if !ok || !p.wanted(row.Host) {
		return Row{}, false
	}
	return row, true
}

// maxNeedles bounds the byte pre-match; a per-server view with many domains
// decodes every access line instead.
const maxNeedles = 16

func (p *page) wanted(host string) bool {
	if len(p.hosts) == 0 || p.exact[host] {
		return true
	}
	for _, h := range p.hosts {
		if strings.HasPrefix(h, "*.") && HostMatches(h, host) {
			return true
		}
	}
	return false
}

// Read returns one page from the live log at path and its rolled files.
func Read(path string, q Query) (Page, error) {
	if q.Before != "" && q.After != "" {
		return Page{}, ErrInvalidQuery
	}
	var cur *cursorData
	for _, c := range []Cursor{q.Before, q.After} {
		if c == "" {
			continue
		}
		d, err := decodeCursor(c)
		if err != nil {
			return Page{}, err
		}
		cur = &d
	}
	files, err := listFiles(strings.TrimSpace(path))
	if err != nil {
		return Page{}, err
	}
	r := &reader{files: files, s: newScanner(files), p: newPage(q)}
	if q.After != "" {
		return r.after(*cur)
	}
	return r.newestFirst(cur)
}

type reader struct {
	files []logFile
	s     *scanner
	p     *page
}

// cursorAt never names a file without a signature (an empty or partial live
// file after a roll): the end of the newest earlier signed file names the
// same boundary, so a tail resuming from it replays nothing.
func (r *reader) cursorAt(pos position, ts int64) Cursor {
	for i := pos.file; i >= 0; i-- {
		if r.files[i].sig != "" {
			off := pos.off
			if i != pos.file {
				off = r.files[i].size
			}
			return cursorData{sig: r.files[i].sig, off: off, ts: ts}.encode()
		}
	}
	return cursorData{ts: ts}.encode()
}

// end is the boundary after the newest complete line of any file, and that
// line's time.
func (r *reader) end() (position, int64, error) {
	for i := len(r.files) - 1; i >= 0; i-- {
		b, err := r.s.boundary(i, r.files[i].size)
		if err != nil {
			return position{}, 0, err
		}
		if b > 0 {
			return position{i, b}, r.tsBefore(position{i, b}), nil
		}
	}
	return position{-1, 0}, 0, nil
}

// tsBefore is the time of the line ending at pos, or 0.
func (r *reader) tsBefore(pos position) int64 {
	var ts int64
	_, _ = r.s.backward(pos, func(_ int, _, _ int64, line []byte) bool {
		ts, _ = lineTS(line)
		return true
	})
	return ts
}

func (r *reader) newestFirst(before *cursorData) (Page, error) {
	var start position
	var startTS int64
	if before == nil {
		var err error
		if start, startTS, err = r.end(); err != nil {
			return Page{}, err
		}
		if start.file < 0 {
			return Page{Rows: []Row{}, Newer: cursorData{}.encode()}, nil
		}
	} else {
		i, ok := find(r.files, *before)
		if !ok {
			return r.beforeFallback(*before)
		}
		start, startTS = position{i, before.off}, before.ts
	}
	return r.backwardPage(start, r.cursorAt(start, startTS))
}

// beforeFallback handles a Before cursor whose file is gone: continue from
// the newest file that ends before the cursor's time, or end the walk.
func (r *reader) beforeFallback(c cursorData) (Page, error) {
	newer := c.encode()
	if c.sig == "" || c.ts == 0 {
		return Page{Rows: []Row{}, Newer: newer}, nil
	}
	for i := len(r.files) - 1; i >= 0; i-- {
		b, err := r.s.boundary(i, r.files[i].size)
		if err != nil {
			return Page{}, err
		}
		if b > 0 && r.tsBefore(position{i, b}) < c.ts {
			return r.backwardPage(position{i, b}, newer)
		}
	}
	return Page{Rows: []Row{}, Newer: newer}, nil
}

func (r *reader) backwardPage(start position, newer Cursor) (Page, error) {
	var older *Cursor
	expired := false
	var lastTS int64
	res, err := r.s.backward(start, func(fi int, ls, le int64, line []byte) bool {
		ts, ok := lineTS(line)
		if ok {
			lastTS = ts
		}
		if r.p.cutoff > 0 && ok && ts < r.p.cutoff {
			expired = true
			return true
		}
		row, ok := r.p.match(line)
		if !ok {
			return false
		}
		if !r.p.add(row) {
			c := r.cursorAt(position{fi, le}, ts)
			older = &c
			return true
		}
		if len(r.p.rows) == r.p.limit {
			if fi > 0 || ls > 0 {
				c := r.cursorAt(position{fi, ls}, ts)
				older = &c
			}
			return true
		}
		return false
	})
	if err != nil {
		return Page{}, err
	}
	out := Page{Rows: r.p.rows, Newer: newer}
	switch {
	case expired:
	case older != nil:
		out.Older = *older
	case res.budgetHit:
		out.Older = r.cursorAt(res.at, lastTS)
	}
	if out.Rows == nil {
		out.Rows = []Row{}
	}
	return out, nil
}

// after pages forward from c, oldest first (live tail).
func (r *reader) after(c cursorData) (Page, error) {
	start, ok := position{}, false
	if i, found := find(r.files, c); found {
		start, ok = position{i, c.off}, true
	}
	if !ok {
		start = r.afterFallback(c)
	}
	if len(r.files) == 0 {
		return Page{Rows: []Row{}, Newer: c.encode()}, nil
	}
	var newer *Cursor
	lastTS := c.ts
	res, err := r.s.forward(start, func(fi int, ls, le int64, line []byte) bool {
		ts, tsOK := lineTS(line)
		if r.p.cutoff > 0 && tsOK && ts < r.p.cutoff {
			lastTS = ts
			return false
		}
		row, ok := r.p.match(line)
		if ok && !r.p.add(row) {
			n := r.cursorAt(position{fi, ls}, lastTS)
			newer = &n
			return true
		}
		if tsOK {
			lastTS = ts
		}
		if ok && len(r.p.rows) == r.p.limit {
			n := r.cursorAt(position{fi, le}, lastTS)
			newer = &n
			return true
		}
		return false
	})
	if err != nil {
		return Page{}, err
	}
	out := Page{Rows: r.p.rows}
	if newer != nil {
		out.Newer = *newer
	} else {
		out.Newer = r.cursorAt(res.at, lastTS)
	}
	if start.file > 0 || start.off > 0 {
		out.Older = r.cursorAt(start, c.ts)
	}
	if out.Rows == nil {
		out.Rows = []Row{}
	}
	return out, nil
}

// afterFallback picks where a tail resumes when its file is gone: the oldest
// file that starts after the cursor's time, else the live file's start. A
// cursor issued before any line existed starts at the oldest data.
func (r *reader) afterFallback(c cursorData) position {
	if c.sig == "" || len(r.files) == 0 {
		return position{0, 0}
	}
	for i := range r.files {
		var first int64
		_, _ = r.s.forwardFile(i, 0, func(_ int, _, _ int64, line []byte) bool {
			first, _ = lineTS(line)
			return true
		})
		if first > c.ts {
			return position{i, 0}
		}
	}
	return position{len(r.files) - 1, 0}
}
