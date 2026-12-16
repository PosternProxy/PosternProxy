package accesslog

import (
	"bytes"
	"errors"
	"io"
	"os"
)

// windowSize is the fixed read buffer. A line longer than maxLine is skipped,
// so every line the reader keeps fits in one window.
const (
	windowSize = 1 << 20
	maxLine    = 256 * 1024
)

// position is a byte offset in one of the files, oldest file first.
type position struct {
	file int
	off  int64
}

// lineFunc sees one complete line (without its newline) that occupies
// [start, end) of file. It returns true to stop the scan.
type lineFunc func(file int, start, end int64, line []byte) bool

// scanner walks lines across the files with one fixed buffer and a byte
// budget, so memory and work per Read stay bounded whatever the file sizes.
type scanner struct {
	files  []logFile
	buf    []byte
	budget int64
}

func newScanner(files []logFile) *scanner {
	return &scanner{files: files, buf: make([]byte, windowSize), budget: ScanByteLimit}
}

// scanResult says why a scan ended and where.
type scanResult struct {
	stopped   bool // fn returned true
	budgetHit bool // ScanByteLimit reached before the next line
	at        position
}

func (s *scanner) open(i int) (*os.File, error) {
	f, err := os.Open(s.files[i].path) // #nosec G304 -- listed beside the configured access log
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return f, err
}

func (s *scanner) readAt(f *os.File, p []byte, off int64) (int, error) {
	n, err := f.ReadAt(p, off)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

// boundary returns the end of the last complete line at or before off in
// file i: a partial trailing line is not data yet.
func (s *scanner) boundary(i int, off int64) (int64, error) {
	if off <= 0 {
		return 0, nil
	}
	f, err := s.open(i)
	if err != nil || f == nil {
		return 0, err
	}
	defer f.Close()
	for p := off; p > 0; {
		a := max(0, p-int64(len(s.buf)))
		n, err := s.readAt(f, s.buf[:p-a], a)
		if err != nil {
			return 0, err
		}
		if j := bytes.LastIndexByte(s.buf[:n], '\n'); j >= 0 {
			return a + int64(j) + 1, nil
		}
		p = a
	}
	return 0, nil
}

// backward visits complete lines ending at or before from, newest first,
// through older files down to the oldest.
func (s *scanner) backward(from position, fn lineFunc) (scanResult, error) {
	fi, off := from.file, from.off
	for ; fi >= 0; fi-- {
		if off < 0 {
			off = s.files[fi].size
		}
		end, err := s.boundary(fi, min(off, s.files[fi].size))
		if err != nil {
			return scanResult{}, err
		}
		res, err := s.backwardFile(fi, end, fn)
		if err != nil || res.stopped || res.budgetHit {
			return res, err
		}
		off = -1
	}
	return scanResult{at: position{0, 0}}, nil
}

func (s *scanner) backwardFile(fi int, end int64, fn lineFunc) (scanResult, error) {
	if end == 0 {
		return scanResult{at: position{fi, 0}}, nil
	}
	f, err := s.open(fi)
	if err != nil || f == nil {
		return scanResult{at: position{fi, 0}}, err
	}
	defer f.Close()
	p := end // always a line boundary
	for p > 0 {
		a := max(0, p-int64(len(s.buf)))
		n, err := s.readAt(f, s.buf[:p-a], a)
		if err != nil {
			return scanResult{}, err
		}
		w := s.buf[:n]
		e := len(w)
		for e > 0 {
			j := bytes.LastIndexByte(w[:e-1], '\n')
			if j < 0 && a > 0 {
				break // the line starts before this window
			}
			start := j + 1
			if s.budget <= 0 {
				return scanResult{budgetHit: true, at: position{fi, a + int64(e)}}, nil
			}
			s.budget -= int64(e - start)
			line := bytes.TrimRight(w[start:e], "\r\n")
			if e-start <= maxLine && fn(fi, a+int64(start), a+int64(e), line) {
				return scanResult{stopped: true, at: position{fi, a + int64(start)}}, nil
			}
			e = start
		}
		if e == len(w) {
			// No line start in a whole window: the line is longer than the
			// window. Skip back to the newline before it.
			skip, err := s.boundary(fi, a)
			if err != nil {
				return scanResult{}, err
			}
			s.budget -= p - skip
			p = skip
			continue
		}
		p = a + int64(e)
	}
	return scanResult{at: position{fi, 0}}, nil
}

// forward visits complete lines starting at or after from, oldest first,
// through newer files up to the live file. A trailing partial line ends the
// scan; it is read again once complete.
func (s *scanner) forward(from position, fn lineFunc) (scanResult, error) {
	fi, off := from.file, from.off
	at := from
	for ; fi < len(s.files); fi++ {
		res, err := s.forwardFile(fi, off, fn)
		if err != nil || res.stopped || res.budgetHit {
			return res, err
		}
		at = res.at
		off = 0
	}
	return scanResult{at: at}, nil
}

func (s *scanner) forwardFile(fi int, p int64, fn lineFunc) (scanResult, error) {
	size := s.files[fi].size
	if p > size {
		p = size
	}
	f, err := s.open(fi)
	if err != nil || f == nil {
		return scanResult{at: position{fi, p}}, err
	}
	defer f.Close()
	for p < size {
		n, err := s.readAt(f, s.buf[:min(int64(len(s.buf)), size-p)], p)
		if err != nil {
			return scanResult{}, err
		}
		w := s.buf[:n]
		start := 0
		for {
			k := bytes.IndexByte(w[start:], '\n')
			if k < 0 {
				break
			}
			e := start + k + 1
			if s.budget <= 0 {
				return scanResult{budgetHit: true, at: position{fi, p + int64(start)}}, nil
			}
			s.budget -= int64(e - start)
			line := bytes.TrimRight(w[start:e], "\r\n")
			if e-start <= maxLine && fn(fi, p+int64(start), p+int64(e), line) {
				return scanResult{stopped: true, at: position{fi, p + int64(start)}}, nil
			}
			start = e
		}
		if start > 0 {
			p += int64(start)
			continue
		}
		if int64(n) < int64(len(s.buf)) {
			break // partial trailing line
		}
		next, err := s.skipLong(f, p+int64(n), size)
		if err != nil {
			return scanResult{}, err
		}
		s.budget -= next - p
		p = next
	}
	return scanResult{at: position{fi, p}}, nil
}

// skipLong returns the offset after the newline that ends an over-long line,
// or size when the line has not ended yet.
func (s *scanner) skipLong(f *os.File, p, size int64) (int64, error) {
	for p < size {
		n, err := s.readAt(f, s.buf[:min(int64(len(s.buf)), size-p)], p)
		if err != nil {
			return 0, err
		}
		if k := bytes.IndexByte(s.buf[:n], '\n'); k >= 0 {
			return p + int64(k) + 1, nil
		}
		p += int64(n)
	}
	return size, nil
}
