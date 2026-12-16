package agent

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/secevent"
)

func TestOversizedLogArraysAreBoundedDuringDecode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		field  string
		limit  int
		decode func([]byte) (int, error)
	}{
		{"access page", "rows", accesslog.PageRowLimit, func(raw []byte) (int, error) {
			var p AccessLogPagePayload
			err := json.Unmarshal(raw, &p)
			return len(p.Rows), err
		}},
		{"security report", "events", secevent.BatchLimit, func(raw []byte) (int, error) {
			var p SecurityReportPayload
			err := json.Unmarshal(raw, &p)
			return len(p.Events), err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"` + tc.field + `":[` + strings.Repeat(`{},`, 99_999) + `{}]}`)
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			n, err := tc.decode(raw)
			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc
			if err != nil || n != tc.limit || allocated > 8<<20 {
				t.Fatalf("decoded %d records, allocated %d bytes, error %v; cap %d records and 8 MiB", n, allocated, err, tc.limit)
			}
		})
	}
}
