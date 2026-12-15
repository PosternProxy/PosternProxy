package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

func parityLog(t *testing.T, path string, from, to int, start time.Time) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for i := from; i < to; i++ {
		for _, host := range []string{"same.example.test", "foreign.example.test"} {
			line, err := json.Marshal(map[string]any{
				"level": "info", "ts": float64(start.Unix() + int64(i)), "logger": accesslog.LoggerName, "msg": "handled request",
				"request":  map[string]any{"client_ip": "203.0.113.10", "method": "GET", "host": host, "uri": fmt.Sprintf("/p/%d", i)},
				"duration": 0.0004, "size": 9, "status": 200,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(append(line, '\n')); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func assertSameRows(t *testing.T, step string, local, edge accesslog.Page, wantPaths []string) {
	t.Helper()
	if got := rowPaths(local.Rows); !slices.Equal(got, wantPaths) {
		t.Fatalf("%s: controller rows %v, want %v", step, got, wantPaths)
	}
	if len(local.Rows) != len(edge.Rows) {
		t.Fatalf("%s: controller %d rows, edge %d", step, len(local.Rows), len(edge.Rows))
	}
	for i := range local.Rows {
		l, e := local.Rows[i], edge.Rows[i]
		if !l.Time.Equal(e.Time) {
			t.Fatalf("%s row %d: times differ: %v vs %v", step, i, l.Time, e.Time)
		}
		l.Time, e.Time = time.Time{}, time.Time{}
		if l != e {
			t.Fatalf("%s row %d: controller %+v, edge %+v", step, i, l, e)
		}
	}
	if (local.Older == "") != (edge.Older == "") || local.Newer == "" || edge.Newer == "" {
		t.Fatalf("%s: cursors controller %q/%q, edge %q/%q", step, local.Older, local.Newer, edge.Older, edge.Newer)
	}
}

func TestAccessLogPagesMatchOnControllerAndEdge(t *testing.T) {
	f := newAccessLogFixture(t)
	localLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	edgeLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	t.Setenv(accesslog.EnvLog, localLog)
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, path := range []string{localLog, edgeLog} {
		parityLog(t, path, 0, 10, start)
	}
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.addProxyHost(t, 1, `["same.example.test"]`)
	f.addProxyHost(t, edge, `["same.example.test"]`)
	f.connect(t, edge, true, func(_ agent.Message, req accesslog.Request) agent.AccessLogPagePayload {
		page, err := accesslog.Answer(edgeLog, req, time.Now())
		switch {
		case errors.Is(err, accesslog.ErrInvalidCursor):
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidCursor}
		case errors.Is(err, accesslog.ErrInvalidQuery):
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
		case err != nil:
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrRead}
		}
		return agent.AccessLogPagePayload{Rows: page.Rows, Older: page.Older, Newer: page.Newer}
	})
	ctx := context.Background()
	both := func(step string, local, remote accesslog.Request, want []string) (accesslog.Page, accesslog.Page) {
		t.Helper()
		l, err := f.svc.Page(ctx, 1, local)
		if err != nil {
			t.Fatalf("%s: controller: %v", step, err)
		}
		e, err := f.svc.Page(ctx, edge, remote)
		if err != nil {
			t.Fatalf("%s: edge: %v", step, err)
		}
		assertSameRows(t, step, l, e, want)
		return l, e
	}

	first := accesslog.Request{Limit: 3}
	l, e := both("newest", first, first, []string{"/p/9", "/p/8", "/p/7"})
	both("older", accesslog.Request{Before: l.Older, Limit: 3}, accesslog.Request{Before: e.Older, Limit: 3}, []string{"/p/6", "/p/5", "/p/4"})

	for _, path := range []string{localLog, edgeLog} {
		parityLog(t, path, 10, 12, start)
	}
	both("newer", accesslog.Request{After: l.Newer}, accesslog.Request{After: e.Newer}, []string{"/p/10", "/p/11"})

	for _, server := range []int64{1, edge} {
		if _, err := f.svc.Page(ctx, server, accesslog.Request{Before: "not a cursor"}); !errors.Is(err, accesslog.ErrInvalidCursor) {
			t.Fatalf("server %d invalid cursor: err = %v", server, err)
		}
		if _, err := f.svc.Page(ctx, server, accesslog.Request{Hosts: []string{"foreign.example.test"}}); !errors.Is(err, ErrHostNotOnServer) {
			t.Fatalf("server %d foreign host: err = %v", server, err)
		}
	}
}
