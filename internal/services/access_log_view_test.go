package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

func (f *accessLogFixture) insertID(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	res, err := f.svc.db.Exec(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *accessLogFixture) proxyHost(t *testing.T, serverID int64, domains string, logged bool) int64 {
	t.Helper()
	return f.insertID(t, `INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, access_log_enabled) VALUES (?, ?, '10.0.0.9', 8080, ?)`, serverID, domains, logged)
}

func (f *accessLogFixture) redirectionHost(t *testing.T, serverID int64, domains string) int64 {
	t.Helper()
	return f.insertID(t, `INSERT INTO redirection_hosts (server_id, domain_names, forward_domain_name, access_log_enabled) VALUES (?, ?, 'new.example.test', 1)`, serverID, domains)
}

func (f *accessLogFixture) deadHost(t *testing.T, serverID int64, domains string) int64 {
	t.Helper()
	return f.insertID(t, `INSERT INTO dead_hosts (server_id, domain_names, access_log_enabled) VALUES (?, ?, 1)`, serverID, domains)
}

// fileAnswer answers like a real agent reading path.
func fileAnswer(path string) answerFunc {
	return func(_ agent.Message, req accesslog.Request) agent.AccessLogPagePayload {
		page, err := accesslog.Answer(path, req, time.Now())
		switch {
		case errors.Is(err, accesslog.ErrInvalidCursor):
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidCursor}
		case errors.Is(err, accesslog.ErrInvalidQuery):
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrInvalidQuery}
		case err != nil:
			return agent.AccessLogPagePayload{Error: agent.AccessLogErrRead}
		}
		return agent.AccessLogPagePayload{Rows: page.Rows, Older: page.Older, Newer: page.Newer}
	}
}

func viewPage(v AccessLogView) accesslog.Page {
	return accesslog.Page{Rows: v.Rows, Older: v.Older, Newer: v.Newer}
}

func assertNoRowsIn(t *testing.T, step string, v AccessLogView, state string, serverID int64) {
	t.Helper()
	if v.State != state || len(v.Rows) != 0 || v.ServerID != serverID {
		t.Fatalf("%s: view %+v, want state %q, no rows, server %d", step, v, state, serverID)
	}
}

func TestAccessLogViewStateWhenEdgeIsOffline(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "offline")
	host := f.proxyHost(t, edge, `["a.edge.test"]`, true)
	f.svc.Timeout = 5 * time.Second
	ctx := context.Background()

	start := time.Now()
	v, err := f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView: %v", err)
	}
	assertNoRowsIn(t, "server view", v, AccessLogStateOffline, edge)
	v, err = f.svc.HostView(ctx, AccessLogHostProxy, host, accesslog.Request{})
	if err != nil {
		t.Fatalf("HostView: %v", err)
	}
	assertNoRowsIn(t, "host view", v, AccessLogStateOffline, edge)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("offline views took %v", elapsed)
	}
}

func TestAccessLogViewNeverShowsRowsOnceEdgeGoesOffline(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.proxyHost(t, edge, `["a.edge.test"]`, true)
	a := f.connect(t, edge, true, func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		return agent.AccessLogPagePayload{Rows: wireRows()[:1], Newer: "newer"}
	})
	ctx := context.Background()
	v, err := f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil || v.State != AccessLogStateOK || len(v.Rows) != 1 {
		t.Fatalf("online view %+v, err %v; want one row", v, err)
	}
	a.conn.Close()
	waitUntil(t, "agent offline", func() bool { return !f.hub.IsOnline(edge) })
	v, err = f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView after disconnect: %v", err)
	}
	assertNoRowsIn(t, "after disconnect", v, AccessLogStateOffline, edge)
}

func TestAccessLogViewStateForAgentTooOld(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	host := f.proxyHost(t, edge, `["a.edge.test"]`, true)
	old := f.connect(t, edge, false, emptyAnswer)
	ctx := context.Background()
	v, err := f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView: %v", err)
	}
	assertNoRowsIn(t, "server view", v, AccessLogStateAgentTooOld, edge)
	v, err = f.svc.HostView(ctx, AccessLogHostProxy, host, accesslog.Request{})
	if err != nil {
		t.Fatalf("HostView: %v", err)
	}
	assertNoRowsIn(t, "host view", v, AccessLogStateAgentTooOld, edge)
	old.assertNoRequest(t)
}

func TestAccessLogViewStateWhenServerIsBusy(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	host := f.proxyHost(t, edge, `["a.edge.test"]`, true)
	f.svc.Timeout = 10 * time.Second
	hold, _ := holdingAnswer(t)
	a := f.connect(t, edge, true, hold)
	holdMaxOutstanding(t, f, edge, a)
	ctx := context.Background()
	v, err := f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView: %v", err)
	}
	assertNoRowsIn(t, "server view", v, AccessLogStateBusy, edge)
	v, err = f.svc.HostView(ctx, AccessLogHostProxy, host, accesslog.Request{})
	if err != nil {
		t.Fatalf("HostView: %v", err)
	}
	assertNoRowsIn(t, "host view", v, AccessLogStateBusy, edge)
	a.assertNoRequest(t)
}

func TestAccessLogViewStateForSilentAgent(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.proxyHost(t, edge, `["a.edge.test"]`, true)
	hold, _ := holdingAnswer(t)
	f.connect(t, edge, true, hold)
	f.svc.Timeout = 300 * time.Millisecond
	start := time.Now()
	v, err := f.svc.ServerView(context.Background(), edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView: %v", err)
	}
	assertNoRowsIn(t, "silent agent", v, AccessLogStateUnavailable, edge)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("silent agent held the view for %v", elapsed)
	}
}

func TestAccessLogViewMatchesOnControllerAndEdge(t *testing.T) {
	f := newAccessLogFixture(t)
	localLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	edgeLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	t.Setenv(accesslog.EnvLog, localLog)
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, path := range []string{localLog, edgeLog} {
		parityLog(t, path, 0, 10, start)
	}
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.exec(t, `UPDATE servers SET access_log_mask_ip = 1 WHERE id IN (1, ?)`, edge)
	localHost := f.proxyHost(t, 1, `["same.example.test"]`, true)
	edgeHost := f.proxyHost(t, edge, `["same.example.test"]`, true)
	f.connect(t, edge, true, fileAnswer(edgeLog))
	ctx := context.Background()

	check := func(step string, v AccessLogView, err error, serverID int64, host bool) AccessLogView {
		t.Helper()
		if err != nil {
			t.Fatalf("%s (server %d): %v", step, serverID, err)
		}
		if v.State != AccessLogStateOK || v.ServerID != serverID || !v.MaskClientIP {
			t.Fatalf("%s (server %d): state %q server %d mask %v", step, serverID, v.State, v.ServerID, v.MaskClientIP)
		}
		if host != (v.LoggingEnabled != nil) || (host && !*v.LoggingEnabled) {
			t.Fatalf("%s (server %d): logging enabled %v on a host view %v", step, serverID, v.LoggingEnabled, host)
		}
		return v
	}
	servers := func(step string, req func(AccessLogView) accesslog.Request, prev [2]AccessLogView, want []string) [2]AccessLogView {
		t.Helper()
		lv, err := f.svc.ServerView(ctx, 1, req(prev[0]))
		l := check(step, lv, err, 1, false)
		ev, err := f.svc.ServerView(ctx, edge, req(prev[1]))
		e := check(step, ev, err, edge, false)
		assertSameRows(t, step, viewPage(l), viewPage(e), want)
		return [2]AccessLogView{l, e}
	}
	hosts := func(step string, req func(AccessLogView) accesslog.Request, prev [2]AccessLogView, want []string) [2]AccessLogView {
		t.Helper()
		lv, err := f.svc.HostView(ctx, AccessLogHostProxy, localHost, req(prev[0]))
		l := check(step, lv, err, 1, true)
		ev, err := f.svc.HostView(ctx, AccessLogHostProxy, edgeHost, req(prev[1]))
		e := check(step, ev, err, edge, true)
		assertSameRows(t, step, viewPage(l), viewPage(e), want)
		return [2]AccessLogView{l, e}
	}
	newest := func(AccessLogView) accesslog.Request { return accesslog.Request{Limit: 3} }
	older := func(v AccessLogView) accesslog.Request { return accesslog.Request{Before: v.Older, Limit: 3} }
	newer := func(v AccessLogView) accesslog.Request { return accesslog.Request{After: v.Newer} }

	sv := servers("server newest", newest, [2]AccessLogView{}, []string{"/p/9", "/p/8", "/p/7"})
	servers("server older", older, sv, []string{"/p/6", "/p/5", "/p/4"})
	hv := hosts("host newest", newest, [2]AccessLogView{}, []string{"/p/9", "/p/8", "/p/7"})
	hosts("host older", older, hv, []string{"/p/6", "/p/5", "/p/4"})

	for _, path := range []string{localLog, edgeLog} {
		parityLog(t, path, 10, 12, start)
	}
	sv = servers("server tail", newer, sv, []string{"/p/10", "/p/11"})
	hv = hosts("host tail", newer, hv, []string{"/p/10", "/p/11"})
	sv = servers("server tail again", newer, sv, nil)
	hv = hosts("host tail again", newer, hv, nil)
	for _, v := range append(sv[:], hv[:]...) {
		if v.Rows == nil {
			t.Fatalf("server %d: an empty page has nil rows", v.ServerID)
		}
	}
}

func TestAccessLogHostViewAsksOnlyForThatHost(t *testing.T) {
	f := newAccessLogFixture(t)
	edge := insertServer(t, f.svc.db, "edge", "online")
	other := insertServer(t, f.svc.db, "other", "online")
	proxy := f.proxyHost(t, edge, `["a.edge.test","*.wild.edge.test"]`, true)
	f.proxyHost(t, edge, `["b.edge.test"]`, true)
	redirect := f.redirectionHost(t, edge, `["r.edge.test"]`)
	dead := f.deadHost(t, edge, `["d.edge.test"]`)
	f.proxyHost(t, other, `["other.test"]`, true)
	rows := append(wireRows()[:4],
		accesslog.Row{Time: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), Host: "b.edge.test", Method: "GET", Path: "/b", Status: 200, ClientIP: "203.0.113.11"},
		accesslog.Row{Time: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), Host: "r.edge.test", Method: "GET", Path: "/r", Status: 301, ClientIP: "203.0.113.12"},
		accesslog.Row{Time: time.Now().Add(-time.Minute).UTC().Truncate(time.Second), Host: "d.edge.test", Method: "GET", Path: "/d", Status: 404, ClientIP: "203.0.113.13"},
	)
	a := f.connect(t, edge, true, func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		return agent.AccessLogPagePayload{Rows: rows, Older: "older", Newer: "newer"}
	})
	ctx := context.Background()

	for _, tc := range []struct {
		hostType  string
		id        int64
		wantHosts []string
		wantPaths []string
	}{
		{AccessLogHostProxy, proxy, []string{"*.wild.edge.test", "a.edge.test"}, []string{"/ok", "/x-wild"}},
		{AccessLogHostRedirection, redirect, []string{"r.edge.test"}, []string{"/r"}},
		{AccessLogHostDead, dead, []string{"d.edge.test"}, []string{"/d"}},
	} {
		v, err := f.svc.HostView(ctx, tc.hostType, tc.id, accesslog.Request{Before: "c1", Limit: 50})
		if err != nil {
			t.Fatalf("%s %d: %v", tc.hostType, tc.id, err)
		}
		sent := a.nextRequest(t)
		slices.Sort(sent.Hosts)
		if !slices.Equal(sent.Hosts, tc.wantHosts) || sent.Before != "c1" || sent.Limit != 50 {
			t.Fatalf("%s: agent asked for %+v, want hosts %v, before c1, limit 50", tc.hostType, sent, tc.wantHosts)
		}
		if got := rowPaths(v.Rows); v.State != AccessLogStateOK || !slices.Equal(got, tc.wantPaths) {
			t.Fatalf("%s: state %q rows %v, want %v", tc.hostType, v.State, got, tc.wantPaths)
		}
		if v.ServerID != edge || v.Older != "older" || v.Newer != "newer" {
			t.Fatalf("%s: server %d cursors %q/%q", tc.hostType, v.ServerID, v.Older, v.Newer)
		}
	}

	v, err := f.svc.ServerView(ctx, edge, accesslog.Request{})
	if err != nil {
		t.Fatalf("ServerView: %v", err)
	}
	sent := a.nextRequest(t)
	slices.Sort(sent.Hosts)
	if want := []string{"*.wild.edge.test", "a.edge.test", "b.edge.test", "d.edge.test", "r.edge.test"}; !slices.Equal(sent.Hosts, want) {
		t.Fatalf("server view asked for %v, want %v", sent.Hosts, want)
	}
	if got, want := rowPaths(v.Rows), []string{"/ok", "/x-wild", "/b", "/r", "/d"}; !slices.Equal(got, want) || v.LoggingEnabled != nil {
		t.Fatalf("server view rows %v (want %v), logging enabled %v", got, want, v.LoggingEnabled)
	}
	if v, err = f.svc.ServerView(ctx, edge, accesslog.Request{Hosts: []string{"b.edge.test"}}); err != nil {
		t.Fatalf("ServerView(b.edge.test): %v", err)
	}
	if sent := a.nextRequest(t); !slices.Equal(sent.Hosts, []string{"b.edge.test"}) {
		t.Fatalf("server view for one host asked for %v", sent.Hosts)
	}
	if got := rowPaths(v.Rows); !slices.Equal(got, []string{"/b"}) {
		t.Fatalf("server view for b.edge.test rows %v", got)
	}
}

func TestAccessLogHostViewShowsRowsAfterLoggingIsTurnedOff(t *testing.T) {
	f := newAccessLogFixture(t)
	localLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	t.Setenv(accesslog.EnvLog, localLog)
	parityLog(t, localLog, 0, 3, time.Now().Add(-time.Hour).Truncate(time.Second))
	host := f.proxyHost(t, 1, `["same.example.test"]`, false)
	v, err := f.svc.HostView(context.Background(), AccessLogHostProxy, host, accesslog.Request{})
	if err != nil {
		t.Fatalf("HostView: %v", err)
	}
	if v.State != AccessLogStateOK || v.LoggingEnabled == nil || *v.LoggingEnabled || v.MaskClientIP || v.ServerID != 1 {
		t.Fatalf("view %+v: want ok, logging off, no masking, server 1", v)
	}
	if got, want := rowPaths(v.Rows), []string{"/p/2", "/p/1", "/p/0"}; !slices.Equal(got, want) {
		t.Fatalf("rows %v, want %v written while logging was on", got, want)
	}
}

func TestAccessLogViewOfEmptyLogHasEmptyRows(t *testing.T) {
	f := newAccessLogFixture(t)
	localLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	t.Setenv(accesslog.EnvLog, localLog)
	if err := os.WriteFile(localLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.proxyHost(t, 1, `["same.example.test"]`, true)
	f.proxyHost(t, edge, `["same.example.test"]`, true)
	f.connect(t, edge, true, emptyAnswer)
	for _, server := range []int64{1, edge} {
		v, err := f.svc.ServerView(context.Background(), server, accesslog.Request{})
		if err != nil {
			t.Fatalf("server %d: %v", server, err)
		}
		if v.State != AccessLogStateOK || v.Rows == nil || len(v.Rows) != 0 || v.ServerID != server {
			t.Fatalf("server %d: view %+v, want ok with an empty, non-nil row list", server, v)
		}
	}
}

func TestAccessLogViewRefusals(t *testing.T) {
	f := newAccessLogFixture(t)
	localLog := filepath.Join(t.TempDir(), accesslog.LogFileName)
	t.Setenv(accesslog.EnvLog, localLog)
	parityLog(t, localLog, 0, 2, time.Now().Add(-time.Hour).Truncate(time.Second))
	edge := insertServer(t, f.svc.db, "edge", "online")
	f.proxyHost(t, 1, `["same.example.test"]`, true)
	passthrough := f.insertID(t, `INSERT INTO proxy_hosts (server_id, domain_names, forward_host, forward_port, tls_passthrough) VALUES (?, '["pass.edge.test"]', '10.0.0.9', 443, 1)`, edge)
	redirect := f.redirectionHost(t, edge, `["r.edge.test"]`)
	f.proxyHost(t, edge, `["a.edge.test"]`, true)
	a := f.connect(t, edge, true, fileAnswer(localLog))
	ctx := context.Background()

	if _, err := f.svc.HostView(ctx, AccessLogHostProxy, passthrough, accesslog.Request{}); !errors.Is(err, ErrAccessLogNotAvailable) {
		t.Fatalf("passthrough host: err = %v, want ErrAccessLogNotAvailable", err)
	}
	for _, tc := range []struct {
		hostType string
		id       int64
	}{
		{AccessLogHostProxy, 999}, {AccessLogHostRedirection, 999}, {AccessLogHostDead, 999},
		{AccessLogHostDead, redirect},
	} {
		if _, err := f.svc.HostView(ctx, tc.hostType, tc.id, accesslog.Request{}); !errors.Is(err, ErrAccessLogHostNotFound) {
			t.Fatalf("%s %d: err = %v, want ErrAccessLogHostNotFound", tc.hostType, tc.id, err)
		}
	}
	if v, err := f.svc.HostView(ctx, "stream_host", 1, accesslog.Request{}); err == nil {
		t.Fatalf("stream host view answered %+v", v)
	}
	if _, err := f.svc.ServerView(ctx, 999, accesslog.Request{}); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("unknown server: err = %v, want ErrServerNotFound", err)
	}
	a.assertNoRequest(t)

	for _, server := range []int64{1, edge} {
		for name, tc := range map[string]struct {
			req  accesslog.Request
			want error
		}{
			"foreign host":   {accesslog.Request{Hosts: []string{"other.test"}}, ErrHostNotOnServer},
			"invalid cursor": {accesslog.Request{Before: "not-a-cursor"}, accesslog.ErrInvalidCursor},
			"before and after": {
				accesslog.Request{Before: "not-a-cursor", After: "not-a-cursor"}, accesslog.ErrInvalidQuery,
			},
		} {
			v, err := f.svc.ServerView(ctx, server, tc.req)
			if !errors.Is(err, tc.want) || len(v.Rows) != 0 {
				t.Fatalf("server %d %s: view %+v, err = %v, want %v", server, name, v, err, tc.want)
			}
		}
	}
}
