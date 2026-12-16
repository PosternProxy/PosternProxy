package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
)

// unreadableLog returns a log path that exists but cannot be read as a file.
func unreadableLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), accesslog.LogFileName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// The controller's own server failing to read its log must look exactly like
// an edge whose agent replies read_failed: state unavailable, no rows, no
// error.
func TestLocalReadFailureMatchesEdgeReadFailure(t *testing.T) {
	f := newAccessLogFixture(t)
	t.Setenv(accesslog.EnvLog, unreadableLog(t))
	edge := insertServer(t, f.svc.db, "edge", "online")
	localHost := f.proxyHost(t, 1, `["same.example.test"]`, true)
	edgeHost := f.proxyHost(t, edge, `["same.example.test"]`, true)
	f.connect(t, edge, true, func(agent.Message, accesslog.Request) agent.AccessLogPagePayload {
		return agent.AccessLogPagePayload{Error: agent.AccessLogErrRead}
	})
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		serverID int64
		hostID   int64
	}{
		{"edge", edge, edgeHost},
		{"controller", 1, localHost},
	} {
		v, err := f.svc.ServerView(ctx, tc.serverID, accesslog.Request{})
		if err != nil {
			t.Errorf("%s ServerView: %v", tc.name, err)
		} else {
			assertNoRowsIn(t, tc.name+" server view", v, AccessLogStateUnavailable, tc.serverID)
		}
		v, err = f.svc.HostView(ctx, AccessLogHostProxy, tc.hostID, accesslog.Request{})
		if err != nil {
			t.Errorf("%s HostView: %v", tc.name, err)
		} else {
			assertNoRowsIn(t, tc.name+" host view", v, AccessLogStateUnavailable, tc.serverID)
		}
		if _, err := f.svc.Page(ctx, tc.serverID, accesslog.Request{}); !errors.Is(err, accesslog.ErrUnavailable) {
			t.Errorf("%s Page error = %v, want one wrapping accesslog.ErrUnavailable", tc.name, err)
		}
	}
}
