package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/services"
)

// A log the server cannot read is "unavailable" on every route, the same for
// the controller's own server as for an edge, never a 500.
func TestAccessLogsUnreadableLogIsUnavailableNotAnError(t *testing.T) {
	f := newAccessLogsFixture(t)
	unreadable := filepath.Join(t.TempDir(), accesslog.LogFileName)
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(accesslog.EnvLog, unreadable)
	f.connectAgent(t, f.edgeID, true, unreadable)

	for _, serverID := range []int64{f.edgeID, 1} {
		for _, path := range []string{serverLogsPath(serverID), hostLogsPath("proxy-hosts", f.hosts[serverID].proxy)} {
			rr := f.request("GET", path, f.adminToken(t), "")
			if rr.Code != http.StatusOK {
				t.Errorf("GET %s: %d %s, want 200", path, rr.Code, rr.Body)
				continue
			}
			got := f.get(t, path, nil)
			if got.State != services.AccessLogStateUnavailable || len(got.Rows) != 0 || got.ServerID != serverID {
				t.Errorf("GET %s: state %q, %d rows, server %d; want unavailable, no rows, server %d",
					path, got.State, len(got.Rows), got.ServerID, serverID)
			}
		}
	}
}
