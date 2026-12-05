package services

import (
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/probe"
)

func TestTLSReportMergeAttributionAndStaleness(t *testing.T) {
	svc := NewTLSProbeService(nil, "127.0.0.1:443")
	svc.staleAfter = 50 * time.Millisecond

	// A payload claiming server 1 must still be filed under the authenticated id.
	svc.Report(2, []TLSProbeStatus{{
		ResourceType: "proxy_host", HostID: 5, ServerID: 1,
		Status: TLSProbeValid, CheckedAt: time.Now(),
	}})

	statuses := svc.Statuses()
	if len(statuses) != 1 {
		t.Fatalf("got %d statuses, want 1", len(statuses))
	}
	if statuses[0].ServerID != 2 {
		t.Errorf("status filed under server %d, want the reporting server 2", statuses[0].ServerID)
	}
	if statuses[0].Status != TLSProbeValid {
		t.Errorf("fresh remote status = %q, want valid", statuses[0].Status)
	}

	time.Sleep(60 * time.Millisecond)
	stale := svc.Statuses()
	if stale[0].Status != TLSProbeUnknown {
		t.Errorf("stale remote status = %q, want unknown", stale[0].Status)
	}
}

func TestTLSReportReplacesPerServerWithoutTouchingOthers(t *testing.T) {
	svc := NewTLSProbeService(nil, "127.0.0.1:443")
	svc.Report(2, []TLSProbeStatus{{ResourceType: "proxy_host", HostID: 1, Status: TLSProbeValid, CheckedAt: time.Now()}})
	svc.Report(3, []TLSProbeStatus{{ResourceType: "proxy_host", HostID: 2, Status: TLSProbeFailed, CheckedAt: time.Now()}})
	// A fresh report for server 2 replaces only server 2's entries.
	svc.Report(2, []TLSProbeStatus{{ResourceType: "dead_host", HostID: 9, Status: TLSProbeValid, CheckedAt: time.Now()}})

	byServer := map[int64]int{}
	for _, st := range svc.Statuses() {
		byServer[st.ServerID]++
	}
	if byServer[2] != 1 || byServer[3] != 1 {
		t.Fatalf("per-server replacement wrong: %+v", byServer)
	}
}

func TestUpstreamReportAttributionAndStaleness(t *testing.T) {
	svc := NewHealthService(nil)
	svc.staleAfter = 50 * time.Millisecond
	svc.Report(2, []UpstreamHealth{{Address: "10.0.0.1:80", Status: probe.UpstreamHealthy, ServerID: 1, CheckedAt: time.Now()}})

	fresh, err := svc.Statuses()
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 1 || fresh[0].ServerID != 2 || fresh[0].Status != probe.UpstreamHealthy {
		t.Fatalf("fresh remote upstream wrong: %+v", fresh)
	}

	time.Sleep(60 * time.Millisecond)
	stale, err := svc.Statuses()
	if err != nil {
		t.Fatal(err)
	}
	if stale[0].Status != probe.UpstreamUnknown {
		t.Errorf("stale remote upstream = %q, want unknown", stale[0].Status)
	}
}
