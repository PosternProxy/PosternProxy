package probe

import (
	"net"
	"testing"
	"time"
)

func TestUpstream(t *testing.T) {
	tests := []struct {
		name        string
		numRequests int
		fails       int
		want        string
	}{
		{"recorded failures are unhealthy", 10, 2, UpstreamUnhealthy},
		{"failures dominate even with traffic", 0, 1, UpstreamUnhealthy},
		{"traffic with no failures is healthy", 5, 0, UpstreamHealthy},
		{"no traffic and no failures is unknown, not healthy", 0, 0, UpstreamUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Upstream(tt.numRequests, tt.fails); got != tt.want {
				t.Errorf("Upstream(%d, %d) = %q, want %q", tt.numRequests, tt.fails, got, tt.want)
			}
		})
	}
}

func TestCheckUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	liveAddr := ln.Addr().String()
	defer ln.Close()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	closedLn.Close()

	tests := []struct {
		name        string
		address     string
		numRequests int
		fails       int
		want        string
	}{
		{"passive failure overrides live listener", liveAddr, 0, 1, UpstreamUnhealthy},
		{"in-flight traffic is healthy", closedAddr, 2, 0, UpstreamHealthy},
		{"idle live listener is healthy", liveAddr, 0, 0, UpstreamHealthy},
		{"idle closed port is unhealthy", closedAddr, 0, 0, UpstreamUnhealthy},
		{"idle empty address is unknown", "", 0, 0, UpstreamUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CheckUpstreamWithTimeout(tt.address, tt.numRequests, tt.fails, 500*time.Millisecond)
			if got != tt.want {
				t.Errorf("CheckUpstreamWithTimeout(%q, %d, %d) = %q, want %q", tt.address, tt.numRequests, tt.fails, got, tt.want)
			}
		})
	}
}
