package services

import "testing"

func TestRemoteProvisioningReady(t *testing.T) {
	cases := []struct {
		name          string
		controllerURL string
		wantReady     bool
	}{
		{"valid wss", "wss://controller.example.com:81", true},
		{"valid https", "https://controller.example.com", true},
		{"empty", "", false},
		{"missing scheme", "controller.example.com:81", false},
		{"missing host", "https://", false},
		{"has path", "wss://controller.example.com:81/api", false},
		{"has query", "wss://controller.example.com?token=x", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &ServerService{controllerURL: tc.controllerURL}
			ready, reason := s.RemoteProvisioningReady()
			if ready != tc.wantReady {
				t.Fatalf("ready = %v, want %v", ready, tc.wantReady)
			}
			if ready && reason != "" {
				t.Fatalf("ready result should carry no reason, got %q", reason)
			}
			if !ready && reason == "" {
				t.Fatal("not-ready result must carry a reason")
			}
		})
	}
}
