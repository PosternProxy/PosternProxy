package caddy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func TestAccessListMatchModeMatchers(t *testing.T) {
	clients := []models.AccessListClient{
		{Address: "192.0.2.0/24", Directive: "deny"},
		{Address: "198.51.100.0/24", Directive: "allow"},
	}
	cases := []struct {
		mode      string
		wantKey   string
		absentKey string
	}{
		{mode: "", wantKey: `"client_ip"`, absentKey: `"remote_ip"`},
		{mode: models.MatchModeClient, wantKey: `"client_ip"`, absentKey: `"remote_ip"`},
		{mode: models.MatchModePeer, wantKey: `"remote_ip"`, absentKey: `"client_ip"`},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			routes := buildIPRestrictionRoutes(&models.AccessList{MatchMode: tc.mode, Clients: clients})
			raw, err := json.Marshal(routes)
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			if !strings.Contains(body, tc.wantKey) || strings.Contains(body, tc.absentKey) {
				t.Fatalf("mode %q body %s", tc.mode, body)
			}
			if !strings.Contains(body, "192.0.2.0/24") || !strings.Contains(body, "198.51.100.0/24") {
				t.Fatalf("ranges missing: %s", body)
			}
		})
	}
}
