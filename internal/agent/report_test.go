package agent

import (
	"encoding/json"
	"testing"

	"github.com/posternproxy/posternproxy/internal/probe"
)

func TestReportPayloadsRoundTrip(t *testing.T) {
	tlsMsg, err := NewMessage(KindTLSReport, TLSReportPayload{
		ServerID: 4,
		Statuses: []probe.TLSStatus{{ResourceType: "proxy_host", HostID: 9, Status: probe.TLSValid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tls TLSReportPayload
	if err := decodePayload(tlsMsg, &tls); err != nil {
		t.Fatal(err)
	}
	if tls.ServerID != 4 || len(tls.Statuses) != 1 || tls.Statuses[0].HostID != 9 {
		t.Fatalf("tls report round-trip lost data: %+v", tls)
	}

	upMsg, err := NewMessage(KindUpstreamReport, UpstreamReportPayload{
		ServerID:  4,
		Upstreams: []probe.UpstreamHealth{{Address: "10.0.0.1:80", Status: probe.UpstreamHealthy}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var up UpstreamReportPayload
	if err := decodePayload(upMsg, &up); err != nil {
		t.Fatal(err)
	}
	if up.ServerID != 4 || len(up.Upstreams) != 1 || up.Upstreams[0].Address != "10.0.0.1:80" {
		t.Fatalf("upstream report round-trip lost data: %+v", up)
	}
}

func TestReportsAreAttributedToTheConnectionNotThePayload(t *testing.T) {
	var gotTLS, gotUpstream int64
	hub := NewHub(nil, nil)
	hub.SetTLSReportHandler(func(serverID int64, _ []probe.TLSStatus) { gotTLS = serverID })
	hub.SetUpstreamReportHandler(func(serverID int64, _ []probe.UpstreamHealth) { gotUpstream = serverID })

	ac := &AgentConn{serverID: 7}

	tlsMsg, _ := NewMessage(KindTLSReport, TLSReportPayload{ServerID: 999, Statuses: []probe.TLSStatus{{HostID: 1}}})
	hub.handleAgentMessage(ac, tlsMsg)
	upMsg, _ := NewMessage(KindUpstreamReport, UpstreamReportPayload{ServerID: 999, Upstreams: []probe.UpstreamHealth{{Address: "x"}}})
	hub.handleAgentMessage(ac, upMsg)

	if gotTLS != 7 {
		t.Errorf("TLS report attributed to %d, want the connection's server 7", gotTLS)
	}
	if gotUpstream != 7 {
		t.Errorf("upstream report attributed to %d, want the connection's server 7", gotUpstream)
	}

	var gotWAF int64
	var gotRule string
	hub.SetWAFReportHandler(func(serverID int64, events []WAFEventReport) {
		gotWAF = serverID
		if len(events) == 1 {
			gotRule = events[0].RuleID
		}
	})
	wafMsg, _ := NewMessage(KindWAFReport, WAFReportPayload{Events: []WAFEventReport{{RuleID: "942100", Path: "/search", Action: "logged"}}})
	hub.handleAgentMessage(ac, wafMsg)
	if gotWAF != 7 || gotRule != "942100" {
		t.Errorf("WAF report attributed to %d rule %q, want server 7 rule 942100", gotWAF, gotRule)
	}
}

func decodePayload(m Message, v any) error {
	return json.Unmarshal(m.Payload, v)
}
