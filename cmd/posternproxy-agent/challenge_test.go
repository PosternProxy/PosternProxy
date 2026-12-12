package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/posternproxy/posternproxy/internal/agent"
)

func TestChallengeRouteIsInsertedNotAppended(t *testing.T) {
	var calls []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()
	payload, err := json.Marshal(agent.ACMEChallengePayload{
		Action: "present", Host: "svc.example.com", Token: "tok", KeyAuth: "tok.thumb",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&agentClient{caddyAPI: api.URL}).handleACMEChallenge(payload); err != nil {
		t.Fatal(err)
	}
	if want := "PUT /config/apps/http/servers/http/routes/0"; len(calls) == 0 || calls[len(calls)-1] != want {
		t.Fatalf("admin API calls = %v, want last %q", calls, want)
	}
}
