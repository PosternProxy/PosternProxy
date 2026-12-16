//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/models"
)

// A remote validator must answer the challenge through real Caddy even though
// its generated :80 server ends in an HTTPS redirect catch-all.
func TestRemoteValidatorAnswersChallengeThroughCaddy(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	freeAddr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	cfg, err := caddy.BuildFullConfig(&caddy.BuildInput{ProxyHosts: []models.ProxyHost{{
		ID: 1, CaddyID: "edge", Enabled: true, SSLForced: true,
		DomainNames:   json.RawMessage(`["edge.test"]`),
		ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var app caddy.HTTPApp
	if err := json.Unmarshal(cfg.Apps["http"], &app); err != nil {
		t.Fatal(err)
	}
	httpAddr := freeAddr()
	app.Servers["http"].Listen = []string{httpAddr}
	app.Servers["http"].AutomaticHTTPS = &caddy.AutoHTTPS{Disable: true}
	delete(app.Servers, "https")
	if cfg.Apps["http"], err = json.Marshal(app); err != nil {
		t.Fatal(err)
	}
	cfg.Admin.Listen = freeAddr()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, binary, "run", "--config", configPath)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })

	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fetch := func() (int, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+httpAddr+"/.well-known/acme-challenge/tok", nil)
		if err != nil {
			return 0, "", err
		}
		req.Host = "svc.example.com"
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), err
	}
	expect := func(when string, wantStatus int, wantBody string) {
		t.Helper()
		status, body, err := fetch()
		// Caddy reports a change as applied just before its old server stops, so
		// for a moment the old server can drop a request or still answer it. The
		// change must be visible within a few attempts.
		for attempt := 1; (err != nil || status != wantStatus || body != wantBody) && attempt < 5; attempt++ {
			time.Sleep(20 * time.Millisecond)
			status, body, err = fetch()
		}
		if err != nil || status != wantStatus || body != wantBody {
			t.Fatalf("%s: got %d %q err=%v, want %d %q", when, status, body, err, wantStatus, wantBody)
		}
	}
	for ctx.Err() == nil {
		if _, _, err := fetch(); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	a := &agentClient{caddyAPI: "http://" + cfg.Admin.Listen}
	send := func(action string) {
		t.Helper()
		payload, err := json.Marshal(agent.ACMEChallengePayload{Action: action, Host: "svc.example.com", Token: "tok", KeyAuth: "tok.thumb"})
		if err != nil {
			t.Fatal(err)
		}
		// The admin API can drop a request around a reload too. Both actions are
		// safe to repeat, and only a dropped connection is.
		err = a.handleACMEChallenge(payload)
		var dropped *url.Error
		for attempt := 1; errors.As(err, &dropped) && attempt < 5; attempt++ {
			time.Sleep(20 * time.Millisecond)
			err = a.handleACMEChallenge(payload)
		}
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	expect("before the order", http.StatusMovedPermanently, "")
	send("present")
	expect("during the order", http.StatusOK, "tok.thumb")
	send("clean")
	expect("after the order", http.StatusMovedPermanently, "")
}
