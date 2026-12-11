//go:build integration

package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
)

// ntlmConnection is the per-TCP-connection state of the stub upstream. Like a
// real NTLM server, it authenticates the connection rather than the request.
type ntlmConnection struct {
	mu        sync.Mutex
	id        int
	challenge string
	user      string
}

type ntlmConnectionKey struct{}

type ntlmUpstream struct {
	mu          sync.Mutex
	connections int
	violations  []string
	owners      map[string]map[int]bool
}

func (u *ntlmUpstream) violate(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.violations = append(u.violations, fmt.Sprintf(format, args...))
}

func (u *ntlmUpstream) connect(ctx context.Context, _ net.Conn) context.Context {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.connections++
	return context.WithValue(ctx, ntlmConnectionKey{}, &ntlmConnection{id: u.connections})
}

func (u *ntlmUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn := r.Context().Value(ntlmConnectionKey{}).(*ntlmConnection)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	token, hasToken := strings.CutPrefix(r.Header.Get("Authorization"), "NTLM ")
	kind, user, _ := strings.Cut(token, ":")
	switch {
	case hasToken && kind == "negotiate":
		if (conn.user != "" && conn.user != user) || (conn.challenge != "" && conn.challenge != user) {
			u.violate("connection %d shared by %q/%q and %q", conn.id, conn.user, conn.challenge, user)
		}
		conn.challenge, conn.user = user, ""
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("NTLM challenge:%d", conn.id))
		w.WriteHeader(http.StatusUnauthorized)
	case hasToken && kind == "authenticate":
		user, challenge, _ := strings.Cut(user, ":")
		if conn.challenge != user || challenge != strconv.Itoa(conn.id) {
			u.violate("connection %d received %q's response to challenge %s", conn.id, user, challenge)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		conn.challenge, conn.user = "", user
		u.mu.Lock()
		if u.owners[user] == nil {
			u.owners[user] = make(map[int]bool)
		}
		u.owners[user][conn.id] = true
		u.mu.Unlock()
		_, _ = io.WriteString(w, user)
	case conn.user != "":
		_, _ = io.WriteString(w, conn.user)
	default:
		w.Header().Set("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func startNTLMFixture(t *testing.T, binary string, ntlm bool) (*ntlmUpstream, string) {
	t.Helper()
	upstream := &ntlmUpstream{owners: make(map[string]map[int]bool)}
	server := httptest.NewUnstartedServer(upstream)
	server.Config.ConnContext = upstream.connect
	server.Start()
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := BuildFullConfig(&BuildInput{ProxyHosts: []models.ProxyHost{{
		ID: 1, CaddyID: "ntlm_affinity", Enabled: true, HTTPOnly: true, NTLMEnabled: ntlm,
		DomainNames:   json.RawMessage(`["ntlm.test"]`),
		ForwardScheme: "http", ForwardHost: address.Hostname(), ForwardPort: port,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.Listen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	neutralizeHTTP(t, cfg)
	var app HTTPApp
	if err := json.Unmarshal(cfg.Apps["http"], &app); err != nil {
		t.Fatal(err)
	}
	listen := app.Servers["http"].Listen[0]
	launchCaddy(t, binary, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	waitTCP(t, ctx, listen)
	return upstream, "http://" + listen
}

// ntlmClient holds one downstream connection, as a browser tab would.
type ntlmClient struct {
	endpoint string
	http     *http.Client
}

func newNTLMClient(endpoint string) *ntlmClient {
	return &ntlmClient{endpoint: endpoint, http: &http.Client{
		Timeout: 10 * time.Second, Transport: &http.Transport{MaxConnsPerHost: 1},
	}}
}

func (c *ntlmClient) close() { c.http.CloseIdleConnections() }

func (c *ntlmClient) get(authorization string) (status int, body, challenge string, err error) {
	request, err := http.NewRequest(http.MethodGet, c.endpoint, nil)
	if err != nil {
		return 0, "", "", err
	}
	request.Host = "ntlm.test"
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, "", "", err
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	return response.StatusCode, string(content), response.Header.Get("WWW-Authenticate"), err
}

func (c *ntlmClient) handshake(user string) error {
	status, body, _, err := c.get("")
	if err != nil {
		return err
	}
	if status != http.StatusUnauthorized {
		return fmt.Errorf("%s: unauthenticated request returned %d as %q", user, status, body)
	}
	status, _, challenge, err := c.get("NTLM negotiate:" + user)
	if err != nil {
		return err
	}
	nonce, ok := strings.CutPrefix(challenge, "NTLM challenge:")
	if status != http.StatusUnauthorized || !ok {
		return fmt.Errorf("%s: negotiate returned %d %q", user, status, challenge)
	}
	status, body, _, err = c.get("NTLM authenticate:" + user + ":" + nonce)
	if err != nil {
		return err
	}
	if status != http.StatusOK || body != user {
		return fmt.Errorf("%s: authenticate returned %d as %q", user, status, body)
	}
	return nil
}

func ntlmUserSession(endpoint, user string, requests int) error {
	client := newNTLMClient(endpoint)
	defer client.close()
	if err := client.handshake(user); err != nil {
		return err
	}
	for range requests {
		status, body, _, err := client.get("")
		if err != nil {
			return err
		}
		if status != http.StatusOK || body != user {
			return fmt.Errorf("%s: authenticated connection returned %d as %q", user, status, body)
		}
	}
	return nil
}

func ntlmAnonymousSession(endpoint string, requests int) error {
	for range requests {
		client := newNTLMClient(endpoint)
		status, body, _, err := client.get("")
		client.close()
		if err != nil {
			return err
		}
		if status != http.StatusUnauthorized {
			return fmt.Errorf("anonymous request returned %d as %q", status, body)
		}
	}
	return nil
}

func TestNTLMConcurrentUsersNeverShareAnUpstreamConnection(t *testing.T) {
	binary := requirePinnedCaddyBinary(t)
	upstream, endpoint := startNTLMFixture(t, binary, true)

	const users, rounds, requests = 16, 4, 15
	sessions := make([]func() error, 0, 2*users)
	for index := range users {
		sessions = append(sessions, func() error {
			for round := range rounds {
				if err := ntlmUserSession(endpoint, fmt.Sprintf("user%02d-round%d", index, round), requests); err != nil {
					return err
				}
			}
			return nil
		}, func() error { return ntlmAnonymousSession(endpoint, rounds*requests) })
	}
	start := make(chan struct{})
	failures := make([]error, len(sessions))
	var wait sync.WaitGroup
	for index, session := range sessions {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			failures[index] = session()
		}()
	}
	close(start)
	wait.Wait()
	if err := errors.Join(failures...); err != nil {
		t.Error(err)
	}

	upstream.mu.Lock()
	defer upstream.mu.Unlock()
	for _, violation := range upstream.violations {
		t.Error(violation)
	}
	if len(upstream.owners) != users*rounds {
		t.Errorf("%d identities authenticated, want %d", len(upstream.owners), users*rounds)
	}
	claimed := make(map[int]string)
	for user, connections := range upstream.owners {
		for id := range connections {
			if other, taken := claimed[id]; taken {
				t.Errorf("connection %d authenticated both %s and %s", id, other, user)
			}
			claimed[id] = user
		}
	}
}

// The ordinary transport pools upstream connections, so the stub must observe an
// identity reaching another client. Otherwise the test above proves nothing.
func TestNTLMStubDetectsSharedConnections(t *testing.T) {
	_, endpoint := startNTLMFixture(t, requirePinnedCaddyBinary(t), false)
	if err := ntlmUserSession(endpoint, "alice", 1); err != nil {
		t.Fatal(err)
	}
	if err := ntlmAnonymousSession(endpoint, 1); err == nil {
		t.Fatal("the stub did not expose an identity leaked through a pooled connection")
	}
}
