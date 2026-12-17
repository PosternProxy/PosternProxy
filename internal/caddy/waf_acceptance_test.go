//go:build integration

package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/caddybuild"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// TestPinnedCaddyWAF exercises the distributed ruleset against the pinned Caddy.
// Blocking must deny a paranoia-level-1 SQL injection signature while a benign
// request reaches the upstream. Detection must let the same signature through
// and still record its rule ID in the Caddy log. Blocking must also pass the
// methods REST APIs use while still inspecting their bodies.
func TestPinnedCaddyWAF(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	ruleset := filepath.Join(t.TempDir(), waf.DirName)
	if err := waf.Write(ruleset); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "waf-upstream")
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstreamPort, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	probe := func(t *testing.T, mode string) (benign, attack int, methods map[string]int, logText string) {
		t.Helper()
		httpPort := freeTCPPort(t)
		cfg, err := BuildFullConfig(&BuildInput{
			CorazaDir: ruleset,
			ProxyHosts: []models.ProxyHost{{
				ID: 1, CaddyID: "waf_acceptance", Enabled: true, HTTPOnly: true,
				DomainNames:   json.RawMessage(`["waf.example.test"]`),
				ForwardScheme: "http", ForwardHost: u.Hostname(), ForwardPort: upstreamPort,
				WAFEnabled: true, WAFMode: mode,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var app HTTPApp
		if err := json.Unmarshal(cfg.Apps["http"], &app); err != nil {
			t.Fatal(err)
		}
		app.Servers["http"].Listen = []string{"127.0.0.1:" + strconv.Itoa(httpPort)}
		app.Servers["http"].AutomaticHTTPS = &AutoHTTPS{Disable: true}
		delete(app.Servers, "https")
		cfg.Apps["http"], err = json.Marshal(app)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Admin.Listen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
		dir := t.TempDir()
		configPath := filepath.Join(dir, "caddy.json")
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(configPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(dir, "caddy.log")
		logFile, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "run", "--config", configPath)
		cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
		cmd.Stdout, cmd.Stderr = logFile, logFile
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			_ = cmd.Wait()
			_ = logFile.Close()
			if t.Failed() {
				data, readErr := os.ReadFile(logPath)
				if readErr != nil {
					t.Error(readErr)
				} else {
					t.Log(string(data))
				}
			}
		})
		endpoint := "http://127.0.0.1:" + strconv.Itoa(httpPort)
		waitTCP(t, ctx, "127.0.0.1:"+strconv.Itoa(httpPort))
		client := &http.Client{Timeout: 2 * time.Second}
		benign = doHost(t, ctx, client, endpoint+"/", "waf.example.test")
		attackURL := endpoint + "/?" + url.Values{"id": {"1' OR '1'='1"}}.Encode()
		attack = doHost(t, ctx, client, attackURL, "waf.example.test")
		methods = make(map[string]int)
		for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodTrace} {
			methods[method] = doMethod(t, ctx, client, method, endpoint+"/api/items/1", "waf.example.test", "")
		}
		methods["PUT benign body"] = doMethod(t, ctx, client, http.MethodPut, endpoint+"/api/items/1", "waf.example.test", `{"name":"example"}`)
		methods["PUT attack body"] = doMethod(t, ctx, client, http.MethodPut, endpoint+"/api/items/1", "waf.example.test", `{"name":"1' OR '1'='1"}`)
		// The process buffers its JSON log; read it after exit.
		cancel()
		_ = cmd.Wait()
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return benign, attack, methods, string(data)
	}

	t.Run("blocking", func(t *testing.T) {
		benign, attack, methods, logText := probe(t, models.WAFModeBlocking)
		if benign != http.StatusOK {
			t.Fatalf("benign status = %d", benign)
		}
		if attack != http.StatusForbidden {
			t.Fatalf("SQLi status = %d, want 403", attack)
		}
		if !strings.Contains(logText, `id \"942100\"`) {
			t.Fatal("blocking log did not record rule 942100")
		}
		for request, want := range map[string]int{
			http.MethodPut:    http.StatusOK,
			http.MethodPatch:  http.StatusOK,
			http.MethodDelete: http.StatusOK,
			http.MethodTrace:  http.StatusForbidden,
			"PUT benign body": http.StatusOK,
			"PUT attack body": http.StatusForbidden,
		} {
			if methods[request] != want {
				t.Errorf("%s status = %d, want %d", request, methods[request], want)
			}
		}
	})
	t.Run("detection", func(t *testing.T) {
		benign, attack, _, logText := probe(t, models.WAFModeDetection)
		if benign != http.StatusOK || attack != http.StatusOK {
			t.Fatalf("detection statuses benign=%d attack=%d", benign, attack)
		}
		if !strings.Contains(logText, `id \"942100\"`) {
			t.Fatal("detection log did not record rule 942100")
		}
	})
}

func waitTCP(t *testing.T, ctx context.Context, addr string) {
	t.Helper()
	for ctx.Err() == nil {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("Caddy failed to bind %s", addr)
}

func doHost(t *testing.T, ctx context.Context, client *http.Client, rawURL, host string) int {
	t.Helper()
	return doMethod(t, ctx, client, http.MethodGet, rawURL, host, "")
}

func doMethod(t *testing.T, ctx context.Context, client *http.Client, method, rawURL, host, jsonBody string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(jsonBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if jsonBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}
