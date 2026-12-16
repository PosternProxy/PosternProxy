//go:build integration

package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/caddybuild"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
)

const unwritableLogsHost = "unwritable.example.test"

// TestPinnedCaddyLoadsWithoutUnwritableLogs loads generated configuration
// through the admin API of the pinned Caddy. A log whose parent is a regular
// file cannot be created on any system, even by root.
func TestPinnedCaddyLoadsWithoutUnwritableLogs(t *testing.T) {
	binary := os.Getenv("POSTERNPROXY_TEST_CADDY")
	if binary == "" {
		t.Fatal("set POSTERNPROXY_TEST_CADDY to the pinned native Caddy binary")
	}
	if err := caddybuild.VerifyArtifact(binary); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "served")
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	ruleset := filepath.Join(t.TempDir(), waf.DirName)
	if err := waf.Write(ruleset); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		off  []string
	}{
		{"every log writable", nil},
		{"security log", []string{"security"}},
		{"every log", []string{"access", "security", "waf"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			blocked := filepath.Join(dir, "blocked")
			if err := os.WriteFile(blocked, []byte("not a directory"), 0o600); err != nil {
				t.Fatal(err)
			}
			logPath := func(name, file string) string {
				if slices.Contains(tc.off, name) {
					return filepath.ToSlash(filepath.Join(blocked, file))
				}
				return filepath.ToSlash(filepath.Join(dir, "logs", file))
			}
			accessPath := logPath("access", "access.log")
			config := unwritableLogsConfig(t, target, ruleset, logPath("waf", "matches.log"), logPath("security", seclog.LogFileName), accessPath)
			httpPort, adminPort := freeTCPPort(t), freeTCPPort(t)
			config = moveToLoopback(t, config, httpPort, adminPort)

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			admin := startIdleCaddy(t, ctx, binary, dir, adminPort)
			attempts := 0
			off, err := LoadWithoutUnwritableLogs(config, func(body []byte) error {
				attempts++
				loadErr := postLoad(ctx, admin, body)
				t.Logf("attempt %d: %v", attempts, loadErr)
				return loadErr
			})
			if err != nil {
				t.Fatalf("configuration was not loaded: %v", err)
			}
			if !slices.Equal(off, tc.off) || attempts != len(tc.off)+1 {
				t.Fatalf("off=%v attempts=%d, want %v after %d attempts", off, attempts, tc.off, len(tc.off)+1)
			}

			addr := "127.0.0.1:" + strconv.Itoa(httpPort)
			waitTCP(t, ctx, addr)
			if status := doHost(t, ctx, &http.Client{Timeout: 2 * time.Second}, "http://"+addr+"/served", unwritableLogsHost); status != http.StatusOK {
				t.Fatalf("host status = %d, want 200", status)
			}
			if !slices.Contains(tc.off, "access") {
				waitAccessRow(t, ctx, accessPath, "/served")
			}
		})
	}
}

func unwritableLogsConfig(t *testing.T, target *url.URL, ruleset, wafPath, securityPath, accessPath string) []byte {
	t.Helper()
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatal(err)
	}
	listID := int64(testAccessListID)
	cfg, err := BuildFullConfig(&BuildInput{
		ProxyHosts: []models.ProxyHost{{
			ID: 1, CaddyID: "unwritable_logs", Enabled: true, HTTPOnly: true,
			DomainNames:   json.RawMessage(`["` + unwritableLogsHost + `"]`),
			ForwardScheme: "http", ForwardHost: target.Hostname(), ForwardPort: port,
			AccessListID: &listID, AccessLogEnabled: true,
			WAFEnabled: true, WAFMode: models.WAFModeBlocking,
		}},
		AccessLists: []models.AccessList{{
			ID: testAccessListID, Name: "Deny test client",
			Clients: []models.AccessListClient{{Address: "203.0.113.10/32", Directive: "deny"}},
		}},
		CorazaDir:       ruleset,
		WAFLogPath:      wafPath,
		SecurityLogPath: securityPath,
		AccessLog:       &AccessLogSettings{Path: accessPath, MaxSizeMB: 10, MaxAgeDays: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// startIdleCaddy runs Caddy with only its admin API and returns the API's URL.
func startIdleCaddy(t *testing.T, ctx context.Context, binary, dir string, adminPort int) string {
	t.Helper()
	addr := "127.0.0.1:" + strconv.Itoa(adminPort)
	configPath := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configPath, []byte(`{"admin":{"listen":"`+addr+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(dir, "caddy-output.log")
	output, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, binary, "run", "--config", configPath)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		cancel()
		_ = output.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		_ = output.Close()
		if t.Failed() {
			if data, readErr := os.ReadFile(outputPath); readErr == nil {
				t.Logf("caddy output:\n%s", data)
			}
		}
	})
	waitTCP(t, ctx, addr)
	return "http://" + addr
}

func postLoad(ctx context.Context, admin string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, admin+"/load", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy POST /load: %w", err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("caddy POST /load: status %d: %s", resp.StatusCode, text)
	}
	return nil
}

func waitAccessRow(t *testing.T, ctx context.Context, path, want string) {
	t.Helper()
	for ctx.Err() == nil {
		page, err := accesslog.Read(path, accesslog.Query{})
		if err == nil && slices.ContainsFunc(page.Rows, func(r accesslog.Row) bool { return r.Path == want }) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the access log that can still be written has no row for %s", want)
}
