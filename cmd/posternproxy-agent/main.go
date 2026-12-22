// posternproxy-agent runs on remote servers and maintains a persistent
// outbound WebSocket connection to the PosternProxy controller.
// It receives configuration commands and applies them to the local
// Caddy instance and OS network rules.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/agentconfig"
	"github.com/posternproxy/posternproxy/internal/buildinfo"
	"github.com/posternproxy/posternproxy/internal/caddybuild"
	"github.com/posternproxy/posternproxy/internal/platformservice"
	"github.com/posternproxy/posternproxy/internal/probe"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// Version is set at build time via -ldflags "-X main.Version=...".
// Falls back to VCS info from the Go module build stamp, or "dev".
var Version = "dev"

func main() {
	if Version == "dev" {
		Version = buildinfo.Version()
	}
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
	if len(os.Args) == 2 && os.Args[1] == "version" {
		buildinfo.WriteVersion(os.Stdout, "posternproxy-agent", Version)
		return
	}
	if handled, err := platformservice.Dispatch(os.Args[1:], "posternproxy-agent", runAgent); handled {
		if err != nil {
			log.Fatal().Err(err).Msg("Windows service operation failed")
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "install" {
		runInstall(os.Args[2:])
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := runAgent(ctx); err != nil {
		log.Fatal().Err(err).Msg("agent stopped")
	}
}

func runAgent(ctx context.Context) error {
	controllerURL := os.Getenv("POSTERNPROXY_CONTROLLER_URL")
	token := os.Getenv("POSTERNPROXY_AGENT_TOKEN")
	serverIDStr := os.Getenv("POSTERNPROXY_SERVER_ID")
	caddyAPI := envOr("POSTERNPROXY_CADDY_API", "http://localhost:2019")
	caddyHTTPSAddr := envOr("POSTERNPROXY_CADDY_HTTPS_ADDR", "127.0.0.1:443")
	caddyBinPath := os.Getenv("POSTERNPROXY_CADDY_BIN")

	serverID, err := strconv.ParseInt(serverIDStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid POSTERNPROXY_SERVER_ID")
	}
	controllerCA, err := agentconfig.DecodeCA(os.Getenv("POSTERNPROXY_CONTROLLER_CA"))
	if err != nil {
		return err
	}
	identity := agentconfig.Config{ControllerURL: controllerURL, Token: token, ServerID: serverID, ControllerCA: controllerCA}
	if err := identity.Validate(); err != nil {
		return err
	}
	tlsConfig, err := identity.TLSConfig()
	if err != nil {
		return err
	}

	log.Info().Str("version", Version).Int64("server_id", serverID).Msg("starting posternproxy-agent")

	a := &agentClient{
		ctx:            ctx,
		controllerURL:  controllerURL,
		token:          token,
		tlsConfig:      tlsConfig,
		serverID:       serverID,
		caddyAPI:       caddyAPI,
		caddyHTTPSAddr: caddyHTTPSAddr,
		caddyBinPath:   caddyBinPath,
		startedAt:      time.Now(),
	}
	a.run(ctx)
	return nil
}

// caddyHTTPClient is used for all Caddy admin API calls. The timeout
// prevents the agent from blocking indefinitely if Caddy hangs.
var caddyHTTPClient = &http.Client{Timeout: 30 * time.Second}

type agentClient struct {
	ctx            context.Context
	controllerURL  string
	token          string
	tlsConfig      *tls.Config // nil trusts the host CA store alone
	serverID       int64
	caddyAPI       string
	caddyHTTPSAddr string // local Caddy HTTPS listener probed for TLS status
	// accessLog answers access-log requests for the current connection.
	accessLog    *accessLogResponder
	caddyBinPath string // optional; path to the local Caddy binary for version detection
	startedAt    time.Time

	// targets is the latest TLS-probe manifest from the controller. It is read
	// and written only on the single connection goroutine (handleMessage and the
	// heartbeat tick run in the same select loop), so it needs no lock.
	targets []agent.ProbeTarget
	// logsOff names the logs the last full configuration was applied without.
	// Like targets, only the connection goroutine uses it.
	logsOff []string
}

// run connects with exponential back-off and loops forever.
func (a *agentClient) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		connectedAt := time.Now()
		if err := a.connect(ctx); err != nil && ctx.Err() == nil {
			log.Warn().Err(err).Dur("retry_in", backoff).Msg("agent disconnected")
		}
		// Reset backoff if the connection lasted long enough to be useful
		// (survived at least one heartbeat cycle).
		if time.Since(connectedAt) > 60*time.Second {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 60*time.Second {
			backoff *= 2
		}
	}
}

// connect opens one WebSocket session and processes messages until the connection drops.
func (a *agentClient) connect(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	u, err := url.Parse(a.controllerURL)
	if err != nil {
		return fmt.Errorf("invalid controller URL")
	}

	// Convert http(s) to ws(s) if caller gave an HTTP URL.
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	}
	if u.User != nil || u.Host == "" || (u.Scheme != "ws" && u.Scheme != "wss") {
		return fmt.Errorf("invalid controller URL")
	}
	u.Path = "/ws/agent"
	u.RawPath = ""
	u.Fragment = ""
	q := url.Values{}
	q.Set("server_id", strconv.FormatInt(a.serverID, 10))
	u.RawQuery = q.Encode()

	log.Info().Str("controller_host", u.Host).Msg("connecting to controller")

	dialer := *websocket.DefaultDialer
	dialer.TLSClientConfig = a.tlsConfig
	conn, _, err := dialer.DialContext(ctx, u.String(), http.Header{"Authorization": {"Bearer " + a.token}})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	stopClosing := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClosing()
	conn.SetReadLimit(64 << 20)
	log.Info().Msg("connected")

	// Access-log answers are written by this loop, so writes stay serial.
	replies := make(chan agent.Message, accesslog.MaxOutstanding)
	a.accessLog = newAccessLogResponder(accesslog.AgentLogPath(), replies)
	a.accessLog.done = ctx.Done()

	// Send initial status report.
	a.sendAll(conn)

	// Heartbeat ticker.
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	wafTicker := time.NewTicker(2 * time.Second)
	defer wafTicker.Stop()

	readCh := make(chan agent.Message, 16)
	errCh := make(chan error, 1)
	go func() {
		for {
			var msg agent.Message
			if err := conn.ReadJSON(&msg); err != nil {
				errCh <- err
				return
			}
			select {
			case readCh <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case msg := <-readCh:
			a.handleMessage(conn, msg)
		case reply := <-replies:
			if !a.drainControl(conn, readCh) {
				return nil
			}
			a.writeMessage(conn, reply)
		case <-ticker.C:
			a.sendAll(conn)
		case <-wafTicker.C:
			if !a.drainControl(conn, readCh) {
				return nil
			}
			a.sendWAFReport(conn)
			if !a.drainControl(conn, readCh) {
				return nil
			}
			a.sendSecurityReport(conn)
		case err := <-errCh:
			return err
		}
	}
}

func (a *agentClient) handleMessage(conn *websocket.Conn, msg agent.Message) {
	var success bool
	var errCode, errMsg string
	var missingKeys, logsOff []string

	switch msg.Kind {
	case agent.KindConfigFullSync:
		var p agent.ConfigFullSyncPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			success, errCode, errMsg, missingKeys = a.applyConfigFullSync(p)
			logsOff = a.logsOff
		}

	case agent.KindConfigPatch:
		var p agent.ConfigPatchPayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			if err := a.caddyPatch(p.Path, p.Value); err != nil {
				errMsg = err.Error()
			} else {
				success = true
			}
		}

	case agent.KindConfigDelete:
		var p agent.ConfigDeletePayload
		if err := json.Unmarshal(msg.Payload, &p); err == nil {
			if err := a.caddyDelete(p.Path); err != nil {
				errMsg = err.Error()
			} else {
				success = true
			}
		}

	case agent.KindACMEChallenge:
		if err := a.handleACMEChallenge(msg.Payload); err != nil {
			errMsg = err.Error()
		} else {
			success = true
		}

	case agent.KindGenerateCSR:
		a.handleGenerateCSR(conn, msg)
		return

	case agent.KindHealthCheck:
		a.sendAll(conn)
		return

	case agent.KindAccessLogRequest:
		if a.accessLog != nil {
			a.accessLog.Handle(msg)
		}
		return

	default:
		log.Warn().Str("kind", msg.Kind).Msg("unknown message kind")
		return
	}

	result, _ := agent.NewMessage(agent.KindCommandResult, agent.CommandResultPayload{
		CommandID:            msg.ID,
		Revision:             msg.Revision,
		CommandKind:          msg.Kind,
		Success:              success,
		Error:                errMsg,
		ErrorCode:            errCode,
		MissingManagedKeyIDs: missingKeys,
		LogsOff:              logsOff,
	})
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	if err := conn.WriteJSON(result); err != nil {
		log.Warn().Err(err).Str("kind", msg.Kind).Msg("write command result")
	}
}

func rulesetFiles(files []agent.RulesetFile) (map[string][]byte, error) {
	out := make(map[string][]byte, len(files))
	for _, file := range files {
		if _, exists := out[file.Name]; exists {
			return nil, fmt.Errorf("duplicate ruleset file")
		}
		out[file.Name] = file.Data
	}
	return out, nil
}

// sendAll reports the agent's heartbeat and the TLS and upstream status the
// controller checks locally, so a remote server's hosts appear in the UI with
// the same status as local ones.
func (a *agentClient) sendAll(conn *websocket.Conn) {
	a.sendStatus(conn)
	a.sendUpstreamReport(conn)
	a.sendTLSReport(conn)
}

func (a *agentClient) sendStatus(conn *websocket.Conn) {
	version := a.queryCaddyVersion()
	routes := a.queryCaddyRouteCount()
	sec := probe.HostSecurity(probe.HostSecurityOptions{})
	msg, _ := agent.NewMessage(agent.KindStatus, agent.StatusPayload{
		ServerID:      a.serverID,
		Uptime:        int64(time.Since(a.startedAt).Seconds()),
		CaddyVersion:  version,
		AgentVersion:  Version,
		ActiveRoutes:  routes,
		Capabilities:  []string{agent.CapabilityAccessLog},
		LogQueueStats: a.accessLog.queueStats(),
		HostSecurity:  &sec,
	})
	a.writeMessage(conn, msg)
}

// sendTLSReport probes each host in the latest manifest against the local Caddy
// HTTPS listener and reports the result, running the same check the controller
// runs for its own hosts.
func (a *agentClient) sendTLSReport(conn *websocket.Conn) {
	if len(a.targets) == 0 {
		return
	}
	statuses := make([]probe.TLSStatus, 0, len(a.targets))
	for _, t := range a.targets {
		if len(t.Domains) == 0 {
			continue
		}
		status, detail, domains, expires := probe.HostTLS(a.caddyHTTPSAddr, t.Domains, 5*time.Second)
		statuses = append(statuses, probe.TLSStatus{
			ResourceType: t.ResourceType,
			HostID:       t.HostID,
			ServerID:     a.serverID,
			Domain:       t.Domains[0],
			Domains:      domains,
			Status:       status,
			Detail:       detail,
			ExpiresAt:    expires,
			CheckedAt:    time.Now(),
		})
	}
	msg, _ := agent.NewMessage(agent.KindTLSReport, agent.TLSReportPayload{ServerID: a.serverID, Statuses: statuses})
	a.writeMessage(conn, msg)
}

// sendUpstreamReport classifies the local Caddy upstreams and reports them,
// using the same healthy/unhealthy/unknown rule the controller applies.
func (a *agentClient) sendUpstreamReport(conn *websocket.Conn) {
	resp, err := a.caddyGet("/reverse_proxy/upstreams")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var raw []struct {
		Address     string `json:"address"`
		NumRequests int    `json:"num_requests"`
		Fails       int    `json:"fails"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return
	}
	now := time.Now()
	upstreams := make([]probe.UpstreamHealth, 0, len(raw))
	for _, u := range raw {
		upstreams = append(upstreams, probe.UpstreamHealth{
			ServerID:    a.serverID,
			Address:     u.Address,
			Status:      probe.CheckUpstream(u.Address, u.NumRequests, u.Fails),
			NumRequests: u.NumRequests,
			Fails:       u.Fails,
			CheckedAt:   now,
		})
	}
	msg, _ := agent.NewMessage(agent.KindUpstreamReport, agent.UpstreamReportPayload{ServerID: a.serverID, Upstreams: upstreams})
	a.writeMessage(conn, msg)
}

func (a *agentClient) writeMessage(conn *websocket.Conn, msg agent.Message) bool {
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return false
	}
	if err := conn.WriteJSON(msg); err != nil {
		log.Warn().Err(err).Str("kind", msg.Kind).Msg("write message")
		return false
	}
	return true
}

// queryCaddyVersion resolves the running Caddy's version. When a binary path is
// configured (POSTERNPROXY_CADDY_BIN, set by the systemd installer), it reads
// the version from the binary's Go build info — the same reliable method the
// controller uses for its local Caddy. It falls back to the admin API's Server
// response header, which many Caddy builds do not populate, so deployments
// without a binary path (e.g. Docker, where Caddy runs in a separate container)
// may still report an empty version rather than a wrong one.
func (a *agentClient) queryCaddyVersion() string {
	if a.caddyBinPath != "" {
		if v, err := caddybuild.Version(a.caddyBinPath); err == nil && v != "" {
			return v
		}
	}
	resp, err := a.caddyGet("/config/")
	if err != nil {
		return ""
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if s := resp.Header.Get("Server"); strings.HasPrefix(s, "Caddy/") {
		return strings.TrimPrefix(s, "Caddy/")
	}
	return ""
}

// queryCaddyRouteCount returns total HTTP routes across all Caddy servers.
func (a *agentClient) queryCaddyRouteCount() int {
	resp, err := a.caddyGet("/config/apps/http/servers/")
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	var servers map[string]struct {
		Routes []json.RawMessage `json:"routes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&servers); err != nil {
		return 0
	}
	total := 0
	for _, srv := range servers {
		total += len(srv.Routes)
	}
	return total
}

// ── Caddy admin API helpers ───────────────────────────────────────────────────

func (a *agentClient) caddyLoad(config json.RawMessage) error {
	return a.caddyRequest("POST", "/load", config)
}

func (a *agentClient) caddyPatch(path string, value json.RawMessage) error {
	return a.caddyRequest("PATCH", "/config/"+path, value)
}

func (a *agentClient) caddyDelete(path string) error {
	return a.caddyRequest("DELETE", "/config/"+path, nil)
}

func (a *agentClient) caddyRequest(method, path string, body json.RawMessage) error {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(a.requestContext(), method, a.caddyAPI+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := caddyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("caddy %s %s: status %d: %s", method, path, resp.StatusCode, string(b))
	}
	return nil
}

func (a *agentClient) requestContext() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func (a *agentClient) caddyGet(path string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(a.requestContext(), http.MethodGet, a.caddyAPI+path, nil)
	if err != nil {
		return nil, err
	}
	return caddyHTTPClient.Do(request)
}

// ── helpers ───────────────────────────────────────────────────────────────────

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
