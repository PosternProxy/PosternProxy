package installer

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/posternproxy/posternproxy/internal/agentconfig"
	"github.com/posternproxy/posternproxy/internal/caddybuild"
	"github.com/rs/zerolog/log"
)

func InstallAgent(ctx context.Context, opts Options, config agentconfig.Config, version string) error {
	if err := config.Validate(); err != nil {
		return err
	}
	if err := opts.Validate(version); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return installWindows(ctx, opts, &config, version)
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || os.Geteuid() != 0 {
		return fmt.Errorf("agent installation requires root on Linux amd64 or arm64")
	}
	i := installation{opts: opts, run: runCommand, agentConfig: &config}
	if err := i.preflight(ctx); err != nil {
		return err
	}
	if err := verifyControllerIdentity(ctx, config); err != nil {
		return err
	}
	stage, err := os.MkdirTemp("", "posternproxy-agent-install-*")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			log.Warn().Err(err).Msg("remove agent installation staging")
		}
	}()
	if err := stageArtifacts(ctx, opts, version, runtime.GOARCH, stage); err != nil {
		return err
	}
	if err := caddybuild.VerifyArtifact(filepath.Join(stage, "caddy")); err != nil {
		return err
	}
	if _, err := i.run(ctx, "bash", "-c", caddybuild.Script+"\nverify_caddy \"$1\"", "verify-caddy", filepath.Join(stage, "caddy")); err != nil {
		return fmt.Errorf("verify Caddy build: %w", err)
	}
	if err := i.apply(ctx, stage); err != nil {
		return err
	}
	if err := i.waitReady(ctx); err != nil {
		return err
	}
	log.Info().Str("actor", "root").Str("action", "agent_install").Int64("server_id", config.ServerID).Msg("agent services installed; controller must confirm authenticated and applied readiness")
	return nil
}

// verifyControllerIdentity runs on the remote host before any packages are
// installed. It confirms the agent can actually reach the controller and that
// the controller accepts this server's identity, turning what would otherwise be
// a late, cryptic "waiting for applied configuration" timeout into an immediate,
// actionable message for the deployer.
func verifyControllerIdentity(ctx context.Context, config agentconfig.Config) error {
	u, err := url.Parse(config.ControllerURL)
	if err != nil {
		return fmt.Errorf("invalid controller URL")
	}
	if u.Scheme == "wss" {
		u.Scheme = "https"
	} else if u.Scheme == "ws" {
		u.Scheme = "http"
	}
	endpoint := *u
	endpoint.Path = "/agent/verify"
	q := url.Values{}
	q.Set("server_id", strconv.FormatInt(config.ServerID, 10))
	endpoint.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("create controller connectivity check: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+config.Token)
	tlsConfig, err := config.TLSConfig()
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if tlsConfig != nil {
		transport.TLSClientConfig = tlsConfig
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return controllerReachabilityError(u, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusUnauthorized:
		return fmt.Errorf("the controller at %s rejected this server's identity: confirm the server ID (%d) and that the agent token matches a current, un-rotated enrollment", controllerTarget(u), config.ServerID)
	case http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Errorf("reached %s but it did not answer the agent verify endpoint (HTTP %d): confirm the controller is running on a compatible version and that the URL points at the controller itself, not a proxy in front of a different service", controllerTarget(u), resp.StatusCode)
	default:
		return fmt.Errorf("the controller at %s did not accept this server's identity (HTTP %d); check the controller URL, server ID and agent token", controllerTarget(u), resp.StatusCode)
	}
}

// controllerReachabilityError turns a transport-level failure from the
// connectivity check into a message a deployer can act on, naming the host and
// port the agent tried to reach and the most likely cause.
func controllerReachabilityError(u *url.URL, cause error) error {
	target := controllerTarget(u)
	var dnsErr *net.DNSError
	var netErr net.Error
	var unknownCA x509.UnknownAuthorityError
	switch {
	case errors.As(cause, &dnsErr):
		return fmt.Errorf("the agent on this host could not resolve the controller address %s: check the controller URL's hostname and this server's DNS", target)
	case errors.As(cause, &unknownCA):
		return fmt.Errorf("the agent on this host does not trust the certificate presented at %s: if it comes from a public CA, the controller is probably not sending its intermediate certificates, so upload the full chain; if it comes from a private CA, set POSTERNPROXY_CONTROLLER_CA_FILE on the controller to that CA's certificate and enroll again", target)
	case errors.Is(cause, syscall.ECONNREFUSED):
		return fmt.Errorf("the agent on this host reached %s but the connection was refused: confirm the controller is running and listening on that port", target)
	case errors.Is(cause, context.DeadlineExceeded) || (errors.As(cause, &netErr) && netErr.Timeout()):
		return fmt.Errorf("the agent on this host could not reach the controller at %s before timing out: a firewall or security group is most likely blocking outbound access to that host and port", target)
	default:
		return fmt.Errorf("the agent on this host could not reach the controller at %s: %v", target, cause)
	}
}

// controllerTarget is the host:port the agent connects to, with the scheme's
// default port filled in so the message always names a concrete port to check.
func controllerTarget(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return net.JoinHostPort(host, port)
}
