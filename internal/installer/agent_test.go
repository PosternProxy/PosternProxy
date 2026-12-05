package installer

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/posternproxy/posternproxy/internal/agentconfig"
)

func TestAgentInstallWritesIdentityWithoutControllerService(t *testing.T) {
	i, stage, commands := fixtureInstallation(t)
	i.agentConfig = &agentconfig.Config{ControllerURL: "https://controller.test", Token: "literal$(touch /tmp/nope)'\"", ServerID: 23}
	if err := i.apply(context.Background(), stage); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(i.path("/etc/posternproxy-agent/config.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), "POSTERNPROXY_SERVER_ID=23") || !strings.Contains(string(config), "literal$(touch /tmp/nope)") {
		t.Fatal("agent identity was lost")
	}
	if _, err := os.Stat(i.path("/etc/systemd/system/posternproxy.service")); !os.IsNotExist(err) {
		t.Fatal("agent installed controller service")
	}
	for _, command := range *commands {
		if strings.HasPrefix(command, "ufw ") {
			t.Fatal("agent installer modified firewall by default")
		}
	}
}
func TestAgentControllerPreflightRejectsRedirectWithoutLeakingToken(t *testing.T) {
	received := false
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received = true; w.WriteHeader(204) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer disposable" || r.URL.Query().Get("server_id") != "2" {
			t.Error("missing identity")
		}
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer origin.Close()
	err := verifyControllerIdentity(context.Background(), agentconfig.Config{ControllerURL: origin.URL, Token: "disposable", ServerID: 2})
	if err == nil || received || strings.Contains(err.Error(), "disposable") {
		t.Fatal("unsafe controller preflight", err)
	}
}

func TestControllerPreflightStatusMessagesAreActionable(t *testing.T) {
	cases := []struct {
		name   string
		status int
		ok     bool
		want   string
	}{
		{"accepted", http.StatusNoContent, true, ""},
		{"rejected identity", http.StatusUnauthorized, false, "server ID (2)"},
		{"incompatible controller", http.StatusNotFound, false, "verify endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))
			defer srv.Close()
			err := verifyControllerIdentity(context.Background(), agentconfig.Config{ControllerURL: srv.URL, Token: "disposable", ServerID: 2})
			if tc.ok {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), "disposable") {
				t.Fatal("preflight error leaked the token")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("message %q missing actionable detail %q", err.Error(), tc.want)
			}
		})
	}
}

func TestControllerPreflightUnreachableNamesHostPortAndCause(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	cases := []struct {
		name   string
		rawURL string
		cause  error
		want   []string
	}{
		{"dns failure", "https://controller.invalid:81", &net.DNSError{Name: "controller.invalid", IsNotFound: true}, []string{"controller.invalid:81", "resolve"}},
		{"connection refused", "wss://10.120.0.3:81", refused, []string{"10.120.0.3:81", "refused"}},
		{"timeout", "https://controller.example", context.DeadlineExceeded, []string{"controller.example:443", "timing out"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, perr := url.Parse(tc.rawURL)
			if perr != nil {
				t.Fatal(perr)
			}
			if u.Scheme == "wss" {
				u.Scheme = "https"
			}
			err := controllerReachabilityError(u, tc.cause)
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("message %q missing %q", err.Error(), want)
				}
			}
		})
	}
}
