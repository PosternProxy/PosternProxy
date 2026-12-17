package installer

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/agentconfig"
)

func privateController(t *testing.T) (string, []byte) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(srv.Close)
	return srv.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func TestControllerPreflightUsesConfiguredCA(t *testing.T) {
	controllerURL, ca := privateController(t)
	config := agentconfig.Config{ControllerURL: controllerURL, Token: "disposable", ServerID: 2}

	err := verifyControllerIdentity(context.Background(), config)
	if err == nil {
		t.Fatal("untrusted controller certificate accepted")
	}
	for _, want := range []string{"does not trust", "intermediate", "POSTERNPROXY_CONTROLLER_CA_FILE"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("message %q missing %q", err, want)
		}
	}

	config.ControllerCA = ca
	if err := verifyControllerIdentity(context.Background(), config); err != nil {
		t.Fatalf("configured CA not used: %v", err)
	}

	// The test certificate does not name localhost.
	config.ControllerURL = strings.Replace(controllerURL, "127.0.0.1", "localhost", 1)
	if err := verifyControllerIdentity(context.Background(), config); err == nil {
		t.Fatal("configured CA disabled hostname verification")
	}
}

func TestAgentInstallWritesAndClearsControllerCA(t *testing.T) {
	i, _, _ := fixtureInstallation(t)
	_, ca := privateController(t)
	i.agentConfig = &agentconfig.Config{ControllerURL: "https://controller.test", Token: "t", ServerID: 2, ControllerCA: ca}
	read := func() string {
		t.Helper()
		if err := i.writeConfig(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(i.path("/etc/posternproxy-agent/config.env"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if !strings.Contains(read(), "\nPOSTERNPROXY_CONTROLLER_CA="+i.agentConfig.EncodedCA()+"\n") {
		t.Fatal("agent service lost the controller CA")
	}
	i.agentConfig.ControllerCA = nil
	if strings.Contains(read(), "POSTERNPROXY_CONTROLLER_CA") {
		t.Fatal("CA from an earlier enrollment kept")
	}
}
