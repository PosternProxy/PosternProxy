package services

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/models"
)

func TestEnrollmentCarriesControllerCAAndRejectsBadFile(t *testing.T) {
	tlsServer := httptest.NewTLSServer(nil)
	defer tlsServer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, ca, 0600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	db := testDB(t)
	svc := NewServerService(db, NewAuditService(db), agent.NewHub(nil, nil), NewAPITokenService(db), nil, [32]byte{}, "https://controller.test", "")
	svc.ConfigureControllerCA(path)
	input := models.CreateServerInput{Name: "manual", Hostname: "remote.test", DeploymentType: "manual"}
	srv, err := svc.Create(ctx, nil, input, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srv.Enrollment.ControllerCA, ca) {
		t.Fatal("manual enrollment lost the controller CA")
	}
	rotated, err := svc.AgentCredentials(ctx, nil, srv.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rotated.ControllerCA, ca) {
		t.Fatal("rotated enrollment lost the controller CA")
	}

	if err := os.WriteFile(path, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if ready, reason := svc.RemoteProvisioningReady(); ready || !strings.Contains(reason, "POSTERNPROXY_CONTROLLER_CA_FILE") {
		t.Fatalf("bad CA file reported ready: %q", reason)
	}
	input.Name = "second"
	if _, err := svc.Create(ctx, nil, input, "127.0.0.1"); err == nil {
		t.Fatal("server created with a bad CA file")
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM servers WHERE name='second'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("refused enrollment left a server record: %d %v", count, err)
	}
	if _, err := svc.AgentCredentials(ctx, nil, srv.ID, "127.0.0.1"); err == nil {
		t.Fatal("credentials rotated with a bad CA file")
	}
	if !svc.ValidateAgentToken(ctx, srv.ID, rotated.Token) {
		t.Fatal("refused rotation revoked the working token")
	}
}
