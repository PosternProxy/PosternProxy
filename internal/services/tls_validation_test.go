package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/models"
)

func insertNamedServer(t *testing.T, s *ServerService, name, hostname string) int64 {
	t.Helper()
	res, err := s.db.Exec(`
		INSERT INTO servers (name, hostname, ssh_port, ssh_user, ssh_auth_method, ssh_credentials_encrypted, agent_token_hash, status, deployment_type)
		VALUES (?, ?, 22, 'root', 'password', '', '', 'online', 'manual')`, name, hostname)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSetTLSValidation_RulesAndAudit(t *testing.T) {
	db := testDB(t)
	audit := NewAuditService(db)
	var encKey [32]byte
	encKey[0] = 9
	svc := NewServerService(db, audit, nil, nil, nil, encKey, "", "")
	ctx := context.Background()

	edgeID := insertNamedServer(t, svc, "edge-1", "203.0.113.10")
	internalID := insertNamedServer(t, svc, "internal-1", "10.20.30.40")
	otherID := insertNamedServer(t, svc, "internal-2", "10.20.30.41")

	srv, err := svc.GetByID(ctx, internalID)
	if err != nil || srv.TLSValidationMode != models.TLSValidationModeSelf || srv.ValidatorServerID != nil || srv.TLSCertGrouping != models.TLSCertGroupingPerDomain {
		t.Fatalf("unexpected default TLS validation: %+v err=%v", srv, err)
	}

	// Reject invalid mode and invalid cert grouping.
	if err := svc.SetTLSValidation(ctx, nil, internalID, models.TLSValidationUpdate{TLSValidationMode: "dns"}, "192.0.2.1"); err == nil {
		t.Fatal("expected invalid mode to be rejected")
	}
	if err := svc.SetTLSValidation(ctx, nil, internalID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &edgeID,
		TLSCertGrouping:   "wildcard_everything",
	}, "192.0.2.1"); err == nil {
		t.Fatal("expected invalid tls_cert_grouping to be rejected")
	}
	// Reject remote without validator.
	if err := svc.SetTLSValidation(ctx, nil, internalID, models.TLSValidationUpdate{TLSValidationMode: models.TLSValidationModeRemote}, "192.0.2.1"); err == nil {
		t.Fatal("expected missing validator_server_id to be rejected")
	}
	// Reject self-reference.
	if err := svc.SetTLSValidation(ctx, nil, internalID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &internalID,
	}, "192.0.2.1"); err == nil {
		t.Fatal("expected self-reference validator to be rejected")
	}
	// Reject non-existent validator.
	missingID := int64(9999)
	if err := svc.SetTLSValidation(ctx, nil, internalID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &missingID,
	}, "192.0.2.1"); err == nil {
		t.Fatal("expected non-existent validator to be rejected")
	}

	// Valid transition: internal-1 -> remote using edge-1 as validator.
	actorID := int64(1)
	if _, err := db.Exec(`INSERT INTO users (id, email, name, password_hash, role) VALUES (1, 'admin@example.com', 'Admin', 'x', 'admin')`); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetTLSValidation(ctx, &actorID, internalID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &edgeID,
		TLSCertGrouping:   models.TLSCertGroupingPerHost,
	}, "192.0.2.55"); err != nil {
		t.Fatalf("valid SetTLSValidation failed: %v", err)
	}

	updated, err := svc.GetByID(ctx, internalID)
	if err != nil || updated.TLSValidationMode != models.TLSValidationModeRemote || updated.ValidatorServerID == nil || *updated.ValidatorServerID != edgeID || updated.TLSCertGrouping != models.TLSCertGroupingPerHost {
		t.Fatalf("unexpected updated server: %+v err=%v", updated, err)
	}

	// Verify audit entry recorded actor, IP, before, and after.
	var auditUserID int64
	var auditIP, detailsJSON string
	if err := db.QueryRow(`SELECT user_id, ip_address, details FROM audit_log WHERE resource_type='server' AND resource_id=? ORDER BY id DESC LIMIT 1`, internalID).
		Scan(&auditUserID, &auditIP, &detailsJSON); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if auditUserID != actorID || auditIP != "192.0.2.55" {
		t.Fatalf("unexpected audit actor/ip: user=%d ip=%q", auditUserID, auditIP)
	}
	var details map[string]map[string]any
	if err := json.Unmarshal([]byte(detailsJSON), &details); err != nil {
		t.Fatalf("unmarshal audit details: %v", err)
	}
	if details["before"]["tls_validation_mode"] != "self" || details["after"]["tls_validation_mode"] != "remote" ||
		details["before"]["tls_cert_grouping"] != "per_domain" || details["after"]["tls_cert_grouping"] != "per_host" {
		t.Fatalf("audit before/after mismatch: %s", detailsJSON)
	}

	// Reject validator chain: internal-2 cannot use internal-1 (which is remote).
	if err := svc.SetTLSValidation(ctx, &actorID, otherID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &internalID,
	}, "192.0.2.55"); err == nil || !strings.Contains(err.Error(), "chain") {
		t.Fatalf("expected validator chain rejection, got: %v", err)
	}

	// Reject switching edge-1 to remote while internal-1 depends on it.
	localID := int64(1)
	if err := svc.SetTLSValidation(ctx, &actorID, edgeID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeRemote,
		ValidatorServerID: &localID,
	}, "192.0.2.55"); err == nil {
		t.Fatal("expected rejection when switching an active validator to remote mode")
	}

	// Reject deleting edge-1 while internal-1 depends on it.
	if err := svc.Delete(ctx, &actorID, edgeID, "192.0.2.55"); err == nil {
		t.Fatal("expected rejection when deleting a server referenced as a validator")
	}

	// Switching internal-1 back to self clears validator_server_id and unlocks edge-1 deletion.
	if err := svc.SetTLSValidation(ctx, &actorID, internalID, models.TLSValidationUpdate{
		TLSValidationMode: models.TLSValidationModeSelf,
	}, "192.0.2.55"); err != nil {
		t.Fatalf("switch back to self: %v", err)
	}
	reverted, err := svc.GetByID(ctx, internalID)
	if err != nil || reverted.TLSValidationMode != models.TLSValidationModeSelf || reverted.ValidatorServerID != nil {
		t.Fatalf("expected self mode with nil validator, got %+v err=%v", reverted, err)
	}
	if err := svc.Delete(ctx, &actorID, edgeID, "192.0.2.55"); err != nil {
		t.Fatalf("expected edge delete to succeed once unreferenced: %v", err)
	}
}
