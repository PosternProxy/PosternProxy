package services

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"

	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/rs/zerolog/log"
)

// HandleMissingManagedKeys resets managed certificates whose node-local private
// keys are absent on serverID (for example after a reprovision or wiped volume),
// re-syncs serverID so unaffected hosts apply immediately, and wakes issuance.
func (s *CertManagerService) HandleMissingManagedKeys(ctx context.Context, serverID int64, keyIDs []string) error {
	if len(keyIDs) == 0 {
		return nil
	}
	const msg = "Node-local private key was missing on serving node; automatic re-issuance scheduled."
	var resetAny bool
	for _, keyID := range keyIDs {
		if certstore.ValidateKeyID(keyID) != nil {
			continue
		}
		res, err := s.db.ExecContext(ctx, `
			UPDATE managed_certificates
			SET key_id = '', cert_path = NULL, issued_domains = '[]', expires_at = NULL, renew_after = NULL,
			    status = ?, last_error = ?, last_attempt_at = NULL,
			    consecutive_failures = 0, next_retry_at = NULL,
			    pending_key_id = '', pending_csr_pem = '', pending_domains = '[]',
			    ari_cert_id = '', ari_next_check_at = NULL, updated_at = datetime('now')
			WHERE server_id = ? AND (key_id = ? OR pending_key_id = ?)`,
			models.ManagedCertPending, msg, serverID, keyID, keyID)
		if err != nil {
			return fmt.Errorf("reset missing managed key %s: %w", keyID, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			resetAny = true
		}
	}
	if !resetAny {
		return nil
	}
	if s.syncSvc != nil {
		if err := s.syncSvc.SyncServer(ctx, serverID); err != nil {
			log.Warn().Err(err).Int64("server_id", serverID).Msg("resync after clearing missing managed keys pending")
		}
	}
	s.Notify()
	return nil
}

// Reissue forces an immediate BYO-CSR issuance attempt for one managed
// certificate. If an existing valid certificate is present and the attempt
// fails (for example because the validator is offline), the active certificate
// continues serving while the status moves to renewal_pending.
func (s *CertManagerService) Reissue(ctx context.Context, callerID *int64, id int64, ip string) (*models.ManagedCertificate, error) {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()

	mc, err := s.loadManagedRowByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if mc == nil {
		return nil, ErrManagedCertNotFound
	}
	srv, err := s.loadServerInfo(ctx, mc.ServerID)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, ErrServerNotFound
	}
	if srv.tlsMode != models.TLSValidationModeRemote {
		return nil, fmt.Errorf("server %q is not in remote TLS validation mode", srv.name)
	}
	var validator *managedServerInfo
	if srv.validatorID != nil {
		validator, err = s.loadServerInfo(ctx, *srv.validatorID)
		if err != nil {
			return nil, err
		}
	}
	if s.audit != nil {
		_ = s.audit.Log(ctx, callerID, "reissue", "managed_certificate", &id, map[string]any{
			"server_id": mc.ServerID,
			"domain":    mc.Domain,
		}, ip)
	}
	issueErr := s.processManagedCert(ctx, *srv, validator, mc, true)
	s.pruneControllerManagedStorage(ctx)
	updated, loadErr := s.getManagedEnriched(ctx, id)
	if loadErr != nil {
		return nil, loadErr
	}
	return updated, issueErr
}

func (s *CertManagerService) loadManagedRowByID(ctx context.Context, id int64) (*models.ManagedCertificate, error) {
	var mc models.ManagedCertificate
	var domainsRaw, issuedRaw, pendingRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, server_id, subject_key, domain, domain_names, issued_domains,
		       key_id, cert_path, expires_at, renew_after,
		       status, last_error, last_attempt_at, consecutive_failures, next_retry_at,
		       pending_key_id, pending_csr_pem, pending_domains, ari_cert_id, ari_next_check_at,
		       created_at, updated_at
		FROM managed_certificates WHERE id = ?`, id).Scan(
		&mc.ID, &mc.ServerID, &mc.SubjectKey, &mc.Domain, &domainsRaw, &issuedRaw,
		&mc.KeyID, &mc.CertPath, &mc.ExpiresAt, &mc.RenewAfter, &mc.Status, &mc.LastError,
		&mc.LastAttemptAt, &mc.ConsecutiveFailures, &mc.NextRetryAt,
		&mc.PendingKeyID, &mc.PendingCSRPEM, &pendingRaw, &mc.ARICertID, &mc.ARINextCheckAt,
		&mc.CreatedAt, &mc.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	mc.DomainNames = parseManagedDomains(domainsRaw, mc.Domain)
	mc.IssuedDomains = parseIssuedDomains(issuedRaw)
	mc.PendingDomains = parseIssuedDomains(pendingRaw)
	return &mc, nil
}

func (s *CertManagerService) getManagedEnriched(ctx context.Context, id int64) (*models.ManagedCertificate, error) {
	var mc models.ManagedCertificate
	var domainsRaw, issuedRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT mc.id, mc.server_id, srv.name, srv.validator_server_id, COALESCE(val.name, ''),
		       mc.subject_key, mc.domain, mc.domain_names, mc.issued_domains,
		       mc.key_id, mc.cert_path, mc.expires_at, mc.renew_after,
		       mc.status, mc.last_error, mc.last_attempt_at, mc.consecutive_failures, mc.next_retry_at,
		       mc.created_at, mc.updated_at
		FROM managed_certificates mc
		JOIN servers srv ON srv.id = mc.server_id
		LEFT JOIN servers val ON val.id = srv.validator_server_id
		WHERE mc.id = ?`, id).Scan(
		&mc.ID, &mc.ServerID, &mc.ServerName, &mc.ValidatorServerID, &mc.ValidatorServerName,
		&mc.SubjectKey, &mc.Domain, &domainsRaw, &issuedRaw,
		&mc.KeyID, &mc.CertPath, &mc.ExpiresAt, &mc.RenewAfter,
		&mc.Status, &mc.LastError, &mc.LastAttemptAt, &mc.ConsecutiveFailures, &mc.NextRetryAt,
		&mc.CreatedAt, &mc.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, ErrManagedCertNotFound
	}
	if err != nil {
		return nil, err
	}
	mc.DomainNames = parseManagedDomains(domainsRaw, mc.Domain)
	mc.IssuedDomains = parseIssuedDomains(issuedRaw)
	if mc.ValidatorServerID != nil {
		mc.ValidatorOnline = s.isNodeOnline(*mc.ValidatorServerID)
	}
	return &mc, nil
}

func (s *CertManagerService) pruneControllerManagedStorage(ctx context.Context) {
	if s.store.Root == "" {
		return
	}
	rows, err := s.db.QueryContext(ctx, `SELECT server_id, key_id, pending_key_id, cert_path FROM managed_certificates`)
	if err != nil {
		log.Warn().Err(err).Msg("read active managed certificates for storage GC")
		return
	}
	defer rows.Close()

	keepLocalKeys := make(map[string]bool)
	keepCertDirs := make(map[string]bool)
	for rows.Next() {
		var serverID int64
		var keyID, pendingKeyID string
		var certPath sql.NullString
		if err := rows.Scan(&serverID, &keyID, &pendingKeyID, &certPath); err != nil {
			continue
		}
		if serverID == 1 && keyID != "" {
			keepLocalKeys[keyID] = true
		}
		if serverID == 1 && pendingKeyID != "" {
			keepLocalKeys[pendingKeyID] = true
		}
		if certPath.Valid && certPath.String != "" {
			keepCertDirs[filepath.Base(filepath.Dir(certPath.String))] = true
		}
	}
	if err := s.store.PruneManagedKeys(keepLocalKeys, s.pruneGrace); err != nil {
		log.Warn().Err(err).Msg("prune superseded local managed keys")
	}
	if err := s.store.PruneManagedCerts(keepCertDirs, s.pruneGrace); err != nil {
		log.Warn().Err(err).Msg("prune superseded managed certificate chains")
	}
}
