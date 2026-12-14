package services

import (
	"context"
	"crypto"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/acmeclient"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/certstore"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/security"
	"github.com/rs/zerolog/log"
)

func (s *CertManagerService) processManagedCert(ctx context.Context, srv managedServerInfo, validator *managedServerInfo, mc *models.ManagedCertificate, forceNewKey bool) error {
	domains := mc.DomainNames
	if len(domains) == 0 && mc.Domain != "" {
		domains = []string{mc.Domain}
	}
	if len(domains) == 0 {
		return fmt.Errorf("managed certificate %d has no target domains", mc.ID)
	}
	if len(domains) > acmeclient.MaxSANDomains {
		msg := fmt.Sprintf("Host lists %d domains, exceeding the %d-SAN certificate limit.", len(domains), acmeclient.MaxSANDomains)
		_ = s.recordDegraded(ctx, mc, msg, nil)
		return fmt.Errorf("%s", msg)
	}
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			msg := "Wildcard domains require DNS-01 and cannot be issued via HTTP-01 remote validation."
			_ = s.recordDegraded(ctx, mc, msg, nil)
			return fmt.Errorf("%s", msg)
		}
	}
	if validator == nil {
		msg := "No remote TLS validator server is configured for this server."
		_ = s.recordDegraded(ctx, mc, msg, nil)
		return fmt.Errorf("%s", msg)
	}
	if validator.tlsMode == models.TLSValidationModeRemote {
		msg := fmt.Sprintf("Validator server %q is in remote mode; validator chaining is not supported.", validator.name)
		_ = s.recordDegraded(ctx, mc, msg, nil)
		return fmt.Errorf("%s", msg)
	}
	if !s.isNodeOnline(validator.id) {
		msg := fmt.Sprintf("Validator server %q is unreachable; renewal is pending while the existing certificate continues serving.", validator.name)
		if !s.hasValidExistingCert(mc) {
			msg = fmt.Sprintf("Validator server %q is unreachable; waiting for validator to come online before issuing certificate.", validator.name)
		}
		_ = s.recordDegraded(ctx, mc, msg, nil)
		return fmt.Errorf("%s", msg)
	}
	if !srv.isLocal && !s.isNodeOnline(srv.id) {
		msg := fmt.Sprintf("Serving server %q is offline; cannot generate CSR for %s.", srv.name, strings.Join(domains, ", "))
		_ = s.recordDegraded(ctx, mc, msg, nil)
		return fmt.Errorf("%s", msg)
	}
	return s.issueDomain(ctx, srv, *validator, mc, domains, forceNewKey)
}

func (s *CertManagerService) issueDomain(ctx context.Context, srv, validator managedServerInfo, mc *models.ManagedCertificate, domains []string, forceNewKey bool) error {
	client, err := s.ensureACMEClient(ctx)
	if err != nil {
		_ = s.recordDegraded(ctx, mc, fmt.Sprintf("ACME account initialization failed: %v", err), err)
		return err
	}

	keyID, csrPEM, csrDER, err := s.obtainOrReuseCSR(ctx, srv, mc, domains, forceNewKey)
	if err != nil {
		_ = s.recordDegraded(ctx, mc, fmt.Sprintf("CSR generation on serving node %q failed: %v", srv.name, err), err)
		return err
	}

	presenter := &validatorPresenter{svc: s, validator: validator}
	replacesID := replacesCertIDForOrder(mc, domains)
	certPEM, err := client.ObtainCert(ctx, domains, csrDER, presenter, replacesID)
	if err != nil {
		_ = s.recordDegraded(ctx, mc, fmt.Sprintf("ACME HTTP-01 issuance via validator %q failed: %v", validator.name, err), err)
		return err
	}

	leaf, err := certstore.VerifyCertMatchesCSR(certPEM, csrPEM, domains)
	if err != nil {
		_ = s.recordDegraded(ctx, mc, fmt.Sprintf("Issued certificate failed verification: %v", err), err)
		return err
	}

	certPath, err := s.store.SaveManagedCert(mc.ID, keyID, certPEM)
	if err != nil {
		_ = s.recordDegraded(ctx, mc, fmt.Sprintf("Failed to stage issued certificate: %v", err), err)
		return err
	}

	issuedJSON, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	now := s.now()
	ariCertID, _ := acmeclient.CertID(leaf)
	fallbackRenew := computeRenewAfter(leaf.NotBefore, leaf.NotAfter)
	renewAfter, ariNextCheck := s.selectInitialRenewalSchedule(ctx, client, ariCertID, fallbackRenew)

	if _, err := s.db.ExecContext(ctx, `
		UPDATE managed_certificates
		SET key_id = ?, cert_path = ?, issued_domains = ?, expires_at = ?, renew_after = ?,
		    status = ?, last_error = '', last_attempt_at = ?,
		    consecutive_failures = 0, next_retry_at = NULL,
		    pending_key_id = '', pending_csr_pem = '', pending_domains = '[]',
		    ari_cert_id = ?, ari_next_check_at = ?, updated_at = datetime('now')
		WHERE id = ?`,
		keyID,
		certPath,
		string(issuedJSON),
		leaf.NotAfter.UTC().Format(time.RFC3339),
		renewAfter.UTC().Format(time.RFC3339),
		models.ManagedCertActive,
		now.Format(time.RFC3339),
		ariCertID,
		ariNextCheck,
		mc.ID,
	); err != nil {
		return fmt.Errorf("persist issued managed certificate: %w", err)
	}
	s.recordAttempt(ctx, mc, now, secevent.OutcomeSucceeded, "")
	if err := s.completeHandover(ctx, srv.id, string(issuedJSON)); err != nil {
		return err
	}

	if s.syncSvc != nil {
		if err := s.syncSvc.SyncServer(ctx, srv.id); err != nil {
			log.Warn().Err(err).Int64("server_id", srv.id).Strs("domains", domains).Msg("managed certificate issued; sync to serving node pending")
		}
	}
	return nil
}

// completeHandover stops Caddy managing its own certificates for domains that now
// have a managed one.
func (s *CertManagerService) completeHandover(ctx context.Context, serverID int64, issuedJSON string) error {
	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers SET tls_handover_domains = (
			SELECT json_group_array(value) FROM json_each(servers.tls_handover_domains)
			WHERE value NOT IN (SELECT value FROM json_each(?)))
		WHERE id = ?`, issuedJSON, serverID); err != nil {
		return fmt.Errorf("complete TLS handover: %w", err)
	}
	return nil
}

func (s *CertManagerService) obtainOrReuseCSR(ctx context.Context, srv managedServerInfo, mc *models.ManagedCertificate, domains []string, forceNewKey bool) (keyID string, csrPEM, csrDER []byte, err error) {
	if !forceNewKey && mc.PendingKeyID != "" && mc.PendingCSRPEM != "" && slices.Equal(mc.PendingDomains, domains) {
		canReuse := true
		if srv.isLocal {
			if _, loadErr := s.store.LoadManagedKey(mc.PendingKeyID); loadErr != nil {
				canReuse = false
			}
		}
		if canReuse {
			if _, der, parseErr := certstore.ParseCSR([]byte(mc.PendingCSRPEM)); parseErr == nil {
				return mc.PendingKeyID, []byte(mc.PendingCSRPEM), der, nil
			}
		}
	}
	keyID, err = certstore.NewKeyID()
	if err != nil {
		return "", nil, nil, err
	}
	csrPEM, err = s.requestCSR(ctx, srv, keyID, domains)
	if err != nil {
		return "", nil, nil, err
	}
	_, csrDER, err = certstore.ParseCSR(csrPEM)
	if err != nil {
		return "", nil, nil, fmt.Errorf("invalid CSR: %w", err)
	}
	domainsJSON, err := json.Marshal(domains)
	if err != nil {
		return "", nil, nil, err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE managed_certificates
		SET pending_key_id = ?, pending_csr_pem = ?, pending_domains = ?, updated_at = datetime('now')
		WHERE id = ?`, keyID, string(csrPEM), string(domainsJSON), mc.ID); err != nil {
		return "", nil, nil, fmt.Errorf("persist pending CSR: %w", err)
	}
	mc.PendingKeyID = keyID
	mc.PendingCSRPEM = string(csrPEM)
	mc.PendingDomains = domains
	return keyID, csrPEM, csrDER, nil
}

func computeRenewAfter(notBefore, notAfter time.Time) time.Time {
	lifetime := notAfter.Sub(notBefore)
	lead := defaultRenewLead
	if third := lifetime / 3; third > 0 && third < lead {
		lead = third
	}
	return notAfter.Add(-lead)
}

// requestCSR asks the serving node to generate its own private key and return
// only the public CSR covering domains. For the local server the key is
// encrypted at rest under the controller's store; for remote agents the key
// never leaves the agent.
func (s *CertManagerService) requestCSR(ctx context.Context, srv managedServerInfo, keyID string, domains []string) ([]byte, error) {
	if srv.isLocal {
		keyPEM, csrPEM, err := certstore.GenerateCSR(domains)
		if err != nil {
			return nil, err
		}
		if _, err := s.store.SaveManagedKey(keyID, keyPEM); err != nil {
			return nil, fmt.Errorf("persist local managed key: %w", err)
		}
		return csrPEM, nil
	}
	if s.hub == nil {
		return nil, agent.ErrAgentOffline
	}
	cmdID, err := newCommandID()
	if err != nil {
		return nil, err
	}
	msg, err := agent.NewMessage(agent.KindGenerateCSR, agent.GenerateCSRPayload{
		KeyID:   keyID,
		Domains: domains,
	})
	if err != nil {
		return nil, err
	}
	msg.ID = cmdID
	rpcCtx, cancel := context.WithTimeout(ctx, agentRPCTimeout)
	defer cancel()
	reply, err := s.hub.SendAndWait(rpcCtx, srv.id, msg)
	if err != nil {
		return nil, err
	}
	var res agent.CSRResultPayload
	if err := json.Unmarshal(reply.Payload, &res); err != nil {
		return nil, fmt.Errorf("decode CSR result: %w", err)
	}
	if !res.Success {
		return nil, fmt.Errorf("%s", res.Error)
	}
	if res.KeyID != keyID {
		return nil, fmt.Errorf("mismatched key identifier in CSR reply")
	}
	return res.CSRPEM, nil
}

func (s *CertManagerService) ensureACMEClient(ctx context.Context) (*acmeclient.Client, error) {
	s.acmeMu.Lock()
	defer s.acmeMu.Unlock()
	if s.cachedACME != nil {
		return s.cachedACME, nil
	}
	var acctURL, encKey string
	err := s.db.QueryRowContext(ctx,
		`SELECT account_url, key_encrypted FROM acme_accounts WHERE directory_url = ?`, s.acmeDir,
	).Scan(&acctURL, &encKey)

	var signer crypto.Signer
	switch {
	case err == nil:
		rawPEM, decErr := security.Decrypt(s.store.Key, encKey)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt ACME account key: %w", decErr)
		}
		signer, err = acmeclient.ParseAccountKey([]byte(rawPEM))
		if err != nil {
			return nil, err
		}
	case err == sql.ErrNoRows:
		var keyPEM []byte
		signer, keyPEM, err = acmeclient.GenerateAccountKey()
		if err != nil {
			return nil, err
		}
		encKey, err = security.Encrypt(s.store.Key, string(keyPEM))
		if err != nil {
			return nil, fmt.Errorf("encrypt ACME account key: %w", err)
		}
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO acme_accounts (directory_url, account_url, key_encrypted) VALUES (?, '', ?)`,
			s.acmeDir, encKey); err != nil {
			return nil, fmt.Errorf("store ACME account key: %w", err)
		}
	default:
		return nil, fmt.Errorf("load ACME account: %w", err)
	}

	client := acmeclient.New(s.acmeDir, signer, s.httpClient)
	if acctURL == "" {
		regURL, err := client.EnsureAccount(ctx)
		if err != nil {
			return nil, err
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE acme_accounts SET account_url = ?, updated_at = datetime('now') WHERE directory_url = ?`,
			regURL, s.acmeDir); err != nil {
			return nil, fmt.Errorf("record ACME account registration: %w", err)
		}
	} else {
		client.SetAccountURL(acctURL)
	}
	s.cachedACME = client
	return client, nil
}

type validatorPresenter struct {
	svc       *CertManagerService
	validator managedServerInfo
}

func (p *validatorPresenter) Present(ctx context.Context, host, token, keyAuth string) error {
	ch := caddy.ACMEChallenge{Host: host, Token: token, KeyAuth: keyAuth}
	if err := caddy.ValidateACMEChallenge(ch); err != nil {
		return err
	}
	p.svc.setActiveChallenge(p.validator.id, ch)
	if p.validator.isLocal {
		if p.svc.syncSvc == nil {
			p.svc.clearActiveChallenge(p.validator.id, token)
			return fmt.Errorf("local sync service unavailable")
		}
		if err := p.svc.syncSvc.SyncServer(ctx, p.validator.id); err != nil {
			p.svc.clearActiveChallenge(p.validator.id, token)
			return fmt.Errorf("apply challenge route on local validator: %w", err)
		}
		return nil
	}
	// If the remote validator has never applied a config yet (fresh enrollment
	// or startup race), push a full reconciled config carrying the challenge
	// directly instead of patching a route array that does not exist yet.
	if p.needsInitialSync(ctx) {
		if err := p.syncValidatorAndWait(ctx); err != nil {
			p.svc.clearActiveChallenge(p.validator.id, token)
			return fmt.Errorf("initial sync of validator %q with challenge: %w", p.validator.name, err)
		}
		return nil
	}
	if err := p.sendChallengeCommand(ctx, agent.ACMEChallengePayload{
		Action:  "present",
		Host:    ch.Host,
		Token:   ch.Token,
		KeyAuth: ch.KeyAuth,
	}); err != nil {
		// Fall back to a full sync if the fast route patch failed (for example,
		// Caddy restarted on the validator and lost its in-memory config).
		if fallbackErr := p.syncValidatorAndWait(ctx); fallbackErr == nil {
			return nil
		}
		p.svc.clearActiveChallenge(p.validator.id, token)
		return err
	}
	return nil
}

func (p *validatorPresenter) needsInitialSync(ctx context.Context) bool {
	if p.svc.syncSvc == nil {
		return false
	}
	state, err := p.svc.syncSvc.State(ctx, p.validator.id)
	if err != nil {
		return false
	}
	return state.AppliedRevision == 0
}

func (p *validatorPresenter) syncValidatorAndWait(ctx context.Context) error {
	if p.svc.syncSvc == nil {
		return fmt.Errorf("sync service unavailable")
	}
	if _, err := p.svc.db.ExecContext(ctx, `
		UPDATE server_config_state
		SET desired_revision = desired_revision + 1, status = 'queued', error = '', updated_at = datetime('now')
		WHERE server_id = ?`, p.validator.id); err != nil {
		return err
	}
	if err := p.svc.syncSvc.SyncServer(ctx, p.validator.id); err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, agentRPCTimeout)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := p.svc.syncSvc.State(waitCtx, p.validator.id)
		if err == nil {
			if state.Status == "applied" && state.AppliedRevision >= state.DesiredRevision {
				return nil
			}
			if state.Status == "failed" {
				return fmt.Errorf("validator sync failed: %s", state.Error)
			}
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("timed out waiting for validator config sync: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func (p *validatorPresenter) Clean(ctx context.Context, host, token string) error {
	p.svc.clearActiveChallenge(p.validator.id, token)
	if p.validator.isLocal {
		if p.svc.syncSvc == nil {
			return nil
		}
		return p.svc.syncSvc.SyncServer(ctx, p.validator.id)
	}
	return p.sendChallengeCommand(ctx, agent.ACMEChallengePayload{
		Action: "clean",
		Host:   host,
		Token:  token,
	})
}

func (p *validatorPresenter) sendChallengeCommand(ctx context.Context, payload agent.ACMEChallengePayload) error {
	if p.svc.hub == nil {
		return agent.ErrAgentOffline
	}
	cmdID, err := newCommandID()
	if err != nil {
		return err
	}
	msg, err := agent.NewMessage(agent.KindACMEChallenge, payload)
	if err != nil {
		return err
	}
	msg.ID = cmdID
	rpcCtx, cancel := context.WithTimeout(ctx, agentRPCTimeout)
	defer cancel()
	reply, err := p.svc.hub.SendAndWait(rpcCtx, p.validator.id, msg)
	if err != nil {
		return err
	}
	var res agent.CommandResultPayload
	if err := json.Unmarshal(reply.Payload, &res); err != nil {
		return fmt.Errorf("decode challenge result: %w", err)
	}
	if !res.Success {
		return fmt.Errorf("%s", res.Error)
	}
	return nil
}

func (s *CertManagerService) setActiveChallenge(serverID int64, ch caddy.ACMEChallenge) {
	s.challengesMu.Lock()
	defer s.challengesMu.Unlock()
	if s.activeChallenges[serverID] == nil {
		s.activeChallenges[serverID] = make(map[string]caddy.ACMEChallenge)
	}
	s.activeChallenges[serverID][ch.Token] = ch
}

func (s *CertManagerService) clearActiveChallenge(serverID int64, token string) {
	s.challengesMu.Lock()
	defer s.challengesMu.Unlock()
	if m := s.activeChallenges[serverID]; m != nil {
		delete(m, token)
		if len(m) == 0 {
			delete(s.activeChallenges, serverID)
		}
	}
}
