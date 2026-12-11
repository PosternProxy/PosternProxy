package services

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/posternproxy/posternproxy/internal/models"
)

const serverSelectColumns = `
	id, name, hostname, ssh_port, ssh_user, ssh_auth_method,
	agent_token_hash, status, provision_log, is_local, last_seen_at,
	created_at, updated_at, caddy_version, agent_version, uptime_seconds, active_routes, last_status_at,
	deployment_type, ssh_host_key, http2_enabled, tls_validation_mode, validator_server_id, tls_cert_grouping`

// SetTLSValidation updates a server's TLS validation mode ("self" or "remote"),
// its optional validator server reference, and its certificate grouping mode
// ("per_domain" or "per_host"). Rejects self-references, non-existent
// validators, and validator chains. Audits the change with actor, IP, and
// before/after state.
func (s *ServerService) SetTLSValidation(ctx context.Context, callerID *int64, id int64, upd models.TLSValidationUpdate, ip string) error {
	existing, err := s.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if existing == nil {
		return ErrServerNotFound
	}

	mode := strings.TrimSpace(upd.TLSValidationMode)
	grouping := strings.TrimSpace(upd.TLSCertGrouping)
	if grouping == "" {
		grouping = existing.TLSCertGrouping
	}
	if grouping == "" {
		grouping = models.TLSCertGroupingPerDomain
	}
	if grouping != models.TLSCertGroupingPerDomain && grouping != models.TLSCertGroupingPerHost {
		return fmt.Errorf("tls_cert_grouping must be %q or %q", models.TLSCertGroupingPerDomain, models.TLSCertGroupingPerHost)
	}

	var validatorID *int64
	switch mode {
	case models.TLSValidationModeSelf:
		validatorID = nil
		grouping = models.TLSCertGroupingPerDomain
	case models.TLSValidationModeRemote:
		if upd.ValidatorServerID == nil || *upd.ValidatorServerID <= 0 {
			return fmt.Errorf("validator_server_id is required when tls_validation_mode is remote")
		}
		if *upd.ValidatorServerID == id {
			return fmt.Errorf("a server cannot use itself as its remote TLS validator")
		}
		validator, err := s.GetByID(ctx, *upd.ValidatorServerID)
		if err != nil {
			return err
		}
		if validator == nil {
			return fmt.Errorf("validator server not found")
		}
		if validator.TLSValidationMode == models.TLSValidationModeRemote {
			return fmt.Errorf("validator server %q is itself in remote validation mode; validator chains are not supported", validator.Name)
		}
		hasDeps, err := s.hasValidatorDependents(ctx, id)
		if err != nil {
			return err
		}
		if hasDeps {
			return fmt.Errorf("cannot switch server %q to remote validation mode while other servers use it as their validator", existing.Name)
		}
		v := *upd.ValidatorServerID
		validatorID = &v
	default:
		return fmt.Errorf("tls_validation_mode must be %q or %q", models.TLSValidationModeSelf, models.TLSValidationModeRemote)
	}

	handover := "[]"
	if mode == models.TLSValidationModeRemote && existing.TLSValidationMode == models.TLSValidationModeSelf {
		if handover, err = s.acmeDomains(ctx, id); err != nil {
			return err
		}
	}
	stayingRemote := mode == models.TLSValidationModeRemote && existing.TLSValidationMode == mode
	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers
		SET tls_validation_mode = ?, validator_server_id = ?, tls_cert_grouping = ?,
		    tls_handover_domains = CASE WHEN ? THEN tls_handover_domains ELSE ? END,
		    updated_at = datetime('now')
		WHERE id = ?`, mode, validatorID, grouping, stayingRemote, handover, id); err != nil {
		return fmt.Errorf("update tls validation settings: %w", err)
	}

	s.audit.Log(ctx, callerID, "update", "server", &id, map[string]any{
		"before": map[string]any{
			"tls_validation_mode": existing.TLSValidationMode,
			"validator_server_id": existing.ValidatorServerID,
			"tls_cert_grouping":   existing.TLSCertGrouping,
		},
		"after": map[string]any{
			"tls_validation_mode": mode,
			"validator_server_id": validatorID,
			"tls_cert_grouping":   grouping,
		},
	}, ip)
	return nil
}

// acmeDomains returns the JSON list of domains whose certificates Caddy manages
// itself on a self-validating server.
func (s *ServerService) acmeDomains(ctx context.Context, id int64) (string, error) {
	rows, err := s.db.QueryContext(ctx, acmeHostsQuery, id, id, id)
	if err != nil {
		return "", fmt.Errorf("read hosted domains: %w", err)
	}
	defer rows.Close()
	domains := []string{}
	for rows.Next() {
		var kind, raw string
		var hostID int64
		if err := rows.Scan(&kind, &hostID, &raw); err != nil {
			return "", err
		}
		domains = append(domains, normalizeDomainList(raw)...)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	blob, err := json.Marshal(domains)
	return string(blob), err
}

func (s *ServerService) hasValidatorDependents(ctx context.Context, validatorID int64) (bool, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE validator_server_id = ?`, validatorID).Scan(&count); err != nil {
		return false, fmt.Errorf("check validator dependents: %w", err)
	}
	return count > 0, nil
}

func (s *ServerService) ensureNotValidator(ctx context.Context, id int64) error {
	hasDeps, err := s.hasValidatorDependents(ctx, id)
	if err != nil {
		return err
	}
	if hasDeps {
		return fmt.Errorf("cannot delete server while other servers use it as their TLS validator")
	}
	return nil
}
