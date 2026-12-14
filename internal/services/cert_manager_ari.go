package services

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/acmeclient"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/rs/zerolog/log"
)

const (
	defaultARIPollInterval = 6 * time.Hour
	maxBackoffWindow       = 24 * time.Hour
)

// backoffMultipliers scale retryBackoff across consecutive failures:
// with the 5m default this yields 5m -> 15m -> 1h -> 6h -> 24h.
var backoffMultipliers = []int{1, 3, 12, 72, 288}

func (s *CertManagerService) recordDegraded(ctx context.Context, mc *models.ManagedCertificate, msg string, cause error) error {
	status := models.ManagedCertError
	if s.hasValidExistingCert(mc) {
		status = models.ManagedCertRenewalPending
	}
	now := s.now()
	failures := mc.ConsecutiveFailures + 1
	delay, globalRL := s.computeRetryDelay(failures, cause)
	var nextRetry *string
	if delay > 0 {
		t := now.Add(delay).UTC().Format(time.RFC3339)
		nextRetry = &t
		if globalRL {
			s.setGlobalRateLimit(now.Add(delay))
		}
	}
	nowStr := now.Format(time.RFC3339)
	mc.ConsecutiveFailures = failures
	mc.NextRetryAt = nextRetry
	_, err := s.db.ExecContext(ctx, `
		UPDATE managed_certificates
		SET status = ?, last_error = ?, last_attempt_at = ?,
		    consecutive_failures = ?, next_retry_at = ?, updated_at = datetime('now')
		WHERE id = ?`, status, msg, nowStr, failures, nextRetry, mc.ID)
	s.recordAttempt(ctx, mc, now, secevent.OutcomeFailed, msg)
	return err
}

func (s *CertManagerService) computeRetryDelay(failures int, cause error) (time.Duration, bool) {
	var base time.Duration
	if s.retryBackoff > 0 {
		idx := failures - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(backoffMultipliers) {
			idx = len(backoffMultipliers) - 1
		}
		base = s.retryBackoff * time.Duration(backoffMultipliers[idx])
		if base > maxBackoffWindow {
			base = maxBackoffWindow
		}
	}
	if cause == nil {
		return base, false
	}
	rl, ok := acmeclient.InspectRateLimit(cause)
	if !ok {
		return base, false
	}
	delay := base
	if rl.RetryAfter > delay {
		delay = rl.RetryAfter
	}
	if rl.RetryAfter <= 0 && s.retryBackoff > 0 {
		if floor := s.retryBackoff * 12; floor > delay {
			delay = floor
		}
	}
	if delay > maxBackoffWindow && rl.RetryAfter <= maxBackoffWindow {
		delay = maxBackoffWindow
	}
	return delay, rl.Global
}

func (s *CertManagerService) setGlobalRateLimit(until time.Time) {
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	if until.After(s.rateLimitUntil) {
		s.rateLimitUntil = until
	}
}

func (s *CertManagerService) isGloballyRateLimited() bool {
	s.rateLimitMu.RLock()
	until := s.rateLimitUntil
	s.rateLimitMu.RUnlock()
	return !until.IsZero() && s.now().Before(until)
}

func (s *CertManagerService) isARIUnsupported() bool {
	s.rateLimitMu.RLock()
	defer s.rateLimitMu.RUnlock()
	return s.ariUnsupported
}

func (s *CertManagerService) markARIUnsupported() {
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	s.ariUnsupported = true
}

// refreshARIIfDue polls the CA's RFC 9773 renewalInfo endpoint when an active
// certificate's ARI check interval has elapsed, updating renew_after if the CA
// advertises an earlier or adjusted renewal window (e.g. early revocation).
func (s *CertManagerService) refreshARIIfDue(ctx context.Context, mc *models.ManagedCertificate) {
	if mc.ARICertID == "" || !s.hasValidExistingCert(mc) || s.isARIUnsupported() {
		return
	}
	now := s.now()
	if mc.ARINextCheckAt != nil {
		if nextAt, err := time.Parse(time.RFC3339, *mc.ARINextCheckAt); err == nil && now.Before(nextAt) {
			return
		}
	}
	client, err := s.ensureACMEClient(ctx)
	if err != nil {
		return
	}
	info, err := client.GetRenewalInfo(ctx, mc.ARICertID)
	if err != nil {
		if errors.Is(err, acmeclient.ErrARIUnsupported) {
			s.markARIUnsupported()
			return
		}
		nextCheck := now.Add(defaultARIPollInterval).UTC().Format(time.RFC3339)
		_, _ = s.db.ExecContext(ctx,
			`UPDATE managed_certificates SET ari_next_check_at = ?, updated_at = datetime('now') WHERE id = ?`,
			nextCheck, mc.ID)
		mc.ARINextCheckAt = &nextCheck
		log.Debug().Err(err).Int64("managed_cert_id", mc.ID).Msg("ARI renewalInfo poll failed; keeping current renewal schedule")
		return
	}
	selected := info.SelectRenewalTime(now)
	renewStr := selected.UTC().Format(time.RFC3339)
	nextCheck := now.Add(info.RetryAfter).UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE managed_certificates SET renew_after = ?, ari_next_check_at = ?, updated_at = datetime('now') WHERE id = ?`,
		renewStr, nextCheck, mc.ID); err != nil {
		return
	}
	mc.RenewAfter = &renewStr
	mc.ARINextCheckAt = &nextCheck
}

func (s *CertManagerService) selectInitialRenewalSchedule(ctx context.Context, client *acmeclient.Client, ariCertID string, fallback time.Time) (renewAfter time.Time, ariNextCheck *string) {
	renewAfter = fallback
	if ariCertID == "" || s.isARIUnsupported() {
		return renewAfter, nil
	}
	info, err := client.GetRenewalInfo(ctx, ariCertID)
	if err != nil {
		if errors.Is(err, acmeclient.ErrARIUnsupported) {
			s.markARIUnsupported()
			return renewAfter, nil
		}
		next := s.now().Add(defaultARIPollInterval).UTC().Format(time.RFC3339)
		return renewAfter, &next
	}
	selected := info.SelectRenewalTime(s.now())
	next := s.now().Add(info.RetryAfter).UTC().Format(time.RFC3339)
	return selected, &next
}

func replacesCertIDForOrder(mc *models.ManagedCertificate, targetDomains []string) string {
	if mc == nil || mc.ARICertID == "" || len(mc.IssuedDomains) == 0 {
		return ""
	}
	for _, d := range targetDomains {
		if slices.ContainsFunc(mc.IssuedDomains, func(existing string) bool {
			return strings.EqualFold(existing, d)
		}) {
			return mc.ARICertID
		}
	}
	return ""
}
