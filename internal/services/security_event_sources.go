package services

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/seclog"
	"github.com/posternproxy/posternproxy/internal/waf"
	"github.com/rs/zerolog/log"
)

// SecurityEventRecorder stores security events attributed to serverID.
type SecurityEventRecorder interface {
	Record(ctx context.Context, serverID int64, events []secevent.Event) error
}

// localServerID is the controller's own server.
const localServerID = 1

// ConsumeLocalLog reads the controller's own security log and stores what it
// finds for the local server through Record, the path agent reports take. The
// offset advances only after the events are stored.
func (s *SecurityEventService) ConsumeLocalLog(ctx context.Context, path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	offset, err := seclog.ReadOffset(path)
	if err != nil {
		return err
	}
	events, next, err := seclog.Consume(path, offset, secevent.BatchLimit)
	if err != nil {
		return err
	}
	if next == offset {
		return nil
	}
	if len(events) > 0 {
		if err := s.RecordNode(ctx, localServerID, events); err != nil {
			return err
		}
	}
	return seclog.WriteOffset(path, next)
}

// RunLocalLog follows the controller's own security log until ctx ends.
func (s *SecurityEventService) RunLocalLog(ctx context.Context, path string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.ConsumeLocalLog(ctx, path); err != nil {
				log.Warn().Err(err).Msg("read security log")
			}
		}
	}
}

// wafSecurityEvents turns stored WAF matches into security events.
func wafSecurityEvents(matches []waf.Match) []secevent.Event {
	events := make([]secevent.Event, 0, len(matches))
	for _, match := range matches {
		outcome := secevent.OutcomeLogged
		if match.Action == waf.ActionDenied {
			outcome = secevent.OutcomeDenied
		}
		events = append(events, secevent.Event{
			ObservedAt: match.ObservedAt,
			Category:   secevent.CategoryWAF,
			Outcome:    outcome,
			Domain:     match.Domain,
			Path:       match.Path,
			Reason:     "WAF",
			Detail:     "rule " + match.RuleID,
		})
	}
	return events
}

// SetSecurityEvents records each certificate attempt as a security event for
// the serving server.
func (s *CertManagerService) SetSecurityEvents(events SecurityEventRecorder) {
	s.security = events
}

func (s *CertManagerService) recordAttempt(ctx context.Context, mc *models.ManagedCertificate, at time.Time, outcome string) {
	if s.security == nil {
		return
	}
	if err := s.security.Record(ctx, mc.ServerID, certificateAttemptEvents(mc, at, outcome)); err != nil {
		log.Warn().Err(err).Int64("managed_certificate_id", mc.ID).Msg("store certificate security event")
	}
}

// certificateAttemptEvents is one event per domain of a certificate attempt.
func certificateAttemptEvents(mc *models.ManagedCertificate, at time.Time, outcome string) []secevent.Event {
	reason := ""
	if outcome == secevent.OutcomeFailed {
		reason = secevent.CertificateFailureReason
	}
	domains := mc.DomainNames
	if len(domains) == 0 && mc.Domain != "" {
		domains = []string{mc.Domain}
	}
	events := make([]secevent.Event, 0, len(domains))
	for _, domain := range domains {
		events = append(events, secevent.Event{
			ObservedAt: at,
			Category:   secevent.CategoryCertificate,
			Outcome:    outcome,
			Domain:     strings.ToLower(strings.TrimSpace(domain)),
			Reason:     reason,
		})
	}
	return events
}

type connectionKey struct {
	serverID int64
	outcome  string
}

type connectionWindow struct {
	opened  time.Time
	last    time.Time
	pending int
}

// ConnectionEventRecorder records agent connects and disconnects. The first
// of each per server and outcome in a minute is stored at once; repeats in
// that minute are stored by Flush as one summary whose Count is the number of
// repeats.
type ConnectionEventRecorder struct {
	events  *SecurityEventService
	now     func() time.Time
	mu      sync.Mutex
	windows map[connectionKey]*connectionWindow
}

func NewConnectionEventRecorder(events *SecurityEventService, now func() time.Time) *ConnectionEventRecorder {
	if now == nil {
		now = time.Now
	}
	return &ConnectionEventRecorder{events: events, now: now, windows: map[connectionKey]*connectionWindow{}}
}

func (r *ConnectionEventRecorder) Connected(ctx context.Context, serverID int64) {
	r.observe(ctx, serverID, secevent.OutcomeConnected)
}

func (r *ConnectionEventRecorder) Disconnected(ctx context.Context, serverID int64) {
	r.observe(ctx, serverID, secevent.OutcomeDisconnected)
}

func (r *ConnectionEventRecorder) observe(ctx context.Context, serverID int64, outcome string) {
	if r == nil || serverID <= 0 {
		return
	}
	now := r.now().UTC()
	key := connectionKey{serverID: serverID, outcome: outcome}
	r.mu.Lock()
	window := r.windows[key]
	var summary *secevent.Event
	if window != nil && now.Sub(window.opened) < time.Minute {
		window.pending++
		window.last = now
		r.mu.Unlock()
		return
	}
	if window != nil {
		summary = window.summary(outcome)
	}
	r.windows[key] = &connectionWindow{opened: now, last: now}
	r.mu.Unlock()
	if summary != nil {
		r.store(ctx, serverID, *summary)
	}
	r.store(ctx, serverID, secevent.Event{ObservedAt: now, Category: secevent.CategoryAgentConnection, Outcome: outcome, Count: 1})
}

// Flush stores the summaries of windows that have closed.
func (r *ConnectionEventRecorder) Flush(ctx context.Context) {
	if r == nil {
		return
	}
	now := r.now().UTC()
	type pending struct {
		serverID int64
		event    secevent.Event
	}
	var due []pending
	r.mu.Lock()
	for key, window := range r.windows {
		if now.Sub(window.opened) < time.Minute {
			continue
		}
		if summary := window.summary(key.outcome); summary != nil {
			due = append(due, pending{serverID: key.serverID, event: *summary})
		}
		delete(r.windows, key)
	}
	r.mu.Unlock()
	for _, item := range due {
		r.store(ctx, item.serverID, item.event)
	}
}

// Run flushes closed windows every interval until ctx ends.
func (r *ConnectionEventRecorder) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Flush(ctx)
		}
	}
}

func (w *connectionWindow) summary(outcome string) *secevent.Event {
	if w.pending == 0 {
		return nil
	}
	return &secevent.Event{
		ObservedAt: w.last,
		Category:   secevent.CategoryAgentConnection,
		Outcome:    outcome,
		Count:      w.pending,
		Detail:     "repeated within one minute",
	}
}

func (r *ConnectionEventRecorder) store(ctx context.Context, serverID int64, event secevent.Event) {
	if err := r.events.Record(ctx, serverID, []secevent.Event{event}); err != nil {
		log.Warn().Err(err).Int64("server_id", serverID).Msg("store agent connection event")
	}
}
