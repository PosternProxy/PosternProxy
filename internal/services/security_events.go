package services

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
)

// observedLayout is fixed-width so stored times sort as text.
const observedLayout = "2006-01-02T15:04:05.000000000Z"

// SecurityEventLimits bounds the security_events table. Rows older than
// MaxAge are removed first, then each category above its PerCategory limit
// loses its oldest rows, then the table loses its oldest rows above MaxRows.
type SecurityEventLimits struct {
	MaxRows     int
	MaxAge      time.Duration
	PerCategory map[string]int
}

// requestCategoryLimit caps each category that visitor traffic can drive, so
// a flood of refusals or WAF matches always leaves room for sign-in, agent
// connection and certificate events.
const requestCategoryLimit = 15_000

// DefaultSecurityEventLimits keeps 30 days or 50,000 events, whichever is
// reached first, with the request-driven categories capped.
func DefaultSecurityEventLimits() SecurityEventLimits {
	return SecurityEventLimits{
		MaxRows: 50_000,
		MaxAge:  30 * 24 * time.Hour,
		PerCategory: map[string]int{
			secevent.CategoryAccessList: requestCategoryLimit,
			secevent.CategoryRateLimit:  requestCategoryLimit,
			secevent.CategoryWAF:        requestCategoryLimit,
		},
	}
}

// SecurityEvent is one stored event. ProxyHost is the first configured domain
// of the matched proxy host.
type SecurityEvent struct {
	ID          int64     `json:"id"`
	ServerID    int64     `json:"server_id"`
	ServerName  string    `json:"server_name"`
	ProxyHostID *int64    `json:"proxy_host_id"`
	ProxyHost   string    `json:"proxy_host"`
	ObservedAt  time.Time `json:"observed_at"`
	Category    string    `json:"category"`
	Outcome     string    `json:"outcome"`
	Domain      string    `json:"domain"`
	Path        string    `json:"path"`
	ClientIP    string    `json:"client_ip"`
	Reason      string    `json:"reason"`
	Detail      string    `json:"detail"`
	Count       int       `json:"count"`
}

// SecurityEventFilter selects events. A zero field does not filter.
type SecurityEventFilter struct {
	ServerID    int64
	ProxyHostID int64
	Category    string
	Outcome     string
	Since       time.Time
	Until       time.Time
	Cursor      string
	Limit       int
}

// SecurityEventPage is one page, newest first. NextCursor is empty on the
// last page.
type SecurityEventPage struct {
	Events     []SecurityEvent `json:"events"`
	NextCursor string          `json:"next_cursor"`
}

// ErrInvalidCursor is returned for a cursor this service did not issue.
var ErrInvalidCursor = errors.New("invalid cursor")

// SecurityEventService stores security events from every server.
type SecurityEventService struct {
	db     *sql.DB
	mu     sync.RWMutex
	limits SecurityEventLimits
}

func NewSecurityEventService(db *sql.DB) *SecurityEventService {
	return &SecurityEventService{db: db, limits: DefaultSecurityEventLimits()}
}

// SetLimits replaces the retention limits used by later Record calls.
func (s *SecurityEventService) SetLimits(limits SecurityEventLimits) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.limits = limits
}

// Record stores events for serverID, the authenticated source, never a field
// from the events. Invalid events are skipped and the rest kept. An event whose
// domain belongs to another server's proxy host is dropped.
func (s *SecurityEventService) Record(ctx context.Context, serverID int64, events []secevent.Event) error {
	if s == nil || s.db == nil || serverID <= 0 || len(events) == 0 {
		return nil
	}
	if len(events) > secevent.BatchLimit {
		events = events[:secevent.BatchLimit]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	owners, err := proxyHostOwners(ctx, tx)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO security_events
			(server_id, proxy_host_id, category, outcome, domain, path, client_ip, reason, detail, count, observed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, raw := range events {
		event, ok := secevent.Sanitize(raw)
		if !ok {
			continue
		}
		var hostID any
		if owner, found := owners[event.Domain]; found && event.Domain != "" {
			if owner.serverID != serverID {
				continue
			}
			hostID = owner.hostID
		}
		if _, err := stmt.ExecContext(ctx, serverID, hostID, event.Category, event.Outcome, event.Domain, event.Path,
			event.ClientIP, event.Reason, event.Detail, event.Count, event.ObservedAt.Format(observedLayout)); err != nil {
			return err
		}
	}
	if err := s.prune(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordNode accepts only events a node's Caddy can produce. Management
// sign-ins and connection changes are attributed by controller-owned sources.
func (s *SecurityEventService) RecordNode(ctx context.Context, serverID int64, events []secevent.Event) error {
	filtered := make([]secevent.Event, 0, min(len(events), secevent.BatchLimit))
	for _, event := range events[:min(len(events), secevent.BatchLimit)] {
		if secevent.NodeCategory(event.Category) {
			filtered = append(filtered, event)
		}
	}
	return s.Record(ctx, serverID, filtered)
}

func (s *SecurityEventService) prune(ctx context.Context, tx *sql.Tx) error {
	s.mu.RLock()
	limits := s.limits
	s.mu.RUnlock()
	if limits.MaxAge > 0 {
		cutoff := time.Now().UTC().Add(-limits.MaxAge).Format(observedLayout)
		if _, err := tx.ExecContext(ctx, `DELETE FROM security_events WHERE observed_at < ?`, cutoff); err != nil {
			return err
		}
	}
	for category, limit := range limits.PerCategory {
		if limit < 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM security_events WHERE category = ? AND id NOT IN (
				SELECT id FROM security_events WHERE category = ? ORDER BY observed_at DESC, id DESC LIMIT ?)`,
			category, category, limit); err != nil {
			return err
		}
	}
	if limits.MaxRows > 0 {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM security_events WHERE id NOT IN (
				SELECT id FROM security_events ORDER BY observed_at DESC, id DESC LIMIT ?)`, limits.MaxRows); err != nil {
			return err
		}
	}
	return nil
}

// List returns one page of events, newest observed first.
func (s *SecurityEventService) List(ctx context.Context, filter SecurityEventFilter) (SecurityEventPage, error) {
	if s == nil || s.db == nil {
		return SecurityEventPage{}, fmt.Errorf("security events unavailable")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	var since, until string
	if !filter.Since.IsZero() {
		since = filter.Since.UTC().Format(observedLayout)
	}
	if !filter.Until.IsZero() {
		until = filter.Until.UTC().Format(observedLayout)
	}
	var cur securityCursor
	if filter.Cursor != "" {
		var err error
		if cur, err = decodeSecurityCursor(filter.Cursor); err != nil {
			return SecurityEventPage{}, err
		}
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.server_id, COALESCE(sv.name, ''), e.proxy_host_id, COALESCE(ph.domain_names, ''),
		       e.category, e.outcome, e.domain, e.path, e.client_ip, e.reason, e.detail, e.count, e.observed_at
		FROM security_events e
		LEFT JOIN servers sv ON sv.id = e.server_id
		LEFT JOIN proxy_hosts ph ON ph.id = e.proxy_host_id
		WHERE (? = 0 OR e.server_id = ?)
		  AND (? = 0 OR e.proxy_host_id = ?)
		  AND (? = '' OR e.category = ?)
		  AND (? = '' OR e.outcome = ?)
		  AND (? = '' OR e.observed_at >= ?)
		  AND (? = '' OR e.observed_at <= ?)
		  AND (? = 0 OR e.observed_at < ? OR (e.observed_at = ? AND e.id < ?))
		ORDER BY e.observed_at DESC, e.id DESC
		LIMIT ?`,
		filter.ServerID, filter.ServerID, filter.ProxyHostID, filter.ProxyHostID,
		filter.Category, filter.Category, filter.Outcome, filter.Outcome,
		since, since, until, until,
		cur.ID, cur.ObservedAt, cur.ObservedAt, cur.ID,
		limit+1)
	if err != nil {
		return SecurityEventPage{}, err
	}
	defer rows.Close()
	page := SecurityEventPage{Events: make([]SecurityEvent, 0, limit)}
	for rows.Next() {
		event, err := scanSecurityEvent(rows)
		if err != nil {
			return SecurityEventPage{}, err
		}
		page.Events = append(page.Events, event)
	}
	if err := rows.Err(); err != nil {
		return SecurityEventPage{}, err
	}
	if len(page.Events) > limit {
		page.Events = page.Events[:limit]
		last := page.Events[limit-1]
		page.NextCursor = encodeSecurityCursor(securityCursor{ObservedAt: last.ObservedAt.Format(observedLayout), ID: last.ID})
	}
	return page, nil
}

type securityCursor struct {
	ObservedAt string `json:"t"`
	ID         int64  `json:"id"`
}

func encodeSecurityCursor(c securityCursor) string {
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeSecurityCursor(value string) (securityCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return securityCursor{}, ErrInvalidCursor
	}
	var c securityCursor
	if err := json.Unmarshal(raw, &c); err != nil || c.ID <= 0 {
		return securityCursor{}, ErrInvalidCursor
	}
	if _, err := time.Parse(observedLayout, c.ObservedAt); err != nil {
		return securityCursor{}, ErrInvalidCursor
	}
	return c, nil
}

type hostOwner struct {
	serverID int64
	hostID   int64
}

// proxyHostOwners maps each lower-case proxy-host domain to the host and its
// server. The first host listed for a domain wins, as in the WAF lookup.
func proxyHostOwners(ctx context.Context, tx *sql.Tx) (map[string]hostOwner, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, server_id, domain_names FROM proxy_hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := map[string]hostOwner{}
	for rows.Next() {
		var owner hostOwner
		var raw string
		if err := rows.Scan(&owner.hostID, &owner.serverID, &raw); err != nil {
			return nil, err
		}
		var names []string
		if err := json.Unmarshal([]byte(raw), &names); err != nil {
			continue
		}
		for _, name := range names {
			key := strings.ToLower(strings.TrimSpace(name))
			if _, exists := owners[key]; key != "" && !exists {
				owners[key] = owner
			}
		}
	}
	return owners, rows.Err()
}

func scanSecurityEvent(row wafRow) (SecurityEvent, error) {
	var event SecurityEvent
	var hostID sql.NullInt64
	var names, observed string
	if err := row.Scan(&event.ID, &event.ServerID, &event.ServerName, &hostID, &names, &event.Category, &event.Outcome,
		&event.Domain, &event.Path, &event.ClientIP, &event.Reason, &event.Detail, &event.Count, &observed); err != nil {
		return SecurityEvent{}, err
	}
	if hostID.Valid {
		event.ProxyHostID = &hostID.Int64
		event.ProxyHost = firstDomain(names)
	}
	when, err := time.Parse(observedLayout, observed)
	if err != nil {
		return SecurityEvent{}, fmt.Errorf("parse security event time: %w", err)
	}
	event.ObservedAt = when.UTC()
	return event, nil
}
