package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/waf"
	"github.com/rs/zerolog/log"
)

const wafEventRetention = 1000

// WAFEvent is one stored rule match. ProxyHost is the configured name of the
// matched proxy host; Domain is the request host taken from the transaction id.
type WAFEvent struct {
	ID          int64     `json:"id"`
	ServerID    int64     `json:"server_id"`
	ServerName  string    `json:"server_name"`
	ProxyHostID *int64    `json:"proxy_host_id"`
	ProxyHost   string    `json:"proxy_host"`
	Domain      string    `json:"domain"`
	Path        string    `json:"path"`
	RuleID      string    `json:"rule_id"`
	Action      string    `json:"action"`
	ObservedAt  time.Time `json:"observed_at"`
}

// WAFEventService stores recent WAF matches and tails the local Caddy log.
type WAFEventService struct {
	db       *sql.DB
	logPath  string
	security *SecurityEventService
}

func NewWAFEventService(db *sql.DB, dataDir string) *WAFEventService {
	return &WAFEventService{db: db, logPath: waf.ControllerLogPath(dataDir)}
}

// SetSecurityEvents also records every stored match as a security event.
func (s *WAFEventService) SetSecurityEvents(events *SecurityEventService) {
	s.security = events
}

// Record stores matches for serverID. The proxy host is chosen by comparing
// the request domain with that server's proxy-host names. An unmatched
// domain is kept with a null host id. The table retains the newest
// wafEventRetention rows.
func (s *WAFEventService) Record(ctx context.Context, serverID int64, matches []waf.Match) error {
	if s == nil || s.db == nil || serverID <= 0 || len(matches) == 0 {
		return nil
	}
	if len(matches) > waf.BatchLimit {
		matches = matches[:waf.BatchLimit]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hosts, err := proxyHostDomains(ctx, tx, serverID)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO waf_events (server_id, proxy_host_id, domain, path, rule_id, action, observed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stored := make([]waf.Match, 0, len(matches))
	for _, match := range matches {
		if !match.Valid() {
			continue
		}
		stored = append(stored, match)
		var hostID any
		if id, ok := hosts.lookup(match.Domain); ok {
			hostID = id
		}
		observed := match.ObservedAt.UTC()
		if _, err := stmt.ExecContext(ctx, serverID, hostID, match.Domain, match.Path, match.RuleID, match.Action, observed.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM waf_events
		WHERE id NOT IN (SELECT id FROM waf_events ORDER BY id DESC LIMIT ?)`, wafEventRetention); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.security != nil && len(stored) > 0 {
		return s.security.Record(ctx, serverID, wafSecurityEvents(stored))
	}
	return nil
}

// RecordReports stores an agent report. serverID is the authenticated
// connection, not a field from the payload.
func (s *WAFEventService) RecordReports(ctx context.Context, serverID int64, events []agent.WAFEventReport) error {
	matches := make([]waf.Match, 0, len(events))
	for _, event := range events {
		matches = append(matches, waf.Match{
			ObservedAt: event.ObservedAt,
			Domain:     event.Domain,
			Path:       event.Path,
			RuleID:     event.RuleID,
			Action:     event.Action,
		})
	}
	return s.Record(ctx, serverID, matches)
}

// List returns one page of matches. serverID or proxyHostID of zero means
// no filter on that column.
func (s *WAFEventService) List(ctx context.Context, serverID, proxyHostID int64, page, limit int) ([]WAFEvent, int, error) {
	if s == nil || s.db == nil {
		return nil, 0, fmt.Errorf("waf log unavailable")
	}
	page, limit = clampWAFPage(page, limit)
	var total int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM waf_events
		WHERE (? = 0 OR server_id = ?) AND (? = 0 OR proxy_host_id = ?)`,
		serverID, serverID, proxyHostID, proxyHostID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.server_id, COALESCE(sv.name, ''), e.proxy_host_id, COALESCE(ph.domain_names, ''),
		       e.domain, e.path, e.rule_id, e.action, e.observed_at
		FROM waf_events e
		LEFT JOIN servers sv ON sv.id = e.server_id
		LEFT JOIN proxy_hosts ph ON ph.id = e.proxy_host_id
		WHERE (? = 0 OR e.server_id = ?) AND (? = 0 OR e.proxy_host_id = ?)
		ORDER BY e.id DESC
		LIMIT ? OFFSET ?`,
		serverID, serverID, proxyHostID, proxyHostID, limit, (page-1)*limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	events := make([]WAFEvent, 0)
	for rows.Next() {
		event, err := scanWAFEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return events, total, nil
}

// Run tails the local Caddy log for server 1 until ctx is cancelled.
func (s *WAFEventService) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.follow(ctx)
		}
	}
}

func (s *WAFEventService) follow(ctx context.Context) {
	if s.logPath == "" {
		return
	}
	offset, err := waf.ReadOffset(s.logPath)
	if err != nil {
		log.Warn().Err(err).Msg("read waf log offset")
		return
	}
	matches, next, err := waf.Consume(s.logPath, offset, waf.BatchLimit)
	if err != nil {
		log.Warn().Err(err).Msg("read waf log")
		return
	}
	if next == offset {
		return
	}
	if len(matches) > 0 {
		if err := s.Record(ctx, 1, matches); err != nil {
			log.Warn().Err(err).Msg("store waf matches")
			return
		}
	}
	if err := waf.WriteOffset(s.logPath, next); err != nil {
		log.Warn().Err(err).Msg("store waf log offset")
	}
}

type hostDomains map[string]int64

func (h hostDomains) lookup(domain string) (int64, bool) {
	if domain == "" {
		return 0, false
	}
	id, ok := h[strings.ToLower(domain)]
	return id, ok
}

func proxyHostDomains(ctx context.Context, tx *sql.Tx, serverID int64) (hostDomains, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, domain_names FROM proxy_hosts WHERE server_id = ? ORDER BY id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := hostDomains{}
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var names []string
		if err := json.Unmarshal([]byte(raw), &names); err != nil {
			continue
		}
		for _, name := range names {
			key := strings.ToLower(strings.TrimSpace(name))
			if key == "" {
				continue
			}
			if _, exists := hosts[key]; !exists {
				hosts[key] = id
			}
		}
	}
	return hosts, rows.Err()
}

type wafRow interface {
	Scan(dest ...any) error
}

func scanWAFEvent(row wafRow) (WAFEvent, error) {
	var event WAFEvent
	var hostID sql.NullInt64
	var names, observed string
	if err := row.Scan(&event.ID, &event.ServerID, &event.ServerName, &hostID, &names, &event.Domain, &event.Path, &event.RuleID, &event.Action, &observed); err != nil {
		return WAFEvent{}, err
	}
	if hostID.Valid {
		event.ProxyHostID = &hostID.Int64
		event.ProxyHost = firstDomain(names)
	}
	when, err := time.Parse(time.RFC3339, observed)
	if err != nil {
		return WAFEvent{}, fmt.Errorf("parse waf event time: %w", err)
	}
	event.ObservedAt = when.UTC()
	return event, nil
}

func firstDomain(raw string) string {
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

func clampWAFPage(page, limit int) (int, int) {
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	return page, limit
}
