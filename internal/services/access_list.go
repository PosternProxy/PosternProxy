package services

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/models"
)

// AccessListService manages IP restriction rules stored in SQLite.
type AccessListService struct {
	sync  *CaddySyncService
	db    *sql.DB
	audit *AuditService
}

// NewAccessListService creates an AccessListService backed by db.
func NewAccessListService(db *sql.DB, audit *AuditService, syncServices ...*CaddySyncService) *AccessListService {
	s := &AccessListService{db: db, audit: audit}
	if len(syncServices) > 0 {
		s.sync = syncServices[0]
	}
	return s
}

// ── Input types ───────────────────────────────────────────────────────────────

// AccessListClientInput is a single IP/CIDR rule submitted by the API.
type AccessListClientInput struct {
	Address   string `json:"address"`
	Directive string `json:"directive"`
	SortOrder int    `json:"sort_order"`
}

// CreateAccessListInput carries all fields accepted when creating or updating
// an AccessList. Clients are the hand-entered rules; feed ranges are managed
// separately and are not replaced by an update.
type CreateAccessListInput struct {
	Name      string                  `json:"name"`
	MatchMode string                  `json:"match_mode"`
	Clients   []AccessListClientInput `json:"clients"`
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

func (s *AccessListService) List(ctx context.Context) ([]models.AccessList, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, match_mode, created_at, updated_at
		FROM access_lists ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var lists []models.AccessList
	for rows.Next() {
		al, err := scanAccessListRow(rows)
		if err != nil {
			return nil, err
		}
		lists = append(lists, *al)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range lists {
		if err := s.hydrateAccessList(ctx, s.db, &lists[i]); err != nil {
			return nil, err
		}
	}
	return lists, nil
}

func (s *AccessListService) GetByID(ctx context.Context, id int64) (*models.AccessList, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, match_mode, created_at, updated_at
		FROM access_lists WHERE id = ?`, id)
	al, err := scanAccessListRow(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.hydrateAccessList(ctx, s.db, al); err != nil {
		return nil, err
	}
	return al, nil
}

func (s *AccessListService) Create(ctx context.Context, callerID *int64, input CreateAccessListInput, ip string) (*models.AccessList, error) {
	if input.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	mode, err := normalizeMatchMode(input.MatchMode)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `INSERT INTO access_lists (name, match_mode) VALUES (?, ?)`, input.Name, mode)
	if err != nil {
		return nil, fmt.Errorf("insert access list: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("last insert id: %w", err)
	}

	if err := insertClients(ctx, tx, id, input.Clients); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	al, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.auditListChange(ctx, callerID, "create", id, nil, al, ip)
	if s.sync != nil {
		return al, s.sync.SyncDirty(ctx)
	}
	return al, nil
}

func (s *AccessListService) Update(ctx context.Context, callerID *int64, id int64, input CreateAccessListInput, ip string) (*models.AccessList, error) {
	existing, err := s.GetByID(ctx, id)
	if err != nil || existing == nil {
		return nil, fmt.Errorf("access list not found")
	}
	if input.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	mode := input.MatchMode
	if strings.TrimSpace(mode) == "" {
		mode = existing.MatchMode
	}
	mode, err = normalizeMatchMode(mode)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		UPDATE access_lists SET name=?, match_mode=?, updated_at=datetime('now') WHERE id=?`,
		input.Name, mode, id,
	); err != nil {
		return nil, fmt.Errorf("update access list: %w", err)
	}

	// Feed ranges are tagged and must survive an edit of the hand-entered rules.
	if _, err := tx.ExecContext(ctx, "DELETE FROM access_list_clients WHERE access_list_id = ? AND feed_id IS NULL", id); err != nil {
		return nil, fmt.Errorf("delete clients: %w", err)
	}
	if err := insertClients(ctx, tx, id, input.Clients); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	al, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.auditListChange(ctx, callerID, "update", id, existing, al, ip)
	if s.sync != nil {
		return al, s.sync.SyncDirty(ctx)
	}
	return al, nil
}

func (s *AccessListService) Delete(ctx context.Context, callerID *int64, id int64, ip string) error {
	existing, err := s.GetByID(ctx, id)
	if err != nil || existing == nil {
		return fmt.Errorf("access list not found")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM access_lists WHERE id = ?", id); err != nil {
		return fmt.Errorf("delete access list: %w", err)
	}
	s.auditListChange(ctx, callerID, "delete", id, existing, nil, ip)
	if s.sync != nil {
		return s.sync.SyncDirty(ctx)
	}
	return nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

type dbQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func insertClients(ctx context.Context, q dbQuerier, listID int64, clients []AccessListClientInput) error {
	for _, c := range clients {
		if strings.TrimSpace(c.Address) == "" {
			continue
		}
		address, err := normalizeRuleAddress(c.Address)
		if err != nil {
			return err
		}
		directive, err := normalizeDirective(c.Directive)
		if err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, `
			INSERT INTO access_list_clients (access_list_id, address, directive, sort_order)
			VALUES (?,?,?,?)`,
			listID, address, directive, c.SortOrder,
		); err != nil {
			return fmt.Errorf("insert client: %w", err)
		}
	}
	return nil
}

func (s *AccessListService) hydrateAccessList(ctx context.Context, q dbQuerier, al *models.AccessList) error {
	rows, err := q.QueryContext(ctx, `
		SELECT id, access_list_id, address, directive, sort_order
		FROM access_list_clients
		WHERE access_list_id = ? AND feed_id IS NULL
		ORDER BY sort_order, id`, al.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c models.AccessListClient
		if err := rows.Scan(&c.ID, &c.AccessListID, &c.Address, &c.Directive, &c.SortOrder); err != nil {
			return err
		}
		al.Clients = append(al.Clients, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return s.hydrateFeeds(ctx, q, al)
}

func scanAccessListRow(row scanner) (*models.AccessList, error) {
	var al models.AccessList
	err := row.Scan(&al.ID, &al.Name, &al.MatchMode, &al.CreatedAt, &al.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if al.MatchMode == "" {
		al.MatchMode = models.MatchModeClient
	}
	al.Feeds = []models.AccessListFeed{}
	return &al, nil
}

func normalizeMatchMode(mode string) (string, error) {
	switch strings.TrimSpace(mode) {
	case "", models.MatchModeClient:
		return models.MatchModeClient, nil
	case models.MatchModePeer:
		return models.MatchModePeer, nil
	default:
		return "", fmt.Errorf("match mode must be client or peer")
	}
}

func normalizeDirective(directive string) (string, error) {
	switch strings.TrimSpace(directive) {
	case "", "allow":
		return "allow", nil
	case "deny":
		return "deny", nil
	default:
		return "", fmt.Errorf("directive must be allow or deny")
	}
}

// normalizeRuleAddress accepts a bare IP or a CIDR and rejects 0.0.0.0/0,
// ::/0, and anything that is not a single range.
func normalizeRuleAddress(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if !strings.Contains(addr, "/") {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return "", fmt.Errorf("address must be an IP or CIDR")
		}
		bits := 32
		if ip.Is6() {
			bits = 128
		}
		addr = netip.PrefixFrom(ip, bits).String()
	}
	ranges, err := caddy.ValidateProxyRanges([]string{addr})
	if err != nil {
		return "", fmt.Errorf("address rejected: %w", err)
	}
	return ranges[0], nil
}

func (s *AccessListService) auditListChange(ctx context.Context, callerID *int64, action string, id int64, before, after *models.AccessList, ip string) {
	s.audit.Log(ctx, callerID, action, "access_list", &id, map[string]any{
		"before": accessListAudit(before),
		"after":  accessListAudit(after),
	}, ip)
}

func accessListAudit(al *models.AccessList) map[string]any {
	if al == nil {
		return nil
	}
	clients := make([]map[string]any, 0, len(al.Clients))
	for _, c := range al.Clients {
		clients = append(clients, map[string]any{"address": c.Address, "directive": c.Directive})
	}
	feeds := make([]map[string]any, 0, len(al.Feeds))
	for _, f := range al.Feeds {
		feeds = append(feeds, map[string]any{
			"id": f.ID, "kind": f.Kind, "ref": f.Ref, "directive": f.Directive,
			"as_of": f.AsOf, "range_count": f.RangeCount,
		})
	}
	return map[string]any{
		"name": al.Name, "match_mode": al.MatchMode, "clients": clients, "feeds": feeds,
	}
}
