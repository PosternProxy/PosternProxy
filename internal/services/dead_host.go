package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/posternproxy/posternproxy/internal/caddy"
	"github.com/posternproxy/posternproxy/internal/models"
)

// DeadHostService manages dead (404-returning) virtual hosts in SQLite and Caddy.
type DeadHostService struct {
	db    *sql.DB
	caddy *caddy.Client
	sync  *CaddySyncService
	audit *AuditService
}

// NewDeadHostService creates a DeadHostService backed by db.
func NewDeadHostService(db *sql.DB, caddyClient *caddy.Client, audit *AuditService, sync *CaddySyncService) *DeadHostService {
	return &DeadHostService{db: db, caddy: caddyClient, sync: sync, audit: audit}
}

// ── Input type ────────────────────────────────────────────────────────────────

// CreateDeadHostInput carries all fields accepted when creating or updating a
// DeadHost.
type CreateDeadHostInput struct {
	HTTPOnly      bool            `json:"http_only"`
	CertificateID *int64          `json:"certificate_id"`
	AccessListID  *int64          `json:"access_list_id"`
	ServerID      int64           `json:"server_id"`
	DomainNames   json.RawMessage `json:"domain_names"`
	StatusCode    int             `json:"status_code"`
	CustomBody    string          `json:"custom_body"`
	// AccessLogEnabled writes this host's requests to its server's access log.
	AccessLogEnabled bool `json:"access_log_enabled"`
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

// List returns all dead hosts ordered by ID.
func (s *DeadHostService) List(ctx context.Context) ([]models.DeadHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, domain_names, status_code, custom_body, certificate_id, access_list_id, http_only, enabled, caddy_id, access_log_enabled, created_at, updated_at
		FROM dead_hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeadHosts(rows)
}

// ListByServer returns dead hosts for a specific server, ordered by ID.
func (s *DeadHostService) ListByServer(ctx context.Context, serverID int64) ([]models.DeadHost, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, domain_names, status_code, custom_body, certificate_id, access_list_id, http_only, enabled, caddy_id, access_log_enabled, created_at, updated_at
		FROM dead_hosts WHERE server_id = ? ORDER BY id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeadHosts(rows)
}

// GetByID returns the dead host with the given ID, or nil if not found.
func (s *DeadHostService) GetByID(ctx context.Context, id int64) (*models.DeadHost, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, server_id, domain_names, status_code, custom_body, certificate_id, access_list_id, http_only, enabled, caddy_id, access_log_enabled, created_at, updated_at
		FROM dead_hosts WHERE id = ?`, id)
	h, err := scanDeadHostRow(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return h, err
}

// Create inserts a new dead host and registers a 404 route in Caddy.
func (s *DeadHostService) Create(ctx context.Context, callerID *int64, input CreateDeadHostInput, ip string) (*models.DeadHost, error) {
	if input.StatusCode != 0 && input.StatusCode != 200 && input.StatusCode != 404 && input.StatusCode != 410 && input.StatusCode != 502 && input.StatusCode != 503 {
		return nil, fmt.Errorf("status code must be 200, 404, 410, 502 or 503")
	}
	if err := validateDomainNames(input.DomainNames); err != nil {
		return nil, err
	}
	if input.ServerID == 0 {
		input.ServerID = 1
	}
	if input.StatusCode == 0 {
		input.StatusCode = 404
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
		INSERT INTO dead_hosts (server_id, domain_names, status_code, custom_body, certificate_id, access_list_id, http_only, access_log_enabled)
		VALUES (?,?,?,?,?,?,?,?)`,
		input.ServerID, string(input.DomainNames), input.StatusCode, input.CustomBody, input.CertificateID, input.AccessListID, boolToInt(input.HTTPOnly), boolToInt(input.AccessLogEnabled),
	)
	if err != nil {
		return nil, fmt.Errorf("insert dead host: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("last insert id: %w", err)
	}
	caddyID := fmt.Sprintf("dead_host_%d", id)
	if _, err := tx.ExecContext(ctx, "UPDATE dead_hosts SET caddy_id = ? WHERE id = ?", caddyID, id); err != nil {
		return nil, fmt.Errorf("set caddy_id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	host, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.audit.HostChange(ctx, callerID, "create", "dead_host", id, nil, host, ip)
	return host, syncServers(ctx, s.sync, host.ServerID)
}

func (s *DeadHostService) Update(ctx context.Context, callerID *int64, id int64, input CreateDeadHostInput, ip string) (*models.DeadHost, error) {
	existing, err := s.GetByID(ctx, id)
	if err != nil || existing == nil {
		return nil, fmt.Errorf("dead host not found")
	}
	if input.StatusCode != 0 && input.StatusCode != 200 && input.StatusCode != 404 && input.StatusCode != 410 && input.StatusCode != 502 && input.StatusCode != 503 {
		return nil, fmt.Errorf("status code must be 200, 404, 410, 502 or 503")
	}
	if err := validateDomainNames(input.DomainNames); err != nil {
		return nil, err
	}

	if input.ServerID == 0 {
		input.ServerID = existing.ServerID
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE dead_hosts SET server_id=?, domain_names=?, status_code=?, custom_body=?, certificate_id=?,access_list_id=?, http_only=?, access_log_enabled=?, updated_at=datetime('now')
		WHERE id=?`,
		input.ServerID, string(input.DomainNames), input.StatusCode, input.CustomBody, input.CertificateID, input.AccessListID, boolToInt(input.HTTPOnly), boolToInt(input.AccessLogEnabled), id,
	)
	if err != nil {
		return nil, fmt.Errorf("update dead host: %w", err)
	}

	host, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	s.audit.HostChange(ctx, callerID, "update", "dead_host", id, existing, host, ip)
	return host, syncServers(ctx, s.sync, existing.ServerID, host.ServerID)
}

func (s *DeadHostService) Delete(ctx context.Context, callerID *int64, id int64, ip string) error {
	host, err := s.GetByID(ctx, id)
	if err != nil || host == nil {
		return fmt.Errorf("dead host not found")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM dead_hosts WHERE id = ?", id); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	s.audit.HostChange(ctx, callerID, "delete", "dead_host", id, host, nil, ip)
	return syncServers(ctx, s.sync, host.ServerID)
}

func (s *DeadHostService) SetEnabled(ctx context.Context, callerID *int64, id int64, enabled bool, ip string) error {
	before, err := s.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if before == nil {
		return fmt.Errorf("host not found")
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE dead_hosts SET enabled=?, updated_at=datetime('now') WHERE id=?",
		boolToInt(enabled), id,
	); err != nil {
		return fmt.Errorf("update enabled: %w", err)
	}
	host, err := s.GetByID(ctx, id)
	if err != nil {
		return err
	}
	if host == nil {
		return fmt.Errorf("dead host not found")
	}
	action := "enable"
	if !enabled {
		action = "disable"
	}
	s.audit.HostChange(ctx, callerID, action, "dead_host", id, before, host, ip)
	return syncServers(ctx, s.sync, host.ServerID)
}

// ── scan helpers ──────────────────────────────────────────────────────────────

func scanDeadHosts(rows *sql.Rows) ([]models.DeadHost, error) {
	var hosts []models.DeadHost
	for rows.Next() {
		h, err := scanDeadHostRow(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, *h)
	}
	return hosts, rows.Err()
}

func scanDeadHostRow(row scanner) (*models.DeadHost, error) {
	var h models.DeadHost
	var enabled, httpOnly, accessLog int
	var domainNames string
	err := row.Scan(
		&h.ID, &h.ServerID, &domainNames, &h.StatusCode, &h.CustomBody, &h.CertificateID, &h.AccessListID, &httpOnly, &enabled, &h.CaddyID, &accessLog, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	h.DomainNames = json.RawMessage(domainNames)
	h.Enabled = enabled == 1
	h.HTTPOnly = httpOnly == 1
	h.AccessLogEnabled = accessLog == 1
	return &h, nil
}
