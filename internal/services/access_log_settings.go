package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/posternproxy/posternproxy/internal/models"
)

// GetAccessLogSettings returns one server's access-log retention and masking.
func (s *ServerService) GetAccessLogSettings(ctx context.Context, id int64) (*models.AccessLogSettings, error) {
	settings := models.AccessLogSettings{ServerID: id}
	var mask int
	err := s.db.QueryRowContext(ctx,
		`SELECT access_log_max_mb, access_log_max_days, access_log_mask_ip FROM servers WHERE id = ?`, id,
	).Scan(&settings.MaxSizeMB, &settings.MaxAgeDays, &mask)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrServerNotFound
	}
	if err != nil {
		return nil, err
	}
	settings.MaskClientIP = mask == 1
	return &settings, nil
}

// SetAccessLogSettings validates and stores one server's access-log retention
// and masking, and audits the change. The caller re-syncs the server.
func (s *ServerService) SetAccessLogSettings(ctx context.Context, callerID *int64, id int64, upd models.AccessLogSettings, ip string) error {
	if err := ValidateAccessLogSettings(upd); err != nil {
		return err
	}
	before, err := s.GetAccessLogSettings(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE servers
		SET access_log_max_mb = ?, access_log_max_days = ?, access_log_mask_ip = ?,
		    updated_at = datetime('now')
		WHERE id = ?`, upd.MaxSizeMB, upd.MaxAgeDays, boolToInt(upd.MaskClientIP), id); err != nil {
		return err
	}
	s.audit.Log(ctx, callerID, "update", "server", &id, map[string]any{
		"access_log_settings": map[string]any{
			"before": map[string]any{"max_size_mb": before.MaxSizeMB, "max_age_days": before.MaxAgeDays, "mask_client_ip": before.MaskClientIP},
			"after":  map[string]any{"max_size_mb": upd.MaxSizeMB, "max_age_days": upd.MaxAgeDays, "mask_client_ip": upd.MaskClientIP},
		},
	}, ip)
	return nil
}

// ValidateAccessLogSettings refuses limits outside the ranges the owner set
// (decision D4), naming the range.
func ValidateAccessLogSettings(s models.AccessLogSettings) error {
	if s.MaxSizeMB < models.AccessLogMinSizeMB || s.MaxSizeMB > models.AccessLogMaxSizeMB {
		return fmt.Errorf("access-log size must be between %d MB and %d MB (10 GB)", models.AccessLogMinSizeMB, models.AccessLogMaxSizeMB)
	}
	if s.MaxAgeDays < models.AccessLogMinAgeDays || s.MaxAgeDays > models.AccessLogMaxAgeDays {
		return fmt.Errorf("access-log age must be between %d and %d days", models.AccessLogMinAgeDays, models.AccessLogMaxAgeDays)
	}
	return nil
}
