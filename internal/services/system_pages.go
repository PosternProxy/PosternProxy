package services

import (
	"context"
	"database/sql"
	"fmt"
)

const maxSystemErrorPageBytes = 128 * 1024

func validateSystemErrorPage(key, value string) error {
	if (key == SettingErrorPage502 || key == SettingErrorPage503) && len(value) > maxSystemErrorPageBytes {
		return fmt.Errorf("system error pages must not exceed 128 KiB each")
	}
	return nil
}

func loadSystemErrorPages(ctx context.Context, db *sql.DB) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM settings WHERE key IN (?, ?)`, SettingErrorPage502, SettingErrorPage503)
	if err != nil {
		return nil, fmt.Errorf("load system error pages: %w", err)
	}
	defer rows.Close()
	pages := make(map[string]string)
	for rows.Next() {
		var key, body string
		if err := rows.Scan(&key, &body); err != nil {
			return nil, fmt.Errorf("scan system error page: %w", err)
		}
		pages[key[len("error_page_"):]] = body
	}
	return pages, rows.Err()
}

func (s *SettingsService) ConfigureSync(sync *CaddySyncService) {
	s.sync = sync
}

func (s *SettingsService) SyncErrorPages(ctx context.Context, updates map[string]string) error {
	_, page502 := updates[SettingErrorPage502]
	_, page503 := updates[SettingErrorPage503]
	if s.sync == nil || (!page502 && !page503) {
		return nil
	}
	return s.sync.SyncDirty(ctx)
}
