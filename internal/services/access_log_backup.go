package services

import (
	"fmt"

	"github.com/posternproxy/posternproxy/internal/models"
)

// prepareBackupAccessLog validates access_log_enabled on restored host rows.
// Older backups have no column and restore with access logging off.
func prepareBackupAccessLog(tables map[string][]map[string]any) error {
	for _, table := range []string{"proxy_hosts", "redirection_hosts", "dead_hosts"} {
		for _, row := range tables[table] {
			value, present := row["access_log_enabled"]
			enabled, err := decodeBackupZeroOne(value, present)
			if err != nil {
				return fmt.Errorf("invalid access_log_enabled value")
			}
			if !present {
				continue
			}
			if enabled && table == "proxy_hosts" {
				tls, tlsErr := decodeBackupZeroOne(row["tls_passthrough"], row["tls_passthrough"] != nil)
				if tlsErr == nil && tls {
					return models.ErrAccessLogPassthrough
				}
			}
			row["access_log_enabled"] = int64(boolToInt(enabled))
		}
	}
	return nil
}
