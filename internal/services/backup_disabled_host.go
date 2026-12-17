package services

import (
	"fmt"

	"github.com/posternproxy/posternproxy/internal/models"
)

func prepareBackupDisabled503(row map[string]any) error {
	_, present := row["disabled_503"]
	enabled, err := decodeBackupZeroOne(row["disabled_503"], present)
	if err != nil {
		return fmt.Errorf("invalid disabled_503 value")
	}
	_, tlsPresent := row["tls_passthrough"]
	tls, err := decodeBackupZeroOne(row["tls_passthrough"], tlsPresent)
	if err != nil {
		return fmt.Errorf("invalid tls_passthrough value")
	}
	if err := models.ValidateDisabled503(enabled, tls); err != nil {
		return err
	}
	if present {
		row["disabled_503"] = int64(boolToInt(enabled))
	}
	return nil
}
