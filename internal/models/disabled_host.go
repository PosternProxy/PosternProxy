package models

import "fmt"

func ValidateDisabled503(enabled, tlsPassthrough bool) error {
	if enabled && tlsPassthrough {
		return fmt.Errorf("TLS passthrough hosts cannot serve a disabled 503 page")
	}
	return nil
}
