package models

import "fmt"

// ServesHTTP reports whether the HTTP servers answer for this host: while it is
// enabled, or disabled with its 503 page on.
func (h *ProxyHost) ServesHTTP() bool {
	return !h.TLSPassthrough && (h.Enabled || h.Disabled503)
}

func ValidateDisabled503(enabled, tlsPassthrough bool) error {
	if enabled && tlsPassthrough {
		return fmt.Errorf("TLS passthrough hosts cannot serve a disabled 503 page")
	}
	return nil
}
