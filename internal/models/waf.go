package models

import "fmt"

const (
	// WAFModeDetection logs matched rule IDs and does not deny the request.
	WAFModeDetection = "detection"
	// WAFModeBlocking denies requests that the ruleset marks for disruption.
	WAFModeBlocking = "blocking"
)

// NormalizeWAF returns the mode to store. An empty mode is detection. Blocking
// and detection are the only accepted values. TLS passthrough never reaches an
// HTTP handler, so enabling the WAF there would report protection that does
// not exist.
func NormalizeWAF(enabled bool, mode string, tlsPassthrough bool) (string, error) {
	if mode == "" {
		mode = WAFModeDetection
	}
	if mode != WAFModeDetection && mode != WAFModeBlocking {
		return "", fmt.Errorf("waf_mode must be detection or blocking")
	}
	if enabled && tlsPassthrough {
		return "", fmt.Errorf("WAF cannot inspect TLS passthrough traffic")
	}
	return mode, nil
}
