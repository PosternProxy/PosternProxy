package services

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/coreos/go-oidc/v3/oidc"
)

// ErrOIDCNoIssuer reports a connection test with nothing saved to test.
var ErrOIDCNoIssuer = errors.New("no OIDC issuer URL is saved")

// OIDCDiscoveryError says why discovery failed in words an administrator can act
// on. It matches ErrOIDCUnavailable, which is all the public sign-in page shows.
type OIDCDiscoveryError struct {
	Message string
	// Cause is the underlying connection error, for the log. It is nil when the
	// provider answered, so text from its response never reaches the log.
	Cause error
}

func (e *OIDCDiscoveryError) Error() string { return e.Message }

func (e *OIDCDiscoveryError) Is(target error) bool { return target == ErrOIDCUnavailable }

var errOIDCRedirect = errors.New("redirect refused")

// go-oidc reports an unexpected status only as text, followed by the body.
var discoveryStatus = regexp.MustCompile(`^([1-5]\d\d)\b`)

func classifyDiscoveryError(issuer string, err error) *OIDCDiscoveryError {
	var mismatch *oidc.IssuerMismatchError
	if errors.As(err, &mismatch) {
		if mismatch.Discovered == "" || len(mismatch.Discovered) > 2048 {
			return &OIDCDiscoveryError{Message: "The provider's discovery document has no usable issuer. Check the issuer URL."}
		}
		return &OIDCDiscoveryError{Message: fmt.Sprintf("The saved issuer URL does not match the provider's. Use exactly %s (a trailing slash matters).", mismatch.Discovered)}
	}
	var request *url.Error
	if errors.As(err, &request) {
		return &OIDCDiscoveryError{Message: discoveryConnectionMessage(issuerHost(issuer), request), Cause: request.Err}
	}
	if match := discoveryStatus.FindStringSubmatch(err.Error()); match != nil {
		code, _ := strconv.Atoi(match[1])
		return &OIDCDiscoveryError{Message: fmt.Sprintf("The provider returned HTTP %d %s for its discovery document. Check the issuer URL.", code, http.StatusText(code))}
	}
	return &OIDCDiscoveryError{Message: "The provider did not return a valid discovery document. Check the issuer URL."}
}

func discoveryConnectionMessage(host string, err *url.Error) string {
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errOIDCRedirect):
		return "The provider redirected discovery to an address that is not allowed. Use the final HTTPS issuer URL."
	case errors.As(err, &dns):
		return fmt.Sprintf("The controller could not resolve %s. Check the issuer URL and the controller's DNS.", host)
	case errors.As(err, &certificate):
		return fmt.Sprintf("The controller does not trust the certificate from %s. Check for TLS inspection, a private CA or a wrong system clock.", host)
	case err.Timeout():
		return fmt.Sprintf("The connection to %s timed out. Check that the controller can reach it.", host)
	default:
		return fmt.Sprintf("The controller could not connect to %s. Check its outbound network access; the controller log has the cause.", host)
	}
}

func issuerHost(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "the provider"
	}
	return u.Host
}
