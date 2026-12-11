package caddy

import (
	"fmt"
	"regexp"
	"strings"
)

// ACMEChallenge describes one transient HTTP-01 challenge that a validation
// node serves on :80 for the duration of an ACME order.
type ACMEChallenge struct {
	Host    string
	Token   string
	KeyAuth string
}

var (
	acmeTokenPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	acmeKeyAuthPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,512}$`)
	acmeHostPattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// ValidateACMEToken validates an RFC 8555 HTTP-01 challenge token.
func ValidateACMEToken(token string) error {
	if !acmeTokenPattern.MatchString(token) {
		return fmt.Errorf("invalid ACME challenge token")
	}
	return nil
}

// ValidateACMEChallenge validates host, token, and key authorization before
// constructing a transient :80 challenge route.
func ValidateACMEChallenge(c ACMEChallenge) error {
	host := strings.ToLower(strings.TrimSpace(c.Host))
	if len(host) > 253 || !acmeHostPattern.MatchString(host) {
		return fmt.Errorf("invalid ACME challenge host")
	}
	if err := ValidateACMEToken(c.Token); err != nil {
		return err
	}
	if !acmeKeyAuthPattern.MatchString(c.KeyAuth) {
		return fmt.Errorf("invalid ACME key authorization")
	}
	return nil
}

// ACMEChallengeRouteID returns the Caddy @id for a transient challenge route.
func ACMEChallengeRouteID(token string) string {
	return "acme_challenge_" + token
}

// BuildACMEChallengeRoute returns a scoped, terminal :80 route answering only
// /.well-known/acme-challenge/<token> for c.Host with c.KeyAuth.
func BuildACMEChallengeRoute(c ACMEChallenge) (*Route, error) {
	if err := ValidateACMEChallenge(c); err != nil {
		return nil, err
	}
	host := strings.ToLower(strings.TrimSpace(c.Host))
	return &Route{
		ID: ACMEChallengeRouteID(c.Token),
		Match: []Matcher{{
			Host: []string{host},
			Path: []string{"/.well-known/acme-challenge/" + c.Token},
		}},
		Handle: []Handler{{
			Handler:    "static_response",
			StatusCode: 200,
			Body:       c.KeyAuth,
			StaticHeaders: map[string][]string{
				"Content-Type": {"text/plain; charset=utf-8"},
			},
		}},
		Terminal: true,
	}, nil
}

func buildACMEChallengeRoutes(challenges []ACMEChallenge) ([]*Route, error) {
	if len(challenges) == 0 {
		return nil, nil
	}
	routes := make([]*Route, 0, len(challenges))
	for _, c := range challenges {
		r, err := BuildACMEChallengeRoute(c)
		if err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	return routes, nil
}
