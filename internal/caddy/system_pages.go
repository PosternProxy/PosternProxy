package caddy

import (
	"strconv"
	"strings"
)

func proxyErrorPage(code int, version string, defaults ...map[string]string) string {
	if len(defaults) > 0 {
		if body := defaults[0][strconv.Itoa(code)]; strings.TrimSpace(body) != "" {
			return body
		}
	}
	return defaultProxyErrorPage(code, version)
}
