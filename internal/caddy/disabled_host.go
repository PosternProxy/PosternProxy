package caddy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/posternproxy/posternproxy/internal/models"
)

func buildProxyHostResponse(h *models.ProxyHost, al *models.AccessList, in *BuildInput) (*Route, error) {
	if h.Enabled {
		return BuildProxyHostRoute(h, al, in.CorazaDir)
	}
	var domains []string
	if err := json.Unmarshal(h.DomainNames, &domains); err != nil {
		return nil, fmt.Errorf("parse disabled host domain names: %w", err)
	}
	body := proxyErrorPage(503, in.ControllerVersion, in.ErrorPages)
	var pages map[string]string
	if err := json.Unmarshal(h.ErrorPages, &pages); err == nil && strings.TrimSpace(pages["503"]) != "" {
		body = pages["503"]
	}
	headers := map[string][]string{
		"Content-Type":  {"text/html; charset=utf-8"},
		"Cache-Control": {"no-store"},
	}
	var handlers []Handler
	if header := buildCustomHeadersHandler(&models.ProxyHost{HTTPOnly: h.HTTPOnly, HSTSEnabled: h.HSTSEnabled, HSTSSubdomains: h.HSTSSubdomains}); header != nil {
		handlers = append(handlers, *header)
	}
	handlers = append(handlers, Handler{Handler: "static_response", StatusCode: 503, Body: body, StaticHeaders: headers})
	return &Route{
		ID:       h.CaddyID,
		Match:    []Matcher{{Host: domains}},
		Handle:   handlers,
		Terminal: true,
	}, nil
}
