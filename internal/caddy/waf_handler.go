package caddy

import (
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// appendCoraza adds the waf handler when the host enables it. A disabled host
// returns the same chain, so generated config stays byte-identical.
//
// The request host is copied into a header before Coraza runs and removed
// before the origin sees the request. Coraza copies that header into the
// transaction id, which is the field present on every rule line. The hostname
// field inside the rule message is often empty.
func appendCoraza(handlers []Handler, h *models.ProxyHost, rulesetDir string) ([]Handler, error) {
	if !h.WAFEnabled {
		return handlers, nil
	}
	directives, err := waf.Directives(rulesetDir, h.WAFMode)
	if err != nil {
		return nil, err
	}
	return append(handlers,
		Handler{
			Handler: "headers",
			Request: &HeaderMutation{Set: map[string][]string{waf.HostHeader: {waf.HostPlaceholder}}},
		},
		Handler{Handler: "waf", Directives: directives, TxIDReqHeader: waf.HostHeader},
		Handler{Handler: "headers", Request: &HeaderMutation{Delete: []string{waf.HostHeader}}},
	), nil
}
