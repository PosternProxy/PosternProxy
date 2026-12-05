package caddy

import (
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/waf"
)

// appendCoraza adds the waf handler when the host enables it. A disabled host
// returns the same chain, so generated config stays byte-identical.
func appendCoraza(handlers []Handler, h *models.ProxyHost, rulesetDir string) ([]Handler, error) {
	if !h.WAFEnabled {
		return handlers, nil
	}
	directives, err := waf.Directives(rulesetDir, h.WAFMode)
	if err != nil {
		return nil, err
	}
	return append(handlers, Handler{Handler: "waf", Directives: directives}), nil
}
