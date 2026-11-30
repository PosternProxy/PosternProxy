package handlers

import (
	"net/http"

	"github.com/posternproxy/posternproxy/internal/config"
)

// SystemHandler exposes read-only, non-secret runtime configuration so the
// Settings UI can show the full environment without a round trip to the host.
// The snapshot is captured at startup; configuration changes require a restart.
type SystemHandler struct {
	env     []config.EnvSetting
	dataDir string
	version string
}

func NewSystemHandler(env []config.EnvSetting, dataDir, version string) *SystemHandler {
	return &SystemHandler{env: env, dataDir: dataDir, version: version}
}

// Environment returns the effective non-secret configuration. The running
// process has no config-file path to report — the environment is supplied by
// systemd, Docker, or the shell — so it reports the data directory it owns and
// leaves the file location to the documentation.
func (h *SystemHandler) Environment(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, map[string]any{
		"entries":  h.env,
		"data_dir": h.dataDir,
		"version":  h.version,
	})
}
