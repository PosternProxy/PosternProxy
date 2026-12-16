package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/posternproxy/posternproxy/internal/services"
)

// SettingsHandler handles /api/settings endpoints.
type SettingsHandler struct {
	svc *services.SettingsService
}

// NewSettingsHandler creates a SettingsHandler backed by the given service.
func NewSettingsHandler(svc *services.SettingsService) *SettingsHandler {
	return &SettingsHandler{svc: svc}
}

// List returns all settings as a JSON object { "key": "value", ... }.
func (h *SettingsHandler) List(w http.ResponseWriter, r *http.Request) {
	settings, err := h.svc.GetAll(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	respondJSON(w, http.StatusOK, settings)
}

// Update accepts a JSON object of key→value pairs and upserts them.
// Only allowed keys are accepted; unknown keys return 400.
func (h *SettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	var updates map[string]string
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(updates) == 0 {
		respondError(w, http.StatusBadRequest, "no settings provided")
		return
	}
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	actor := &claims.UserID
	// Snapshot current state before the write so the audit record carries a
	// before/after diff. A read failure must not block the edit; a nil before
	// snapshot still produces a usable audit entry.
	before, _ := h.svc.GetAll(r.Context())
	if err := h.svc.SetBulk(r.Context(), updates); err != nil {
		// On rejection nothing changed; record the attempted values as "after".
		h.svc.AuditChange(r.Context(), actor, false, before, updates, r.RemoteAddr)
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Return the fresh full settings map, and audit the applied after-state.
	settings, err := h.svc.GetAll(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.svc.AuditChange(r.Context(), actor, true, before, settings, r.RemoteAddr)
	if err := h.svc.SyncErrorPages(r.Context(), updates); err != nil {
		respondJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "saved": true})
		return
	}
	respondJSON(w, http.StatusOK, settings)
}
