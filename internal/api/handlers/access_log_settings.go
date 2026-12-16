package handlers

import (
	"errors"
	"net/http"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
)

// GetAccessLogSettings returns a server's access-log retention and masking.
func (h *ServerHandler) GetAccessLogSettings(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	settings, err := h.svc.GetAccessLogSettings(r.Context(), id)
	if errors.Is(err, services.ErrServerNotFound) {
		respondError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		respondServiceError(w, http.StatusInternalServerError, err)
		return
	}
	respondJSON(w, http.StatusOK, settings)
}

// SetAccessLogSettings updates a server's access-log retention and masking,
// then re-syncs Caddy so the change takes effect.
func (h *ServerHandler) SetAccessLogSettings(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var upd models.AccessLogSettings
	if err := decodeJSON(r, &upd); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.svc.SetAccessLogSettings(r.Context(), &claims.UserID, id, upd, r.RemoteAddr); err != nil {
		if errors.Is(err, services.ErrServerNotFound) {
			respondError(w, http.StatusNotFound, "server not found")
			return
		}
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	if err := h.sync.SyncServer(r.Context(), id); err != nil {
		respondError(w, http.StatusBadGateway, "saved but failed to apply to Caddy: "+err.Error())
		return
	}
	settings, _ := h.svc.GetAccessLogSettings(r.Context(), id)
	respondJSON(w, http.StatusOK, settings)
}
