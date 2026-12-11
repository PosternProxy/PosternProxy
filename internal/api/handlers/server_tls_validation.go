package handlers

import (
	"errors"
	"net/http"

	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/services"
)

// SetCertManager wires the distributed certificate manager into ServerHandler
// so switching a server to remote validation wakes issuance promptly.
func (h *ServerHandler) SetCertManager(cm *services.CertManagerService) {
	h.certManager = cm
}

// SetTLSValidation updates a server's TLS validation mode ("self" or "remote")
// and its remote validator server reference, then re-syncs Caddy.
func (h *ServerHandler) SetTLSValidation(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var upd models.TLSValidationUpdate
	if err := decodeJSON(r, &upd); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.svc.SetTLSValidation(r.Context(), &claims.UserID, id, upd, r.RemoteAddr); err != nil {
		if errors.Is(err, services.ErrServerNotFound) {
			respondError(w, http.StatusNotFound, "server not found")
			return
		}
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	if h.certManager != nil {
		h.certManager.Notify()
	}
	if h.sync != nil {
		if err := h.sync.SyncServer(r.Context(), id); err != nil {
			respondServiceError(w, http.StatusBadGateway, err)
			return
		}
	}
	srv, _ := h.svc.GetByID(r.Context(), id)
	respondJSON(w, http.StatusOK, srv)
}
