package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/services"
)

func mfaError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrMFAConflict):
		respondError(w, http.StatusConflict, err.Error())
	case errors.Is(err, services.ErrMFAInvalid):
		respondError(w, http.StatusUnauthorized, err.Error())
	default:
		respondError(w, http.StatusInternalServerError, "MFA operation failed")
	}
}

func (h *AuthHandler) VerifyMFA(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token    string `json:"mfa_token"`
		Code     string `json:"code"`
		Recovery string `json:"recovery_code"`
	}
	if err := decodeJSON(r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	user, method, err := h.mfa.Verify(r.Context(), input.Token, input.Code, input.Recovery)
	if err != nil {
		h.audit.Log(r.Context(), nil, "failed_mfa", "auth", nil, nil, r.RemoteAddr)
		if errors.Is(err, services.ErrMFAInvalid) {
			h.recordFailedSignIn(r, "Wrong MFA code", "")
		}
		mfaError(w, err)
		return
	}
	h.completeLogin(w, r, user, method)
}

type MFAHandler struct {
	service *services.MFAService
	audit   *services.AuditService
}

func NewMFAHandler(service *services.MFAService, audit *services.AuditService) *MFAHandler {
	return &MFAHandler{service: service, audit: audit}
}

func (h *MFAHandler) Status(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	status, err := h.service.Status(r.Context(), claims.UserID)
	if err != nil {
		mfaError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, status)
}

type mfaInput struct {
	Password string `json:"current_password"`
	Code     string `json:"code"`
}

func (h *MFAHandler) Enroll(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	var input mfaInput
	if err := decodeJSON(r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	secret, uri, err := h.service.Enroll(r.Context(), claims.UserID, input.Password)
	if err != nil {
		mfaError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"secret": secret, "otpauth_uri": uri})
}

func (h *MFAHandler) Manage(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := requireClaims(w, r)
		if claims == nil {
			return
		}
		var input mfaInput
		if err := decodeJSON(r, &input); err != nil {
			respondError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		codes, err := h.service.Manage(r.Context(), claims.UserID, input.Password, input.Code, action)
		if err != nil {
			mfaError(w, err)
			return
		}
		event := map[string]string{"confirm": "mfa_enroll", "regenerate": "mfa_recovery_regenerate", "disable": "mfa_disable"}[action]
		h.audit.Log(r.Context(), &claims.UserID, event, "user", &claims.UserID, nil, r.RemoteAddr)
		respondJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
	}
}

func (h *MFAHandler) Reset(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if id == claims.UserID {
		respondError(w, http.StatusForbidden, "use account security to disable your own MFA")
		return
	}
	if err = h.service.Reset(r.Context(), id); err != nil {
		mfaError(w, err)
		return
	}
	h.audit.Log(r.Context(), &claims.UserID, "mfa_reset", "user", &id, nil, r.RemoteAddr)
	respondJSON(w, http.StatusOK, map[string]bool{"reset": true})
}
