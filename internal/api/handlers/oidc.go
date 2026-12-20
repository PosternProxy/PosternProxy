package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/services"
	"github.com/rs/zerolog/log"
)

type OIDCHandler struct {
	service *services.OIDCService
	auth    *AuthHandler
}

func NewOIDCHandler(service *services.OIDCService, auth *AuthHandler) *OIDCHandler {
	return &OIDCHandler{service: service, auth: auth}
}

func (h *OIDCHandler) PublicConfig(w http.ResponseWriter, r *http.Request) {
	c, err := h.service.Config(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read sign-in configuration")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"enabled": c.Enabled, "display_name": c.DisplayName})
}

func (h *OIDCHandler) Config(w http.ResponseWriter, r *http.Request) {
	c, err := h.service.Config(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read OIDC configuration")
		return
	}
	respondJSON(w, http.StatusOK, c)
}

func (h *OIDCHandler) SaveConfig(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	var c services.OIDCConfig
	if err := decodeJSON(r, &c); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	before, err := h.service.Config(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read OIDC configuration")
		return
	}
	if err = h.service.SaveConfig(r.Context(), c); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	after, err := h.service.Config(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read saved configuration")
		return
	}
	h.auth.audit.Log(r.Context(), &claims.UserID, "oidc_config_change", "oidc", nil, map[string]any{"before": before, "after": after}, r.RemoteAddr)
	respondJSON(w, http.StatusOK, after)
}

func (h *OIDCHandler) SaveMappings(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	var mappings []services.OIDCMapping
	if err := decodeJSON(r, &mappings); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	before, err := h.service.Config(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read mappings")
		return
	}
	if err = h.service.SaveMappings(r.Context(), mappings); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auth.audit.Log(r.Context(), &claims.UserID, "oidc_config_change", "oidc", nil, map[string]any{"before": before.Mappings, "after": mappings}, r.RemoteAddr)
	respondJSON(w, http.StatusOK, map[string]bool{"saved": true})
}

func (h *OIDCHandler) Test(w http.ResponseWriter, r *http.Request) {
	if err := h.service.Test(r.Context()); err != nil {
		var discovery *services.OIDCDiscoveryError
		switch {
		case errors.Is(err, services.ErrOIDCNoIssuer):
			respondError(w, http.StatusBadRequest, "No issuer URL is saved. Save the SSO configuration, then test again.")
		case errors.As(err, &discovery):
			respondError(w, http.StatusBadGateway, discovery.Message)
		default:
			log.Error().Err(err).Msg("OIDC connection test failed")
			respondError(w, http.StatusInternalServerError, "failed to read OIDC configuration")
		}
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (h *OIDCHandler) flowCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: "oidc_flow", Value: value, Path: "/api/auth/oidc", MaxAge: maxAge, HttpOnly: true, Secure: h.auth.secureCookies, SameSite: http.SameSiteLaxMode} // #nosec G124 -- Secure follows controller TLS configuration.
}

func (h *OIDCHandler) Login(w http.ResponseWriter, r *http.Request) {
	target, cookie, err := h.service.Begin(r.Context())
	if err != nil {
		h.failure(w, r, err)
		return
	}
	http.SetCookie(w, h.flowCookie(cookie, 600))
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *OIDCHandler) failure(w http.ResponseWriter, r *http.Request, err error) {
	code := "invalid_response"
	if errors.Is(err, services.ErrOIDCUnavailable) {
		code = "provider_unavailable"
	} else if errors.Is(err, services.ErrOIDCDenied) {
		code = "denied"
	}
	details := map[string]string{"reason": code}
	var conflict *services.OIDCIdentityConflict
	if errors.As(err, &conflict) {
		details["reason"] = conflict.DenialReason()
		details["issuer"] = conflict.Issuer
		details["subject"] = conflict.Subject
	} else if errors.Is(err, services.ErrOIDCDenied) {
		details["reason"] = strings.TrimPrefix(err.Error(), services.ErrOIDCDenied.Error()+": ")
	}
	h.auth.audit.Log(r.Context(), nil, "oidc_login_denied", "auth", nil, details, r.RemoteAddr)
	log.Warn().Str("reason", code).Msg("OIDC sign-in failed")
	if reason := oidcSignInFailureReason(details["reason"], code); reason != "" {
		h.auth.recordFailedSignIn(r, reason, "")
	}
	http.Redirect(w, r, "/login?sso_error="+code, http.StatusFound)
}

func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("oidc_flow")
	http.SetCookie(w, h.flowCookie("", -1))
	if err != nil || r.URL.Query().Get("error") != "" {
		h.failure(w, r, services.ErrOIDCInvalid)
		return
	}
	user, err := h.service.Callback(r.Context(), cookie.Value, r.URL.Query().Get("state"), r.URL.Query().Get("code"), r.RemoteAddr)
	if err != nil {
		h.failure(w, r, err)
		return
	}
	tokens, err := h.auth.sessions.Issue(r.Context(), user, "oidc")
	if err != nil {
		h.failure(w, r, services.ErrOIDCInvalid)
		return
	}
	h.auth.setRefreshCookie(w, tokens.RefreshToken)
	h.auth.audit.Log(r.Context(), &user.ID, "login", "auth", nil, map[string]string{"method": "oidc"}, r.RemoteAddr)
	http.Redirect(w, r, "/login?sso=complete", http.StatusFound)
}

func (h *OIDCHandler) Link(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var input struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	}
	if err = decodeJSON(r, &input); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	identity, err := h.service.Link(r.Context(), id, input.Issuer, input.Subject)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auth.audit.Log(r.Context(), &claims.UserID, "oidc_identity_link", "user", &id, input, r.RemoteAddr)
	respondJSON(w, http.StatusCreated, map[string]int64{"id": identity})
}

func (h *OIDCHandler) Unlink(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	userID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	identityID, identityErr := strconv.ParseInt(chi.URLParam(r, "identityId"), 10, 64)
	if err != nil || identityErr != nil || userID <= 0 || identityID <= 0 {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	before, err := h.service.Identities(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read identities")
		return
	}
	if err = h.service.Unlink(r.Context(), userID, identityID); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auth.audit.Log(r.Context(), &claims.UserID, "oidc_identity_unlink", "user", &userID, map[string]any{"before": before, "removed_id": identityID}, r.RemoteAddr)
	respondJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

func (h *OIDCHandler) Identities(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	identities, err := h.service.Identities(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read identities")
		return
	}
	respondJSON(w, http.StatusOK, identities)
}

// oidcSignInFailureReason names a failed OIDC sign-in for the security events
// page. An unreachable provider is an availability problem, not an attempt
// against the controller, so it records nothing.
func oidcSignInFailureReason(detail, code string) string {
	switch {
	case code == "provider_unavailable":
		return ""
	case detail == "email_in_use":
		return "OIDC identity email belongs to another account"
	case detail == "email_unverified":
		return "OIDC identity email is not verified"
	case code == "denied":
		return "OIDC sign-in denied"
	default:
		return "Invalid OIDC sign-in response"
	}
}
