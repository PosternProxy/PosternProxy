package handlers

import (
	"net"
	"net/http"
	"time"

	"github.com/posternproxy/posternproxy/internal/auth"
	"github.com/posternproxy/posternproxy/internal/models"
	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/services"
	"github.com/rs/zerolog/log"
)

// dummyPasswordHash is a pre-computed bcrypt hash used when the requested user
// does not exist, ensuring login always takes constant time.
var dummyPasswordHash, _ = auth.HashPassword("posternproxy-dummy-password")

// AuthHandler provides HTTP handler methods for authentication.
type AuthHandler struct {
	users         *services.UserService
	audit         *services.AuditService
	jwtSecret     string
	secureCookies bool
	sessions      *services.SessionService
	mfa           *services.MFAService
	security      *services.SecurityEventService
}

// SetSecurityEvents records failed sign-ins as security events.
func (h *AuthHandler) SetSecurityEvents(events *services.SecurityEventService) {
	h.security = events
}

// NewAuthHandler creates an AuthHandler backed by the given services and JWT secret.
func NewAuthHandler(users *services.UserService, audit *services.AuditService, jwtSecret string, secureCookies bool, sessions *services.SessionService) *AuthHandler {
	return &AuthHandler{users: users, audit: audit, jwtSecret: jwtSecret, secureCookies: secureCookies, sessions: sessions}
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	AccessToken string `json:"access_token"`
	// User is typed concretely (rather than any) so that the compiler enforces
	// the json:"-" tag on User.PasswordHash — a future field rename or struct
	// swap cannot accidentally leak the hash through this response.
	User *models.User `json:"user"`
}

// Login authenticates a user with email and password and issues a token pair.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := h.users.GetByEmail(r.Context(), req.Email)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if user == nil {
		// Run a bcrypt comparison against a dummy hash so the response time
		// is indistinguishable from a real user with a wrong password.
		auth.CheckPassword(dummyPasswordHash, req.Password)
		h.audit.Log(r.Context(), nil, "failed_login", "auth", nil, map[string]string{"email": req.Email}, r.RemoteAddr)
		h.recordFailedSignIn(r, "Unknown account", "")
		respondError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if user.AuthSource == "oidc" {
		auth.CheckPassword(dummyPasswordHash, req.Password)
		h.audit.Log(r.Context(), nil, "failed_login", "auth", nil, nil, r.RemoteAddr)
		h.recordFailedSignIn(r, "Password sign-in to an OIDC account", "account "+user.Email)
		respondError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		h.audit.Log(r.Context(), nil, "failed_login", "auth", nil, map[string]string{"email": req.Email}, r.RemoteAddr)
		h.recordFailedSignIn(r, "Wrong password", "account "+user.Email)
		respondError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if !user.IsActive {
		respondError(w, http.StatusForbidden, "account is disabled")
		return
	}

	if user.TOTPEnabledAt != nil {
		token, err := h.mfa.Challenge(r.Context(), user)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to start MFA")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"mfa_required": true, "mfa_token": token})
		return
	}
	h.completeLogin(w, r, user, "password")
}

func (h *AuthHandler) SetMFA(mfa *services.MFAService) { h.mfa = mfa }

func (h *AuthHandler) completeLogin(w http.ResponseWriter, r *http.Request, user *models.User, method string) {
	tokens, err := h.sessions.Issue(r.Context(), user, method)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	h.setRefreshCookie(w, tokens.RefreshToken)

	userID := user.ID
	details := map[string]any{"method": method}
	if method == "password+recovery" {
		details["method"] = "recovery_code"
		if status, err := h.mfa.Status(r.Context(), user.ID); err == nil {
			details["remaining"] = status.RecoveryCodesRemaining
		}
	} else if method == "password+totp" {
		details["method"] = "totp"
	}
	h.audit.Log(r.Context(), &userID, "login", "auth", nil, details, r.RemoteAddr)

	respondJSON(w, http.StatusCreated, loginResponse{
		AccessToken: tokens.AccessToken,
		User:        user,
	})
}

// Refresh validates the refresh_token cookie and issues a new token pair.
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("refresh_token")
	if err != nil {
		respondError(w, http.StatusUnauthorized, "no refresh token")
		return
	}

	tokens, err := h.sessions.Refresh(r.Context(), cookie.Value)
	if err != nil {
		respondError(w, http.StatusUnauthorized, "invalid or revoked refresh token")
		return
	}

	h.setRefreshCookie(w, tokens.RefreshToken)

	respondJSON(w, http.StatusCreated, map[string]string{"access_token": tokens.AccessToken})
}

// Logout clears the refresh_token cookie and ends the session.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	claims := auth.UserFromContext(r.Context())
	if claims == nil || h.sessions.Revoke(r.Context(), claims) != nil {
		respondError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	h.audit.Log(r.Context(), &claims.UserID, "logout", "session", nil, nil, r.RemoteAddr)
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- cleared refresh cookie keeps HttpOnly + SameSite=Strict + scoped Path; Secure is config-driven
		Name:     "refresh_token",
		Value:    "",
		Path:     "/api/auth",
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	respondJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
}

// Me writes the authenticated user's profile to the response.
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	claims := auth.UserFromContext(r.Context())
	if claims == nil {
		respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	user, err := h.users.GetByID(r.Context(), claims.UserID)
	if err != nil || user == nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	respondJSON(w, http.StatusOK, user)
}

func (h *AuthHandler) setRefreshCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly + SameSite=Strict + scoped Path; Secure is config-driven (true behind the TLS proxy)
		Name:     "refresh_token",
		Value:    token,
		Path:     "/api/auth",
		HttpOnly: true,
		Secure:   h.secureCookies,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.RefreshTokenDuration / time.Second),
	})
}

// recordFailedSignIn stores a failed sign-in for the controller's own server
// with the client address the sign-in log line carries. detail names the
// account only when the submitted email matched one.
func (h *AuthHandler) recordFailedSignIn(r *http.Request, reason, detail string) {
	if h.security == nil {
		return
	}
	client := r.RemoteAddr
	if host, _, err := net.SplitHostPort(client); err == nil {
		client = host
	}
	event := secevent.Event{
		ObservedAt: time.Now().UTC(),
		Category:   secevent.CategorySignIn,
		Outcome:    secevent.OutcomeFailed,
		ClientIP:   client,
		Reason:     reason,
		Detail:     detail,
	}
	if err := h.security.Record(r.Context(), 1, []secevent.Event{event}); err != nil {
		log.Warn().Err(err).Msg("store failed sign-in event")
	}
}
