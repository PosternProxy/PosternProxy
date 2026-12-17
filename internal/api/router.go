package api

import (
	"database/sql"
	"io/fs"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/posternproxy/posternproxy/internal/agent"
	"github.com/posternproxy/posternproxy/internal/api/handlers"
	"github.com/posternproxy/posternproxy/internal/auth"
	"github.com/posternproxy/posternproxy/internal/config"
	"github.com/posternproxy/posternproxy/internal/security"
	"github.com/posternproxy/posternproxy/internal/services"
)

// RouterConfig holds all service dependencies required to construct the
// application router.
type RouterConfig struct {
	TrustedProxies         []netip.Prefix
	EncryptionKey          [32]byte
	JWTSecret              string
	AllowedOrigins         []string
	DB                     *sql.DB
	Hub                    *agent.Hub
	UserService            *services.UserService
	AuditService           *services.AuditService
	ProxyHostService       *services.ProxyHostService
	RedirectionHostService *services.RedirectionHostService
	DeadHostService        *services.DeadHostService
	StreamHostService      *services.StreamHostService
	AccessListService      *services.AccessListService
	CertificateService     *services.CertificateService
	ServerService          *services.ServerService
	SettingsService        *services.SettingsService
	APITokenService        *services.APITokenService
	JoinTokenService       *services.JoinTokenService
	HealthService          *services.HealthService
	TLSProbeService        *services.TLSProbeService
	WAFEventService        *services.WAFEventService
	SecurityEventService   *services.SecurityEventService
	AccessLogService       *services.AccessLogService
	BackupService          *services.BackupService
	ConfigHistoryService   *services.ConfigHistoryService
	NginxImportService     *services.NginxImportService
	CaddySyncService       *services.CaddySyncService
	CertManagerService     *services.CertManagerService
	FrontendFS             fs.FS
	Version                string
	DataDir                string              // Data directory the controller owns, shown read-only in Settings
	SystemEnv              []config.EnvSetting // Non-secret effective configuration snapshot for Settings
	SecureCookies          bool                // Set Secure flag on cookies (true when behind TLS proxy)
	SessionService         *services.SessionService
	LoginRateLimit         int // Max POST /login attempts per minute per IP; <=0 uses the default
	APIRateLimit           int // Max authenticated API requests per minute per IP; <=0 uses the default
}

// NewRouter wires all handlers into a chi router, applies middleware, and mounts
// the embedded SPA at the catch-all route.
func NewRouter(cfg RouterConfig) *chi.Mux {
	if cfg.SessionService == nil {
		cfg.SessionService = services.NewSessionService(cfg.DB, cfg.JWTSecret)
	}
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(security.ClientIdentity(cfg.TrustedProxies))
	r.Use(security.RequestLogger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	r.Use(security.SecureHeaders)
	allowedOrigins := cfg.AllowedOrigins
	if len(allowedOrigins) == 0 {
		// In production the SPA is served same-origin, so no CORS headers are
		// needed. An empty AllowedOrigins list rejects all cross-origin
		// requests. Set POSTERNPROXY_ALLOWED_ORIGINS for dev (e.g. Vite proxy).
		allowedOrigins = []string{}
	}
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   allowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	mfaService := services.NewMFAService(cfg.DB, cfg.EncryptionKey, cfg.UserService)
	mfaHandler := handlers.NewMFAHandler(mfaService, cfg.AuditService)
	authHandler := handlers.NewAuthHandler(cfg.UserService, cfg.AuditService, cfg.JWTSecret, cfg.SecureCookies, cfg.SessionService)
	authHandler.SetMFA(mfaService)
	oidcService := services.NewOIDCService(cfg.DB, cfg.EncryptionKey, cfg.SettingsService, cfg.UserService)
	oidcHandler := handlers.NewOIDCHandler(oidcService, authHandler)
	authHandler.SetSecurityEvents(cfg.SecurityEventService)
	userHandler := handlers.NewUserHandler(cfg.UserService)
	proxyHostHandler := handlers.NewProxyHostHandler(cfg.ProxyHostService)
	redirectionHostHandler := handlers.NewRedirectionHostHandler(cfg.RedirectionHostService)
	deadHostHandler := handlers.NewDeadHostHandler(cfg.DeadHostService)
	streamHostHandler := handlers.NewStreamHostHandler(cfg.StreamHostService)
	accessListHandler := handlers.NewAccessListHandler(cfg.AccessListService)
	certHandler := handlers.NewCertificateHandler(cfg.CertificateService)
	certHandler.SetCertManager(cfg.CertManagerService)
	auditHandler := handlers.NewAuditLogHandler(cfg.AuditService)
	wafEventHandler := handlers.NewWAFEventHandler(cfg.WAFEventService)
	securityEventHandler := handlers.NewSecurityEventHandler(cfg.SecurityEventService)
	accessLogHandler := handlers.NewAccessLogHandler(cfg.AccessLogService)
	dashboardHandler := handlers.NewDashboardHandler(cfg.DB)
	serverHandler := handlers.NewServerHandler(cfg.ServerService, cfg.Hub, cfg.CaddySyncService)
	serverHandler.SetCertManager(cfg.CertManagerService)
	settingsHandler := handlers.NewSettingsHandler(cfg.SettingsService)
	apiTokenHandler := handlers.NewAPITokenHandler(cfg.APITokenService)
	joinTokenHandler := handlers.NewJoinTokenHandler(cfg.JoinTokenService, cfg.ServerService, cfg.SettingsService, cfg.AuditService)
	healthHandler := handlers.NewHealthHandler(cfg.HealthService, cfg.TLSProbeService)
	backupHandler := handlers.NewBackupHandler(cfg.BackupService)
	configHistoryHandler := handlers.NewConfigHistoryHandler(cfg.ConfigHistoryService)
	nginxImportHandler := handlers.NewNginxImportHandler(cfg.NginxImportService)
	systemHandler := handlers.NewSystemHandler(cfg.SystemEnv, cfg.DataDir, cfg.Version)

	loginLimit := cfg.LoginRateLimit
	if loginLimit <= 0 {
		loginLimit = 5
	}
	loginLimiter := security.NewRateLimiter(loginLimit, time.Minute)
	// One SSO sign-in spends two requests and checks no PosternProxy password, so
	// it neither shares nor drains the password budget. A higher configured login
	// limit still raises this one.
	ssoLimiter := security.NewRateLimiter(max(loginLimit, 20), time.Minute)

	// agentLimiter throttles authentication attempts on the agent WebSocket
	// endpoint to prevent brute-forcing the bcrypt-hashed agent tokens. Real
	// agents reconnect at most a few times per minute on transient failure, so
	// 30/min/IP leaves plenty of headroom while making brute force impractical.
	agentLimiter := security.NewRateLimiter(30, time.Minute)

	// apiLimiter applies to all authenticated management API routes and to the
	// login page's public check for whether SSO is enabled.
	// 120 requests/min per IP is generous for interactive use and UI polling
	// while limiting damage from leaked tokens or runaway automation. The e2e
	// harness raises it via POSTERNPROXY_API_RATE_LIMIT so a fast full-suite run
	// does not trip the limit from one source IP.
	apiLimit := cfg.APIRateLimit
	if apiLimit <= 0 {
		apiLimit = 120
	}
	apiLimiter := security.NewRateLimiter(apiLimit, time.Minute)

	r.Route("/api", func(r chi.Router) {
		r.Use(security.SeedCSRFCookie(cfg.SecureCookies))

		// Lightweight version endpoint — no auth required.
		r.Get("/version", func(w http.ResponseWriter, _ *http.Request) {
			handlers.RespondJSON(w, http.StatusOK, map[string]string{
				"version": cfg.Version,
			})
		})

		// Auth endpoints are exempt from CSRF header validation — login/refresh
		// require credentials, making them inherently CSRF-safe; logout is
		// protected by the JWT bearer token.
		r.Route("/auth", func(r chi.Router) {
			r.With(loginLimiter.Middleware).Post("/login", authHandler.Login)
			r.With(loginLimiter.Middleware).Post("/mfa/verify", authHandler.VerifyMFA)
			r.With(apiLimiter.Middleware).Get("/oidc/config", oidcHandler.PublicConfig)
			r.With(ssoLimiter.Middleware).Get("/oidc/login", oidcHandler.Login)
			r.With(ssoLimiter.Middleware).Get("/oidc/callback", oidcHandler.Callback)
			r.Post("/refresh", authHandler.Refresh)
			r.With(auth.Middleware(cfg.JWTSecret, nil, cfg.SessionService)).Post("/logout", authHandler.Logout)
			r.With(auth.Middleware(cfg.JWTSecret, nil, cfg.SessionService)).Get("/me", authHandler.Me)
		})

		// All other API routes require CSRF + authentication.
		r.Group(func(r chi.Router) {
			r.Use(security.CSRFProtection(cfg.SecureCookies))
			r.Use(auth.Middleware(cfg.JWTSecret, cfg.APITokenService, cfg.SessionService))
			r.Use(auth.RequireManagementScope)
			r.Use(apiLimiter.Middleware)

			r.Route("/account/mfa", func(r chi.Router) {
				r.Use(auth.RequireSession)
				r.Get("/", mfaHandler.Status)
				r.Post("/enroll", mfaHandler.Enroll)
				r.Post("/confirm", mfaHandler.Manage("confirm"))
				r.Post("/recovery-codes", mfaHandler.Manage("regenerate"))
				r.Delete("/", mfaHandler.Manage("disable"))
			})
			r.Route("/users", func(r chi.Router) {
				r.Use(auth.RequireAdmin)
				r.Get("/", userHandler.List)
				r.Post("/", userHandler.Create)
				r.Get("/{id}", userHandler.Get)
				r.Put("/{id}", userHandler.Update)
				r.Delete("/{id}", userHandler.Delete)
				r.Put("/{id}/password", userHandler.ChangePassword)
				r.Post("/{id}/mfa/reset", mfaHandler.Reset)
				r.Get("/{id}/identities", oidcHandler.Identities)
				r.Post("/{id}/identities", oidcHandler.Link)
				r.Delete("/{id}/identities/{identityId}", oidcHandler.Unlink)
			})

			// Standard 7-endpoint host routes (read/get/create/update/delete +
			// enable/disable) are wired by mountHostRoutes; see router_helpers.go.
			mountHostRoutes(r, "/proxy-hosts", proxyHostHandler, accessLogHandler.ProxyHost)
			mountHostRoutes(r, "/redirection-hosts", redirectionHostHandler, accessLogHandler.RedirectionHost)
			mountHostRoutes(r, "/dead-hosts", deadHostHandler, accessLogHandler.DeadHost)
			mountHostRoutes(r, "/stream-hosts", streamHostHandler, nil)

			r.Route("/access-lists", func(r chi.Router) {
				r.Get("/providers", accessListHandler.Providers)
				r.With(auth.RequireAdmin).Post("/feed-preview", accessListHandler.PreviewFeed)
				r.Get("/", accessListHandler.List)
				r.Get("/{id}", accessListHandler.Get)
				r.With(auth.RequireAdmin).Post("/", accessListHandler.Create)
				r.With(auth.RequireAdmin).Put("/{id}", accessListHandler.Update)
				r.With(auth.RequireAdmin).Delete("/{id}", accessListHandler.Delete)
				r.With(auth.RequireAdmin).Post("/{id}/feeds", accessListHandler.CreateFeed)
				r.With(auth.RequireAdmin).Post("/{id}/feeds/{feedID}/refresh", accessListHandler.RefreshFeed)
				r.With(auth.RequireAdmin).Put("/{id}/feeds/{feedID}", accessListHandler.UpdateFeed)
				r.With(auth.RequireAdmin).Delete("/{id}/feeds/{feedID}", accessListHandler.DeleteFeed)
			})

			r.Route("/certificates", func(r chi.Router) {
				r.With(auth.RequireAdmin).Get("/managed", certHandler.ListManaged)
				r.With(auth.RequireAdmin).Get("/managed/environment", certHandler.ManagedEnvironment)
				r.With(auth.RequireAdmin).Post("/managed/sync", certHandler.SyncManaged)
				r.With(auth.RequireAdmin).Post("/managed/{id}/reissue", certHandler.ReissueManaged)
				r.Get("/", certHandler.List)
				r.Get("/{id}", certHandler.Get)
				r.With(auth.RequireAdmin).Post("/upload", certHandler.Upload)
				r.With(auth.RequireAdmin).Delete("/{id}", certHandler.Delete)
			})

			r.Route("/servers", func(r chi.Router) {
				r.Use(auth.RequireAdmin)
				r.Get("/", serverHandler.List)
				r.Get("/capabilities", serverHandler.Capabilities)
				r.Get("/trusted-proxies", serverHandler.ListTrustedProxies)
				r.Get("/trusted-proxy-providers", serverHandler.ListTrustedProxyProviders)
				r.Post("/trusted-proxy-providers/{provider}/refresh", serverHandler.RefreshTrustedProxyProvider)
				r.Post("/trusted-proxy-refresh-url", serverHandler.RefreshTrustedProxyCustomURL)
				r.Post("/", serverHandler.Create)
				r.Get("/{id}", serverHandler.Get)
				r.Put("/{id}", serverHandler.Update)
				r.Delete("/{id}", serverHandler.Delete)
				r.Get("/{id}/status", serverHandler.Status)
				r.Post("/{id}/resync", serverHandler.Resync)
				r.Put("/{id}/http2", serverHandler.SetHTTP2)
				r.Put("/{id}/tls-validation", serverHandler.SetTLSValidation)
				r.Get("/{id}/trusted-proxies", serverHandler.GetTrustedProxies)
				r.Put("/{id}/trusted-proxies", serverHandler.SetTrustedProxies)
				r.Get("/{id}/access-log-settings", serverHandler.GetAccessLogSettings)
				r.Put("/{id}/access-log-settings", serverHandler.SetAccessLogSettings)
				r.Get("/{id}/access-logs", accessLogHandler.Server)
				r.Post("/{id}/provision", serverHandler.Reprovision)
				r.Get("/{id}/provision-log", serverHandler.ProvisionLog)
				r.Post("/{id}/join-token", joinTokenHandler.Issue)
				r.Delete("/{id}/join-token", joinTokenHandler.Revoke)
				r.Post("/{id}/reset-join", serverHandler.ResetJoin)
				r.Post("/{id}/agent-credentials", serverHandler.AgentCredentials)
			})

			// API tokens — any authenticated user can manage their own tokens;
			// admins can see and revoke all tokens.
			r.Route("/tokens", func(r chi.Router) {
				r.Get("/", apiTokenHandler.List)
				r.With(auth.RequireSession).Post("/", apiTokenHandler.Create)
				r.Delete("/{id}", apiTokenHandler.Revoke)
			})

			r.With(auth.RequireAdmin).Get("/audit-log", auditHandler.List)
			r.With(auth.RequireAdmin).Get("/waf-events", wafEventHandler.List)
			r.With(auth.RequireAdmin).Get("/security-events", securityEventHandler.List)
			r.Get("/configuration", func(w http.ResponseWriter, r *http.Request) {
				if cfg.CaddySyncService == nil {
					handlers.RespondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "configuration service unavailable"})
					return
				}
				states, err := cfg.CaddySyncService.States(r.Context())
				if err != nil {
					handlers.RespondJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read configuration state"})
					return
				}
				handlers.RespondJSON(w, http.StatusOK, states)
			})

			r.Route("/health", func(r chi.Router) {
				r.Get("/upstreams", healthHandler.Upstreams)
				r.Get("/tls", healthHandler.TLS)
			})

			r.Route("/dashboard", func(r chi.Router) {
				r.Get("/stats", dashboardHandler.Stats)
			})

			r.Route("/settings", func(r chi.Router) {
				r.Use(auth.RequireAdmin)
				r.Get("/", settingsHandler.List)
				r.Put("/", settingsHandler.Update)
				r.Get("/oidc", oidcHandler.Config)
				r.Put("/oidc", oidcHandler.SaveConfig)
				r.Put("/oidc/mappings", oidcHandler.SaveMappings)
				r.Post("/oidc/test", oidcHandler.Test)
			})

			r.With(auth.RequireAdmin).Get("/system/environment", systemHandler.Environment)

			r.Route("/backup", func(r chi.Router) {
				r.Use(auth.RequireAdmin)
				r.Get("/export", backupHandler.Export)
				r.Post("/export", backupHandler.ExportPortable)
				r.Post("/restore", backupHandler.RestorePortable)
				r.Post("/import", backupHandler.Import)
			})

			r.Route("/config-history", func(r chi.Router) {
				r.Get("/", configHistoryHandler.List)
				r.With(auth.RequireAdmin).Post("/{id}/rollback", configHistoryHandler.Rollback)
			})

			r.Route("/import", func(r chi.Router) {
				r.With(auth.RequireAdmin).Post("/nginx/preview", nginxImportHandler.Preview)
				r.With(auth.RequireAdmin).Post("/nginx/confirm", nginxImportHandler.Confirm)
			})
		})
	})

	// WebSocket endpoint for agent connections — no CSRF/JWT, uses token auth.
	// Rate-limited per source IP to prevent brute-forcing the bcrypt token.
	r.With(agentLimiter.Middleware).Get("/ws/agent", serverHandler.AgentConnect)
	r.With(agentLimiter.Middleware).Get("/agent/verify", serverHandler.VerifyAgent)

	// Serve the embedded SPA for all non-API routes.
	if cfg.FrontendFS != nil {
		r.Get("/*", SPAHandler(cfg.FrontendFS))
	}

	return r
}
