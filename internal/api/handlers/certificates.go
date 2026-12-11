package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/posternproxy/posternproxy/internal/services"
)

// CertificateHandler provides HTTP handler methods for the Certificate resource.
type CertificateHandler struct {
	svc         *services.CertificateService
	certManager *services.CertManagerService
}

// NewCertificateHandler creates a CertificateHandler backed by the given service.
func NewCertificateHandler(svc *services.CertificateService) *CertificateHandler {
	return &CertificateHandler{svc: svc}
}

// SetCertManager attaches the distributed certificate manager for managed
// certificate status and sync endpoints.
func (h *CertificateHandler) SetCertManager(cm *services.CertManagerService) {
	h.certManager = cm
}

// List writes all Certificate records to the response.
func (h *CertificateHandler) List(w http.ResponseWriter, r *http.Request) {
	certs, err := h.svc.List(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list certificates")
		return
	}
	if certs == nil {
		respondJSON(w, http.StatusOK, []any{})
		return
	}
	respondJSON(w, http.StatusOK, certs)
}

// Get writes a single Certificate record looked up by URL parameter "id".
func (h *CertificateHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	cert, err := h.svc.GetByID(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to get certificate")
		return
	}
	if cert == nil {
		respondError(w, http.StatusNotFound, "certificate not found")
		return
	}
	respondJSON(w, http.StatusOK, cert)
}

// Upload accepts a multipart form upload (cert_file, key_file) and stores a custom Certificate record.
func (h *CertificateHandler) Upload(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
	if err := r.ParseMultipartForm(5 << 20); err != nil { // #nosec G120 -- body already capped by MaxBytesReader(5 MiB) above
		respondError(w, http.StatusBadRequest, "failed to parse form: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()

	name := r.FormValue("name")
	domainsRaw := r.FormValue("domain_names")
	if domainsRaw == "" {
		domainsRaw = "[]"
	}

	certFile, _, err := r.FormFile("cert_file")
	if err != nil {
		respondError(w, http.StatusBadRequest, "cert_file is required")
		return
	}
	defer certFile.Close()

	keyFile, _, err := r.FormFile("key_file")
	if err != nil {
		respondError(w, http.StatusBadRequest, "key_file is required")
		return
	}
	defer keyFile.Close()

	cert, err := h.svc.UploadCustom(
		r.Context(), &claims.UserID, name, json.RawMessage(domainsRaw),
		certFile, keyFile, r.RemoteAddr,
	)
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	respondJSON(w, http.StatusCreated, cert)
}

// Delete removes a Certificate record by URL parameter "id".
func (h *CertificateHandler) Delete(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := h.svc.Delete(r.Context(), &claims.UserID, id, r.RemoteAddr); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListManaged returns controller-orchestrated certificates for remote-validation
// servers, optionally filtered by ?server_id=<id>.
func (h *CertificateHandler) ListManaged(w http.ResponseWriter, r *http.Request) {
	if h.certManager == nil {
		respondJSON(w, http.StatusOK, []any{})
		return
	}
	var serverID *int64
	if raw := r.URL.Query().Get("server_id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			respondError(w, http.StatusBadRequest, "invalid server_id")
			return
		}
		serverID = &id
	}
	certs, err := h.certManager.ListManaged(r.Context(), serverID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list managed certificates")
		return
	}
	respondJSON(w, http.StatusOK, certs)
}

// SyncManaged triggers an immediate issuance/renewal reconciliation pass for
// one server (when body carries server_id) or all remote-validation servers.
func (h *CertificateHandler) SyncManaged(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	if h.certManager == nil {
		respondError(w, http.StatusServiceUnavailable, "managed certificate service unavailable")
		return
	}
	var body struct {
		ServerID *int64 `json:"server_id"`
	}
	if err := decodeJSON(r, &body); err != nil && err != io.EOF {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	syncErr := h.certManager.TriggerSync(r.Context(), &claims.UserID, body.ServerID, r.RemoteAddr)
	certs, listErr := h.certManager.ListManaged(r.Context(), body.ServerID)
	if listErr != nil {
		respondError(w, http.StatusInternalServerError, "failed to load managed certificates")
		return
	}
	resp := map[string]any{
		"certificates": certs,
	}
	if syncErr != nil {
		resp["warning"] = syncErr.Error()
	}
	respondJSON(w, http.StatusOK, resp)
}

// ManagedEnvironment reports the controller's active ACME directory and
// environment classification (production, staging, or custom).
func (h *CertificateHandler) ManagedEnvironment(w http.ResponseWriter, _ *http.Request) {
	if h.certManager == nil {
		respondError(w, http.StatusServiceUnavailable, "managed certificate service unavailable")
		return
	}
	respondJSON(w, http.StatusOK, h.certManager.ACMEEnvironment())
}

// ReissueManaged forces an immediate BYO-CSR re-issuance attempt for a single
// managed certificate.
func (h *CertificateHandler) ReissueManaged(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	if h.certManager == nil {
		respondError(w, http.StatusServiceUnavailable, "managed certificate service unavailable")
		return
	}
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	cert, issueErr := h.certManager.Reissue(r.Context(), &claims.UserID, id, r.RemoteAddr)
	if errors.Is(issueErr, services.ErrManagedCertNotFound) {
		respondError(w, http.StatusNotFound, "managed certificate not found")
		return
	}
	if cert == nil {
		respondError(w, http.StatusBadRequest, issueErr.Error())
		return
	}
	resp := map[string]any{
		"certificate": cert,
	}
	if issueErr != nil {
		resp["warning"] = issueErr.Error()
	}
	respondJSON(w, http.StatusOK, resp)
}
