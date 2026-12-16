package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/posternproxy/posternproxy/internal/accesslog"
	"github.com/posternproxy/posternproxy/internal/services"
)

// AccessLogHandler serves access-log pages. The controller's own server and
// edges are asked the same way; live tail is the browser polling with
// after=<newer cursor> (decision D2), so nothing runs at the source between
// requests.
type AccessLogHandler struct {
	svc *services.AccessLogService
}

func NewAccessLogHandler(svc *services.AccessLogService) *AccessLogHandler {
	return &AccessLogHandler{svc: svc}
}

// Server writes a page of a server's access log. Query: host (optional, a
// domain on that server), before or after (cursor), limit (1–500).
func (h *AccessLogHandler) Server(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	req, bad := parseAccessLogRequest(r, true)
	if bad != "" {
		respondError(w, http.StatusBadRequest, "invalid "+bad)
		return
	}
	view, err := h.svc.ServerView(r.Context(), id, req)
	h.respond(w, view, err)
}

// ProxyHost, RedirectionHost and DeadHost write a page of one host's access
// log. Query: before or after (cursor), limit (1–500).
func (h *AccessLogHandler) ProxyHost(w http.ResponseWriter, r *http.Request) {
	h.host(w, r, services.AccessLogHostProxy)
}

func (h *AccessLogHandler) RedirectionHost(w http.ResponseWriter, r *http.Request) {
	h.host(w, r, services.AccessLogHostRedirection)
}

func (h *AccessLogHandler) DeadHost(w http.ResponseWriter, r *http.Request) {
	h.host(w, r, services.AccessLogHostDead)
}

func (h *AccessLogHandler) host(w http.ResponseWriter, r *http.Request, hostType string) {
	id, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	req, bad := parseAccessLogRequest(r, false)
	if bad != "" {
		respondError(w, http.StatusBadRequest, "invalid "+bad)
		return
	}
	view, err := h.svc.HostView(r.Context(), hostType, id, req)
	h.respond(w, view, err)
}

func (h *AccessLogHandler) respond(w http.ResponseWriter, view services.AccessLogView, err error) {
	switch {
	case err == nil:
		respondJSON(w, http.StatusOK, view)
	case errors.Is(err, services.ErrServerNotFound):
		respondError(w, http.StatusNotFound, "server not found")
	case errors.Is(err, services.ErrAccessLogHostNotFound):
		respondError(w, http.StatusNotFound, "host not found")
	case errors.Is(err, services.ErrAccessLogNotAvailable):
		respondError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, services.ErrHostNotOnServer):
		respondError(w, http.StatusBadRequest, "invalid host")
	case errors.Is(err, accesslog.ErrInvalidCursor):
		respondError(w, http.StatusBadRequest, "invalid cursor")
	case errors.Is(err, accesslog.ErrInvalidQuery):
		respondError(w, http.StatusBadRequest, "invalid query")
	default:
		respondError(w, http.StatusInternalServerError, "failed to read access log")
	}
}

// parseAccessLogRequest validates the query; it returns the name of the
// first invalid parameter.
func parseAccessLogRequest(r *http.Request, allowHost bool) (accesslog.Request, string) {
	q := r.URL.Query()
	var req accesslog.Request
	if host := strings.TrimSpace(q.Get("host")); host != "" || q.Has("host") {
		if !allowHost || host == "" || len(host) > 253 {
			return req, "host"
		}
		req.Hosts = []string{host}
	}
	for name, target := range map[string]*accesslog.Cursor{"before": &req.Before, "after": &req.After} {
		if raw := q.Get(name); raw != "" {
			if !accesslog.SafeCursor(accesslog.Cursor(raw)) {
				return req, "cursor"
			}
			*target = accesslog.Cursor(raw)
		}
	}
	if req.Before != "" && req.After != "" {
		return req, "query"
	}
	if raw := q.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > accesslog.PageRowLimit {
			return req, "limit"
		}
		req.Limit = limit
	}
	return req, ""
}
