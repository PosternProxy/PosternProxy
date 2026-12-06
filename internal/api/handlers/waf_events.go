package handlers

import (
	"net/http"
	"strconv"

	"github.com/posternproxy/posternproxy/internal/services"
)

// WAFEventHandler lists recent WAF rule matches for an administrator.
type WAFEventHandler struct {
	svc *services.WAFEventService
}

func NewWAFEventHandler(svc *services.WAFEventService) *WAFEventHandler {
	return &WAFEventHandler{svc: svc}
}

// List writes one page of WAF matches. server_id and proxy_host_id filter
// the page; zero means all. A router built without the service returns 503
// instead of panicking.
func (h *WAFEventHandler) List(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.svc == nil {
		respondError(w, http.StatusServiceUnavailable, "waf log unavailable")
		return
	}
	q := r.URL.Query()
	serverID, _ := strconv.ParseInt(q.Get("server_id"), 10, 64)
	proxyHostID, _ := strconv.ParseInt(q.Get("proxy_host_id"), 10, 64)
	page, _ := strconv.Atoi(q.Get("page"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	events, total, err := h.svc.List(r.Context(), serverID, proxyHostID, page, limit)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list waf matches")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"data":  events,
		"total": total,
		"page":  page,
		"limit": limit,
	})
}
