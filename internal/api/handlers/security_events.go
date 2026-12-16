package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/posternproxy/posternproxy/internal/secevent"
	"github.com/posternproxy/posternproxy/internal/services"
)

// SecurityEventHandler lists security events from every server. The
// controller's own server and edges are queried the same way.
type SecurityEventHandler struct {
	svc *services.SecurityEventService
}

func NewSecurityEventHandler(svc *services.SecurityEventService) *SecurityEventHandler {
	return &SecurityEventHandler{svc: svc}
}

// List writes one page of events, newest first. Filters: server_id,
// proxy_host_id, category, outcome, since and until (RFC 3339), cursor and
// limit. An invalid filter is a 400 naming the parameter.
func (h *SecurityEventHandler) List(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.svc == nil {
		respondError(w, http.StatusServiceUnavailable, "security events unavailable")
		return
	}
	filter, bad := parseSecurityEventFilter(r)
	if bad != "" {
		respondError(w, http.StatusBadRequest, "invalid "+bad)
		return
	}
	page, err := h.svc.List(r.Context(), filter)
	if errors.Is(err, services.ErrInvalidCursor) {
		respondError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list security events")
		return
	}
	respondJSON(w, http.StatusOK, page)
}

func parseSecurityEventFilter(r *http.Request) (services.SecurityEventFilter, string) {
	q := r.URL.Query()
	var filter services.SecurityEventFilter
	ids := map[string]*int64{"server_id": &filter.ServerID, "proxy_host_id": &filter.ProxyHostID}
	for name, target := range ids {
		if raw := q.Get(name); raw != "" {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 0 {
				return filter, name
			}
			*target = id
		}
	}
	times := map[string]*time.Time{"since": &filter.Since, "until": &filter.Until}
	for name, target := range times {
		if raw := q.Get(name); raw != "" {
			when, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return filter, name
			}
			*target = when
		}
	}
	if filter.Category = q.Get("category"); filter.Category != "" && !secevent.ValidCategory(filter.Category) {
		return filter, "category"
	}
	if filter.Outcome = q.Get("outcome"); filter.Outcome != "" && !secevent.ValidOutcome(filter.Outcome) {
		return filter, "outcome"
	}
	if raw := q.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil {
			return filter, "limit"
		}
		filter.Limit = limit
	}
	filter.Cursor = q.Get("cursor")
	return filter, ""
}
