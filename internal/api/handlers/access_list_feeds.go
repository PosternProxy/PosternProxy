package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/posternproxy/posternproxy/internal/services"
)

func (h *AccessListHandler) Providers(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, h.svc.Providers())
}

func (h *AccessListHandler) PreviewFeed(w http.ResponseWriter, r *http.Request) {
	var input services.FeedPreviewInput
	if err := decodeJSON(r, &input); err != nil {
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	preview, err := h.svc.PreviewFeed(r.Context(), input)
	if err != nil {
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	respondJSON(w, http.StatusOK, preview)
}

func (h *AccessListHandler) CreateFeed(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	listID, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var input services.SaveFeedInput
	if err := decodeJSON(r, &input); err != nil {
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	al, err := h.svc.SaveFeed(r.Context(), &claims.UserID, listID, 0, input, r.RemoteAddr)
	if errors.Is(err, services.ErrAccessListFeedNotFound) {
		writeFeedError(w, err)
		return
	}
	respondAccessListWrite(w, al, err, http.StatusCreated)
}

func (h *AccessListHandler) UpdateFeed(w http.ResponseWriter, r *http.Request) {
	h.saveExistingFeed(w, r)
}

func (h *AccessListHandler) RefreshFeed(w http.ResponseWriter, r *http.Request) {
	listID, feedID, ok := feedIDs(w, r)
	if !ok {
		return
	}
	preview, err := h.svc.PreviewStoredFeed(r.Context(), listID, feedID)
	if err != nil {
		writeFeedError(w, err)
		return
	}
	respondJSON(w, http.StatusOK, preview)
}

func (h *AccessListHandler) DeleteFeed(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	listID, feedID, ok := feedIDs(w, r)
	if !ok {
		return
	}
	al, err := h.svc.DeleteFeed(r.Context(), &claims.UserID, listID, feedID, r.RemoteAddr)
	if err != nil {
		if al != nil {
			respondAccessListWrite(w, al, err, http.StatusOK)
			return
		}
		writeFeedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AccessListHandler) saveExistingFeed(w http.ResponseWriter, r *http.Request) {
	claims := requireClaims(w, r)
	if claims == nil {
		return
	}
	listID, feedID, ok := feedIDs(w, r)
	if !ok {
		return
	}
	var input services.SaveFeedInput
	if err := decodeJSON(r, &input); err != nil {
		respondServiceError(w, http.StatusBadRequest, err)
		return
	}
	al, err := h.svc.SaveFeed(r.Context(), &claims.UserID, listID, feedID, input, r.RemoteAddr)
	if errors.Is(err, services.ErrAccessListFeedNotFound) {
		writeFeedError(w, err)
		return
	}
	respondAccessListWrite(w, al, err, http.StatusOK)
}

func feedIDs(w http.ResponseWriter, r *http.Request) (listID, feedID int64, ok bool) {
	listID, err := parseID(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid id")
		return 0, 0, false
	}
	feedID, err = strconv.ParseInt(chi.URLParam(r, "feedID"), 10, 64)
	if err != nil {
		respondError(w, http.StatusBadRequest, "invalid feed id")
		return 0, 0, false
	}
	return listID, feedID, true
}

func writeFeedError(w http.ResponseWriter, err error) {
	if errors.Is(err, services.ErrAccessListFeedNotFound) {
		respondError(w, http.StatusNotFound, "access list feed not found")
		return
	}
	respondServiceError(w, http.StatusBadRequest, err)
}
