package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

var siteSlugCleaner = regexp.MustCompile(`[^a-z0-9-]+`)

func normalizeSiteSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	s = siteSlugCleaner.ReplaceAllString(s, "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

type siteStore interface {
	ListSites(ctx context.Context) ([]sqlite.Site, error)
	CreateSite(ctx context.Context, params sqlite.CreateSiteParams) (sqlite.Site, error)
	DeleteSite(ctx context.Context, id string) error
}

type siteService struct {
	store siteStore
}

func newSiteService(store siteStore) *siteService {
	return &siteService{store: store}
}

func (s *siteService) List(ctx context.Context) ([]sqlite.Site, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("site")
	}

	return s.store.ListSites(ctx)
}

func (s *siteService) Create(ctx context.Context, params sqlite.CreateSiteParams) (sqlite.Site, error) {
	if s == nil || s.store == nil {
		return sqlite.Site{}, errServiceUnavailable("site")
	}

	if strings.TrimSpace(params.Slug) == "" && strings.TrimSpace(params.Name) != "" {
		params.Slug = normalizeSiteSlug(params.Name)
	}

	return s.store.CreateSite(ctx, params)
}

func (s *siteService) Delete(ctx context.Context, id string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("site")
	}

	return s.store.DeleteSite(ctx, id)
}

func debugSitesHandler(service *siteService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "site service unavailable")
			return
		}

		switch r.Method {
		case http.MethodGet:
			items, err := service.List(r.Context())
			if err != nil {
				writeSiteError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sites": items})
		case http.MethodPost:
			var req sqlite.CreateSiteParams
			if err := decodeJSON(r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			created, err := service.Create(r.Context(), req)
			if err != nil {
				writeSiteError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, created)
		default:
			w.Header().Set("Allow", strings.Join([]string{http.MethodGet, http.MethodPost}, ", "))
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func writeSiteError(w http.ResponseWriter, err error) {
	var unavailable serviceUnavailableError
	switch {
	case errors.As(err, &unavailable):
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
	case isValidationError(err) || strings.Contains(strings.ToLower(err.Error()), "cannot be deleted") || strings.Contains(strings.ToLower(err.Error()), "already exists"):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
	}
}
