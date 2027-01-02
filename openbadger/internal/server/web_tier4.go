package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const (
	pageIPAM     = "ipam"
	pageTopology = "topology"
)

type ipamPageData struct {
	basePageData
	IPAM            IPAMResponse
	ErrorMessage    string
	SavedRanges     []targets.Record
	DetectedSubnets []targets.LocalSubnet
	Sites           []sqlite.Site
	Credentials     []string
	SelectedRangeID string
	SelectedSite    string
	OnlineOptions   []int
}

type topologyPageData struct {
	basePageData
	Graph           TopologyGraph
	GraphJSON       template.JS
	Sites           []sqlite.Site
	SelectedSite    string
	IncludeFallback bool
}

func (w *webUI) safeListAPITokens(ctx context.Context) []sqlite.APIToken {
	if w.apiTokens == nil {
		return nil
	}
	items, err := w.apiTokens.List(ctx)
	if err != nil {
		return nil
	}
	return items
}

func (w *webUI) safeDatabaseInfo() DatabaseInfo {
	if w.backup == nil {
		return DatabaseInfo{}
	}
	return w.backup.DatabaseInfo()
}

func (w *webUI) ipamPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	query := parseIPAMQuery(r)
	savedRanges := w.safeListTargetRanges(r.Context())
	detected := targets.DetectLocalSubnets()
	sites := w.safeListSites(r.Context())

	data := ipamPageData{
		basePageData:    w.baseData(r, "Subnet IPAM", "/ipam", w.safeActiveJobCount(r.Context())),
		SavedRanges:     savedRanges,
		DetectedSubnets: detected,
		Sites:           sites,
		SelectedRangeID: query.RangeID,
		SelectedSite:    query.SiteID,
		OnlineOptions:   []int{1, 24, 168, 720},
	}

	ipamResp, err := buildIPAMView(r.Context(), w.assets, w.targetRanges, query, time.Now().UTC())
	if err != nil {
		data.ErrorMessage = err.Error()
		data.IPAM = IPAMResponse{
			CIDR:        query.CIDR,
			OnlineHours: query.OnlineHours,
		}
	} else {
		data.IPAM = ipamResp
	}

	w.render(rw, pageIPAM, data)
}

func (w *webUI) topologyPageHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", http.MethodGet)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	includeFallback := r.URL.Query().Get("fallback") != "0"

	var graph TopologyGraph
	if w.topology != nil {
		var err error
		graph, err = w.topology.Build(r.Context(), siteID, includeFallback)
		if err != nil {
			writePageError(rw, err)
			return
		}
	}

	rawJSON, err := json.Marshal(graph)
	if err != nil {
		rawJSON = []byte("{}")
	}

	w.render(rw, pageTopology, topologyPageData{
		basePageData:    w.baseData(r, "Topology Map", "/topology", w.safeActiveJobCount(r.Context())),
		Graph:           graph,
		GraphJSON:       template.JS(rawJSON),
		Sites:           w.safeListSites(r.Context()),
		SelectedSite:    siteID,
		IncludeFallback: includeFallback,
	})
}

func (w *webUI) createAPITokenHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if w.apiTokens == nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusServiceUnavailable, "API token service unavailable.")
			return
		}
		redirectWithFlash(rw, r, "/settings?tab=security", "", "API token service unavailable.")
		return
	}

	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	scope := strings.TrimSpace(r.FormValue("scope"))
	var scopes []string
	switch scope {
	case "admin":
		scopes = []string{apiScopeAdmin}
	case "metrics":
		scopes = []string{apiScopeMetrics}
	default:
		scopes = []string{apiScopeRead, apiScopeMetrics}
	}
	expiresDays, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("expires_days")))

	createdBy := adminUsernameFromContext(r.Context())
	rawToken, record, err := w.apiTokens.Generate(r.Context(), name, scopes, expiresDays, createdBy)
	if err != nil {
		if wantsJSON(r) {
			writeJSONError(rw, http.StatusBadRequest, err.Error())
			return
		}
		redirectWithFlash(rw, r, "/settings?tab=security", "", fmt.Sprintf("Could not create token: %v", err))
		return
	}

	if wantsJSON(r) {
		writeJSON(rw, http.StatusCreated, map[string]any{
			"ok":     true,
			"token":  rawToken,
			"record": record,
		})
		return
	}

	redirectWithFlash(rw, r, "/settings?tab=security", fmt.Sprintf("API token %q created (prefix %s). Use JSON mode to copy secret.", record.Name, record.TokenPrefix), "")
}

func (w *webUI) revokeAPITokenHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if w.apiTokens == nil {
		redirectWithFlash(rw, r, "/settings?tab=security", "", "API token service unavailable.")
		return
	}
	if err := w.apiTokens.Revoke(r.Context(), r.FormValue("id")); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=security", "", fmt.Sprintf("Failed to revoke token: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=security", "API token revoked.", "")
}

func (w *webUI) deleteAPITokenHandler(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_ = r.ParseForm()
	if w.apiTokens == nil {
		redirectWithFlash(rw, r, "/settings?tab=security", "", "API token service unavailable.")
		return
	}
	if err := w.apiTokens.Delete(r.Context(), r.FormValue("id")); err != nil {
		redirectWithFlash(rw, r, "/settings?tab=security", "", fmt.Sprintf("Failed to delete token: %v", err))
		return
	}
	redirectWithFlash(rw, r, "/settings?tab=security", "API token deleted.", "")
}

func (w *webUI) downloadBackupHandler(rw http.ResponseWriter, r *http.Request) {
	if w.backup == nil {
		redirectWithFlash(rw, r, "/settings?tab=security", "", "Backup service unavailable.")
		return
	}
	w.backup.WriteBackupResponse(rw, r)
}
