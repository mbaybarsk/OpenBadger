package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type assetStore interface {
	ListAssets(ctx context.Context, params sqlite.ListAssetsParams) ([]sqlite.AssetListItem, error)
	GetAssetDetail(ctx context.Context, assetID string) (sqlite.AssetDetail, error)
}

type assetService struct {
	store assetStore
}

func newAssetService(store assetStore) *assetService {
	return &assetService{store: store}
}

func (s *assetService) List(ctx context.Context, siteID string, limit int) ([]sqlite.AssetListItem, error) {
	return s.ListWithOptions(ctx, sqlite.ListAssetsParams{SiteID: strings.TrimSpace(siteID), Limit: limit})
}

func (s *assetService) ListWithOptions(ctx context.Context, params sqlite.ListAssetsParams) ([]sqlite.AssetListItem, error) {
	if s == nil || s.store == nil {
		return nil, errServiceUnavailable("asset")
	}

	params.SiteID = strings.TrimSpace(params.SiteID)
	return s.store.ListAssets(ctx, params)
}

type assetGovernanceStore interface {
	UpdateAssetMetadata(ctx context.Context, params sqlite.UpdateAssetMetadataParams) (sqlite.Asset, error)
	UpdateAssetTag(ctx context.Context, assetID string, tag string, mode string) (sqlite.Asset, error)
	DeleteTagGlobally(ctx context.Context, tag string) (int, error)
	BulkUpdateAssets(ctx context.Context, params sqlite.BulkUpdateAssetsParams) (int, error)
	ArchiveAsset(ctx context.Context, assetID string) error
	UnarchiveAsset(ctx context.Context, assetID string) error
	DeleteAsset(ctx context.Context, assetID string) error
	MergeAssets(ctx context.Context, targetAssetID string, sourceAssetID string) (sqlite.Asset, error)
}

func (s *assetService) UpdateTag(ctx context.Context, assetID, tag, mode string) (sqlite.Asset, error) {
	if s == nil || s.store == nil {
		return sqlite.Asset{}, errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return sqlite.Asset{}, errServiceUnavailable("asset governance")
	}
	return gov.UpdateAssetTag(ctx, assetID, tag, mode)
}

func (s *assetService) DeleteTagGlobally(ctx context.Context, tag string) (int, error) {
	if s == nil || s.store == nil {
		return 0, errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return 0, errServiceUnavailable("asset governance")
	}
	return gov.DeleteTagGlobally(ctx, tag)
}

func (s *assetService) UpdateMetadata(ctx context.Context, params sqlite.UpdateAssetMetadataParams) (sqlite.Asset, error) {
	if s == nil || s.store == nil {
		return sqlite.Asset{}, errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return sqlite.Asset{}, errServiceUnavailable("asset governance")
	}
	return gov.UpdateAssetMetadata(ctx, params)
}

func (s *assetService) BulkUpdate(ctx context.Context, params sqlite.BulkUpdateAssetsParams) (int, error) {
	if s == nil || s.store == nil {
		return 0, errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return 0, errServiceUnavailable("asset governance")
	}
	return gov.BulkUpdateAssets(ctx, params)
}

func (s *assetService) Archive(ctx context.Context, assetID string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return errServiceUnavailable("asset governance")
	}
	return gov.ArchiveAsset(ctx, assetID)
}

func (s *assetService) Unarchive(ctx context.Context, assetID string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return errServiceUnavailable("asset governance")
	}
	return gov.UnarchiveAsset(ctx, assetID)
}

func (s *assetService) Delete(ctx context.Context, assetID string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return errServiceUnavailable("asset governance")
	}
	return gov.DeleteAsset(ctx, assetID)
}

func (s *assetService) Merge(ctx context.Context, targetAssetID, sourceAssetID string) (sqlite.Asset, error) {
	if s == nil || s.store == nil {
		return sqlite.Asset{}, errServiceUnavailable("asset")
	}
	gov, ok := s.store.(assetGovernanceStore)
	if !ok {
		return sqlite.Asset{}, errServiceUnavailable("asset governance")
	}
	return gov.MergeAssets(ctx, targetAssetID, sourceAssetID)
}

func (s *assetService) Detail(ctx context.Context, assetID string) (sqlite.AssetDetail, error) {
	if s == nil || s.store == nil {
		return sqlite.AssetDetail{}, errServiceUnavailable("asset")
	}

	return s.store.GetAssetDetail(ctx, assetID)
}

type assetVendorUpdater interface {
	UpdateAssetVendor(ctx context.Context, assetID string, vendor string) error
}

func (s *assetService) UpdateVendor(ctx context.Context, assetID string, vendor string) error {
	if s == nil || s.store == nil {
		return errServiceUnavailable("asset")
	}
	updater, ok := s.store.(assetVendorUpdater)
	if !ok {
		return nil
	}
	return updater.UpdateAssetVendor(ctx, assetID, vendor)
}

func (s *assetService) ExportCSV(ctx context.Context, siteID string, limit int) ([]byte, error) {
	assets, err := s.List(ctx, siteID, limit)
	if err != nil {
		return nil, err
	}

	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)

	rows := [][]string{{
		"asset_id",
		"site_id",
		"provisional",
		"lifecycle_status",
		"criticality",
		"owner",
		"department",
		"location",
		"tags",
		"notes",
		"device_type",
		"vendor",
		"model",
		"os_name",
		"os_version",
		"domain",
		"architecture",
		"form_factor",
		"is_virtual",
		"hypervisor",
		"cpu_model",
		"cpu_cores",
		"cpu_threads",
		"ram_total_gb",
		"ram_slots_used",
		"ram_slots_total",
		"disk_total_gb",
		"disk_used_pct",
		"bios_version",
		"bios_release_date",
		"encryption_status",
		"tpm_version",
		"secure_boot",
		"boot_mode",
		"last_boot_at",
		"last_logged_on_user",
		"hostnames",
		"fqdn",
		"serial_number",
		"system_uuid",
		"bios_uuid",
		"snmp_engine_id",
		"ssh_host_key_fingerprints",
		"ad_object_guid",
		"mac_addresses",
		"ip_addresses",
		"first_seen",
		"last_seen",
	}}

	for _, asset := range assets {
		lastBoot := ""
		if asset.Asset.LastBootAt != nil && !asset.Asset.LastBootAt.IsZero() {
			lastBoot = asset.Asset.LastBootAt.UTC().Format(timeFormatRFC3339)
		}
		ramStr := ""
		if asset.Asset.RAMTotalGB > 0 {
			ramStr = strconv.FormatFloat(asset.Asset.RAMTotalGB, 'f', 1, 64)
		}
		diskStr := ""
		if asset.Asset.DiskTotalGB > 0 {
			diskStr = strconv.FormatFloat(asset.Asset.DiskTotalGB, 'f', 1, 64)
		}
		diskUsedStr := ""
		if asset.Asset.DiskUsedPct > 0 {
			diskUsedStr = strconv.FormatFloat(asset.Asset.DiskUsedPct, 'f', 1, 64)
		}
		intStr := func(v int) string {
			if v <= 0 {
				return ""
			}
			return strconv.Itoa(v)
		}
		rows = append(rows, []string{
			asset.Asset.ID,
			asset.Asset.SiteID,
			strconv.FormatBool(asset.Asset.Provisional),
			asset.Asset.LifecycleStatus,
			asset.Asset.Criticality,
			asset.Asset.Owner,
			asset.Asset.Department,
			asset.Asset.Location,
			strings.Join(asset.Asset.Tags, ";"),
			asset.Asset.Notes,
			asset.Asset.DeviceType,
			asset.Asset.Vendor,
			asset.Asset.Model,
			asset.Asset.OSName,
			asset.Asset.OSVersion,
			asset.Asset.Domain,
			asset.Asset.Architecture,
			asset.Asset.FormFactor,
			strconv.FormatBool(asset.Asset.IsVirtual),
			asset.Asset.Hypervisor,
			asset.Asset.CPUModel,
			intStr(asset.Asset.CPUCores),
			intStr(asset.Asset.CPUThreads),
			ramStr,
			intStr(asset.Asset.RAMSlotsUsed),
			intStr(asset.Asset.RAMSlotsTotal),
			diskStr,
			diskUsedStr,
			asset.Asset.BIOSVersion,
			asset.Asset.BIOSReleaseDate,
			asset.Asset.EncryptionStatus,
			asset.Asset.TPMVersion,
			asset.Asset.SecureBoot,
			asset.Asset.BootMode,
			lastBoot,
			asset.Asset.LastLoggedOnUser,
			strings.Join(asset.Hostnames, ";"),
			asset.FQDN,
			asset.SerialNumber,
			asset.SystemUUID,
			asset.BIOSUUID,
			asset.SNMPEngineID,
			strings.Join(asset.SSHHostKeyFingerprints, ";"),
			asset.ADObjectGUID,
			strings.Join(asset.MACAddresses, ";"),
			strings.Join(asset.IPAddresses, ";"),
			asset.Asset.FirstSeen.UTC().Format(timeFormatRFC3339),
			asset.Asset.LastSeen.UTC().Format(timeFormatRFC3339),
		})
	}

	if err := writer.WriteAll(rows); err != nil {
		return nil, fmt.Errorf("write assets csv: %w", err)
	}

	return buffer.Bytes(), nil
}

const timeFormatRFC3339 = "2006-01-02T15:04:05Z07:00"

func assetsHandler(service *assetService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		limit, err := assetLimit(r, 100)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		offset, err := assetOffset(r)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		assets, err := service.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
			SiteID: r.URL.Query().Get("site_id"),
			Limit:  limit,
			Offset: offset,
		})
		if err != nil {
			writeAssetError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
	}
}

func assetDetailHandler(service *assetService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		assetID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/assets/"))
		if assetID == "" || strings.Contains(assetID, "/") {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}

		detail, err := service.Detail(r.Context(), assetID)
		if err != nil {
			writeAssetError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, detail)
	}
}

func assetsCSVHandler(service *assetService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		limit, err := assetLimit(r, 5000)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		body, err := service.ExportCSV(r.Context(), r.URL.Query().Get("site_id"), limit)
		if err != nil {
			writeAssetError(w, err)
			return
		}

		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

func writeAssetError(w http.ResponseWriter, err error) {
	var unavailable serviceUnavailableError
	switch {
	case errors.As(err, &unavailable):
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, sqlite.ErrAssetNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case isValidationError(err):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
	}
}

func assetLimit(r *http.Request, defaultLimit int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return defaultLimit, nil
	}

	limit, err := strconv.Atoi(raw)
	if err != nil || limit <= 0 {
		return 0, fmt.Errorf("limit is invalid")
	}

	if limit > 5000 {
		limit = 5000
	}

	return limit, nil
}

func assetOffset(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("offset"))
	if raw == "" {
		return 0, nil
	}

	offset, err := strconv.Atoi(raw)
	if err != nil || offset < 0 {
		return 0, fmt.Errorf("offset is invalid")
	}

	return offset, nil
}
