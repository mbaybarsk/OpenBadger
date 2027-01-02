package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/correlation"
)

const assetSelectColumns = `asset_id, site_id, provisional,
	vendor, model, os_name, os_version, device_type, kernel_version, architecture, domain, sys_descr,
	form_factor, is_virtual, hypervisor, cpu_model, cpu_sockets, cpu_cores, cpu_threads,
	ram_total_gb, ram_slots_used, ram_slots_total, disk_total_gb, disk_used_pct,
	bios_version, bios_release_date, encryption_status, tpm_version, secure_boot, boot_mode,
	last_boot_at, last_logged_on_user, hardware_details,
	lifecycle_status, criticality, owner, department, location, tags, notes, archived_at,
	first_seen, last_seen, created_at, updated_at`

var ErrAssetNotFound = errors.New("asset not found")

type Asset = correlation.Asset
type AssetIdentifier = correlation.IdentifierRecord
type AssetAddress = correlation.AddressRecord
type Sighting = correlation.Sighting

type AssetListItem struct {
	Asset                  Asset    `json:"asset"`
	Hostnames              []string `json:"hostnames,omitempty"`
	FQDN                   string   `json:"fqdn,omitempty"`
	SerialNumber           string   `json:"serial_number,omitempty"`
	SystemUUID             string   `json:"system_uuid,omitempty"`
	BIOSUUID               string   `json:"bios_uuid,omitempty"`
	SNMPEngineID           string   `json:"snmp_engine_id,omitempty"`
	SSHHostKeyFingerprints []string `json:"ssh_host_key_fingerprints,omitempty"`
	ADObjectGUID           string   `json:"ad_object_guid,omitempty"`
	MACAddresses           []string `json:"mac_addresses,omitempty"`
	IPAddresses            []string `json:"ip_addresses,omitempty"`
}

type AssetDetail struct {
	Asset       Asset             `json:"asset"`
	Identifiers []AssetIdentifier `json:"identifiers"`
	Addresses   []AssetAddress    `json:"addresses"`
	Sightings   []Sighting        `json:"sightings"`
	Events      []AssetEvent      `json:"events"`
}

type ListAssetsParams struct {
	SiteID          string
	IncludeArchived bool
	Limit           int
	Offset          int
}

type UpdateAssetMetadataParams struct {
	AssetID         string
	LifecycleStatus string
	Criticality     string
	Owner           string
	Department      string
	Location        string
	Tags            []string
	Notes           string
}

type BulkUpdateAssetsParams struct {
	AssetIDs        []string
	LifecycleStatus string
	Criticality     string
	AddTag          string
	Archive         bool
}

func (r *Repository) FindAssetsByIdentifiers(ctx context.Context, siteID string, identifiers []correlation.Identifier) ([]correlation.AssetSnapshot, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	identifiers = dedupeCorrelationIdentifiers(identifiers)
	if len(identifiers) == 0 {
		return nil, nil
	}

	var query strings.Builder
	args := []any{normalizeSiteID(siteID)}
	query.WriteString(`
		SELECT DISTINCT a.asset_id
		FROM assets a
		JOIN asset_identifiers ai ON ai.asset_id = a.asset_id
		WHERE a.site_id = ? AND (
	`)

	for i, identifier := range identifiers {
		if i > 0 {
			query.WriteString(" OR ")
		}

		args = append(args, identifier.Kind, identifier.Value)
		query.WriteString("(ai.kind = ? AND ai.value = ?)")
	}

	query.WriteString(`
		)
		ORDER BY a.asset_id
	`)

	ids, err := queryAssetIDs(ctx, r.db, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query asset identifiers: %w", err)
	}

	return r.loadAssetSnapshots(ctx, ids)
}

func (r *Repository) FindAssetsByAddresses(ctx context.Context, siteID string, addresses []correlation.Address) ([]correlation.AssetSnapshot, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	addresses = dedupeCorrelationAddresses(addresses)
	if len(addresses) == 0 {
		return nil, nil
	}

	var query strings.Builder
	args := []any{normalizeSiteID(siteID)}
	query.WriteString(`
		SELECT DISTINCT a.asset_id
		FROM assets a
		JOIN asset_addresses aa ON aa.asset_id = a.asset_id
		WHERE a.site_id = ? AND (
	`)

	for i, address := range addresses {
		if i > 0 {
			query.WriteString(" OR ")
		}

		args = append(args, address.Type, address.Value)
		query.WriteString("(aa.address_type = ? AND aa.value = ?)")
	}

	query.WriteString(`
		)
		ORDER BY a.asset_id
	`)

	ids, err := queryAssetIDs(ctx, r.db, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("query asset addresses: %w", err)
	}

	return r.loadAssetSnapshots(ctx, ids)
}

func (r *Repository) CreateAsset(ctx context.Context, params correlation.CreateAssetParams) (correlation.Asset, error) {
	if r == nil || r.db == nil {
		return correlation.Asset{}, fmt.Errorf("repository database is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	firstSeen, lastSeen, err := normalizeSeenWindow(params.FirstSeen, params.LastSeen)
	if err != nil {
		return correlation.Asset{}, err
	}

	now := time.Now().UTC()
	nowStr := formatTime(now)
	hwJSON := correlation.MarshalHardwareDetails(params.Facts.HardwareDetails)
	asset := correlation.Asset{
		ID:               uuid.NewString(),
		SiteID:           siteID,
		Provisional:      params.Provisional,
		Vendor:           strings.TrimSpace(params.Facts.Vendor),
		Model:            strings.TrimSpace(params.Facts.Model),
		OSName:           strings.TrimSpace(params.Facts.OSName),
		OSVersion:        strings.TrimSpace(params.Facts.OSVersion),
		DeviceType:       strings.TrimSpace(params.Facts.DeviceType),
		KernelVersion:    strings.TrimSpace(params.Facts.KernelVersion),
		Architecture:     strings.TrimSpace(params.Facts.Architecture),
		Domain:           strings.TrimSpace(params.Facts.Domain),
		SysDescr:         strings.TrimSpace(params.Facts.SysDescr),
		FormFactor:       strings.TrimSpace(params.Facts.FormFactor),
		IsVirtual:        params.Facts.IsVirtual,
		Hypervisor:       strings.TrimSpace(params.Facts.Hypervisor),
		CPUModel:         strings.TrimSpace(params.Facts.CPUModel),
		CPUSockets:       params.Facts.CPUSockets,
		CPUCores:         params.Facts.CPUCores,
		CPUThreads:       params.Facts.CPUThreads,
		RAMTotalGB:       params.Facts.RAMTotalGB,
		RAMSlotsUsed:     params.Facts.RAMSlotsUsed,
		RAMSlotsTotal:    params.Facts.RAMSlotsTotal,
		DiskTotalGB:      params.Facts.DiskTotalGB,
		DiskUsedPct:      params.Facts.DiskUsedPct,
		BIOSVersion:      strings.TrimSpace(params.Facts.BIOSVersion),
		BIOSReleaseDate:  strings.TrimSpace(params.Facts.BIOSReleaseDate),
		EncryptionStatus: strings.TrimSpace(params.Facts.EncryptionStatus),
		TPMVersion:       strings.TrimSpace(params.Facts.TPMVersion),
		SecureBoot:       strings.TrimSpace(params.Facts.SecureBoot),
		BootMode:         strings.TrimSpace(params.Facts.BootMode),
		LastBootAt:       normalizeOptionalTime(params.Facts.LastBootAt),
		LastLoggedOnUser: strings.TrimSpace(params.Facts.LastLoggedOnUser),
		HardwareDetails:  params.Facts.HardwareDetails,
		LifecycleStatus:  correlation.LifecycleStatusUnreviewed,
		Criticality:      correlation.CriticalityMedium,
		FirstSeen:        firstSeen,
		LastSeen:         lastSeen,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO assets (
			asset_id, site_id, provisional,
			vendor, model, os_name, os_version, device_type, kernel_version, architecture, domain, sys_descr,
			form_factor, is_virtual, hypervisor, cpu_model, cpu_sockets, cpu_cores, cpu_threads,
			ram_total_gb, ram_slots_used, ram_slots_total, disk_total_gb, disk_used_pct,
			bios_version, bios_release_date, encryption_status, tpm_version, secure_boot, boot_mode,
			last_boot_at, last_logged_on_user, hardware_details,
			lifecycle_status, criticality, owner, department, location, tags, notes,
			first_seen, last_seen, created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '[]', '', ?, ?, ?, ?)
	`,
		asset.ID, asset.SiteID, boolToInt(asset.Provisional),
		asset.Vendor, asset.Model, asset.OSName, asset.OSVersion, asset.DeviceType, asset.KernelVersion, asset.Architecture, asset.Domain, asset.SysDescr,
		asset.FormFactor, boolToInt(asset.IsVirtual), asset.Hypervisor, asset.CPUModel, asset.CPUSockets, asset.CPUCores, asset.CPUThreads,
		asset.RAMTotalGB, asset.RAMSlotsUsed, asset.RAMSlotsTotal, asset.DiskTotalGB, asset.DiskUsedPct,
		asset.BIOSVersion, asset.BIOSReleaseDate, asset.EncryptionStatus, asset.TPMVersion, asset.SecureBoot, asset.BootMode,
		formatOptionalTime(asset.LastBootAt), asset.LastLoggedOnUser, hwJSON,
		asset.LifecycleStatus, asset.Criticality,
		formatTime(asset.FirstSeen), formatTime(asset.LastSeen), nowStr, nowStr,
	); err != nil {
		return correlation.Asset{}, fmt.Errorf("insert asset: %w", err)
	}

	return asset, nil
}

func (r *Repository) UpdateAsset(ctx context.Context, params correlation.UpdateAssetParams) (correlation.Asset, error) {
	if r == nil || r.db == nil {
		return correlation.Asset{}, fmt.Errorf("repository database is required")
	}

	assetID := strings.TrimSpace(params.AssetID)
	if assetID == "" {
		return correlation.Asset{}, fmt.Errorf("asset id is required")
	}

	firstSeen, lastSeen, err := normalizeSeenWindow(params.FirstSeen, params.LastSeen)
	if err != nil {
		return correlation.Asset{}, err
	}

	nowStr := formatTime(time.Now().UTC())
	vendor := strings.TrimSpace(params.Facts.Vendor)
	model := strings.TrimSpace(params.Facts.Model)
	osName := strings.TrimSpace(params.Facts.OSName)
	osVersion := strings.TrimSpace(params.Facts.OSVersion)
	deviceType := strings.TrimSpace(params.Facts.DeviceType)
	kernelVersion := strings.TrimSpace(params.Facts.KernelVersion)
	architecture := strings.TrimSpace(params.Facts.Architecture)
	domain := strings.TrimSpace(params.Facts.Domain)
	sysDescr := strings.TrimSpace(params.Facts.SysDescr)
	formFactor := strings.TrimSpace(params.Facts.FormFactor)
	isVirtualInt := boolToInt(params.Facts.IsVirtual)
	hypervisor := strings.TrimSpace(params.Facts.Hypervisor)
	cpuModel := strings.TrimSpace(params.Facts.CPUModel)
	biosVersion := strings.TrimSpace(params.Facts.BIOSVersion)
	biosReleaseDate := strings.TrimSpace(params.Facts.BIOSReleaseDate)
	encryptionStatus := strings.TrimSpace(params.Facts.EncryptionStatus)
	tpmVersion := strings.TrimSpace(params.Facts.TPMVersion)
	secureBoot := strings.TrimSpace(params.Facts.SecureBoot)
	bootMode := strings.TrimSpace(params.Facts.BootMode)
	lastBootAt := formatOptionalTime(normalizeOptionalTime(params.Facts.LastBootAt))
	lastLoggedOnUser := strings.TrimSpace(params.Facts.LastLoggedOnUser)

	hwDetailsJSON := ""
	if !params.Facts.HardwareDetails.IsEmpty() {
		merged := params.Facts.HardwareDetails
		if existing, err := r.getAsset(ctx, assetID); err == nil {
			merged = correlation.MergeHardwareDetails(params.Facts.HardwareDetails, existing.HardwareDetails)
		}
		hwDetailsJSON = correlation.MarshalHardwareDetails(merged)
	}

	asset, err := scanAsset(r.db.QueryRowContext(ctx, `
		UPDATE assets
		SET provisional = ?,
			vendor = CASE WHEN ? != '' THEN ? ELSE vendor END,
			model = CASE WHEN ? != '' THEN ? ELSE model END,
			os_name = CASE WHEN ? != '' THEN ? ELSE os_name END,
			os_version = CASE WHEN ? != '' THEN ? ELSE os_version END,
			device_type = CASE WHEN ? != '' THEN ? ELSE device_type END,
			kernel_version = CASE WHEN ? != '' THEN ? ELSE kernel_version END,
			architecture = CASE WHEN ? != '' THEN ? ELSE architecture END,
			domain = CASE WHEN ? != '' THEN ? ELSE domain END,
			sys_descr = CASE WHEN ? != '' THEN ? ELSE sys_descr END,
			form_factor = CASE WHEN ? != '' THEN ? ELSE form_factor END,
			is_virtual = CASE WHEN ? != 0 THEN 1 ELSE is_virtual END,
			hypervisor = CASE WHEN ? != '' THEN ? ELSE hypervisor END,
			cpu_model = CASE WHEN ? != '' THEN ? ELSE cpu_model END,
			cpu_sockets = CASE WHEN ? > 0 THEN ? ELSE cpu_sockets END,
			cpu_cores = CASE WHEN ? > 0 THEN ? ELSE cpu_cores END,
			cpu_threads = CASE WHEN ? > 0 THEN ? ELSE cpu_threads END,
			ram_total_gb = CASE WHEN ? > 0 THEN ? ELSE ram_total_gb END,
			ram_slots_used = CASE WHEN ? > 0 THEN ? ELSE ram_slots_used END,
			ram_slots_total = CASE WHEN ? > 0 THEN ? ELSE ram_slots_total END,
			disk_total_gb = CASE WHEN ? > 0 THEN ? ELSE disk_total_gb END,
			disk_used_pct = CASE WHEN ? > 0 THEN ? ELSE disk_used_pct END,
			bios_version = CASE WHEN ? != '' THEN ? ELSE bios_version END,
			bios_release_date = CASE WHEN ? != '' THEN ? ELSE bios_release_date END,
			encryption_status = CASE WHEN ? != '' THEN ? ELSE encryption_status END,
			tpm_version = CASE WHEN ? != '' THEN ? ELSE tpm_version END,
			secure_boot = CASE WHEN ? != '' THEN ? ELSE secure_boot END,
			boot_mode = CASE WHEN ? != '' THEN ? ELSE boot_mode END,
			last_boot_at = COALESCE(?, last_boot_at),
			last_logged_on_user = CASE WHEN ? != '' THEN ? ELSE last_logged_on_user END,
			hardware_details = CASE WHEN ? != '' THEN ? ELSE hardware_details END,
			first_seen = MIN(first_seen, ?),
			last_seen = MAX(last_seen, ?),
			updated_at = ?
		WHERE asset_id = ?
		RETURNING `+assetSelectColumns+`
	`,
		boolToInt(params.Provisional),
		vendor, vendor,
		model, model,
		osName, osName,
		osVersion, osVersion,
		deviceType, deviceType,
		kernelVersion, kernelVersion,
		architecture, architecture,
		domain, domain,
		sysDescr, sysDescr,
		formFactor, formFactor,
		isVirtualInt,
		hypervisor, hypervisor,
		cpuModel, cpuModel,
		params.Facts.CPUSockets, params.Facts.CPUSockets,
		params.Facts.CPUCores, params.Facts.CPUCores,
		params.Facts.CPUThreads, params.Facts.CPUThreads,
		params.Facts.RAMTotalGB, params.Facts.RAMTotalGB,
		params.Facts.RAMSlotsUsed, params.Facts.RAMSlotsUsed,
		params.Facts.RAMSlotsTotal, params.Facts.RAMSlotsTotal,
		params.Facts.DiskTotalGB, params.Facts.DiskTotalGB,
		params.Facts.DiskUsedPct, params.Facts.DiskUsedPct,
		biosVersion, biosVersion,
		biosReleaseDate, biosReleaseDate,
		encryptionStatus, encryptionStatus,
		tpmVersion, tpmVersion,
		secureBoot, secureBoot,
		bootMode, bootMode,
		lastBootAt,
		lastLoggedOnUser, lastLoggedOnUser,
		hwDetailsJSON, hwDetailsJSON,
		formatTime(firstSeen), formatTime(lastSeen), nowStr, assetID,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return correlation.Asset{}, ErrAssetNotFound
		}

		return correlation.Asset{}, fmt.Errorf("update asset: %w", err)
	}

	return asset, nil
}

func (r *Repository) UpdateAssetVendor(ctx context.Context, assetID string, vendor string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	assetID = strings.TrimSpace(assetID)
	vendor = strings.TrimSpace(vendor)
	if assetID == "" || vendor == "" {
		return nil
	}

	nowStr := formatTime(time.Now().UTC())
	if _, err := r.db.ExecContext(ctx, `
		UPDATE assets
		SET vendor = ?, updated_at = ?
		WHERE asset_id = ?
	`, vendor, nowStr, assetID); err != nil {
		return fmt.Errorf("update asset vendor: %w", err)
	}

	return nil
}

func (r *Repository) UpsertAssetIdentifiers(ctx context.Context, params correlation.UpsertAssetIdentifiersParams) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	assetID := strings.TrimSpace(params.AssetID)
	if assetID == "" {
		return fmt.Errorf("asset identifier asset id is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	firstSeen, lastSeen, err := normalizeSeenWindow(params.FirstSeen, params.LastSeen)
	if err != nil {
		return err
	}

	nowStr := formatTime(time.Now().UTC())
	firstSeenStr := formatTime(firstSeen)
	lastSeenStr := formatTime(lastSeen)
	var obsID any
	if trimmed := strings.TrimSpace(params.ObservationID); trimmed != "" {
		obsID = trimmed
	}

	for _, identifier := range dedupeCorrelationIdentifiers(params.Identifiers) {
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO asset_identifiers (asset_id, site_id, kind, value, first_seen, last_seen, last_observation_id, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, kind, value)
			DO UPDATE SET
				first_seen = MIN(asset_identifiers.first_seen, excluded.first_seen),
				last_seen = MAX(asset_identifiers.last_seen, excluded.last_seen),
				last_observation_id = excluded.last_observation_id,
				updated_at = excluded.updated_at
		`, assetID, siteID, identifier.Kind, identifier.Value, firstSeenStr, lastSeenStr, obsID, nowStr, nowStr); err != nil {
			return fmt.Errorf("upsert asset identifier: %w", err)
		}
	}

	return nil
}

func (r *Repository) UpsertAssetAddresses(ctx context.Context, params correlation.UpsertAssetAddressesParams) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	assetID := strings.TrimSpace(params.AssetID)
	if assetID == "" {
		return fmt.Errorf("asset address asset id is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	firstSeen, lastSeen, err := normalizeSeenWindow(params.FirstSeen, params.LastSeen)
	if err != nil {
		return err
	}

	nowStr := formatTime(time.Now().UTC())
	firstSeenStr := formatTime(firstSeen)
	lastSeenStr := formatTime(lastSeen)
	var obsID any
	if trimmed := strings.TrimSpace(params.ObservationID); trimmed != "" {
		obsID = trimmed
	}

	for _, address := range dedupeCorrelationAddresses(params.Addresses) {
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO asset_addresses (asset_id, site_id, address_type, value, first_seen, last_seen, last_observation_id, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, address_type, value)
			DO UPDATE SET
				first_seen = MIN(asset_addresses.first_seen, excluded.first_seen),
				last_seen = MAX(asset_addresses.last_seen, excluded.last_seen),
				last_observation_id = excluded.last_observation_id,
				updated_at = excluded.updated_at
		`, assetID, siteID, address.Type, address.Value, firstSeenStr, lastSeenStr, obsID, nowStr, nowStr); err != nil {
			return fmt.Errorf("upsert asset address: %w", err)
		}
	}

	return nil
}

func (r *Repository) CreateSighting(ctx context.Context, params correlation.CreateSightingParams) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}

	assetID := strings.TrimSpace(params.AssetID)
	if assetID == "" {
		return fmt.Errorf("sighting asset id is required")
	}

	siteID := normalizeSiteID(params.SiteID)

	observationID := strings.TrimSpace(params.ObservationID)
	if observationID == "" {
		return fmt.Errorf("sighting observation id is required")
	}

	if params.ObservedAt.IsZero() {
		return fmt.Errorf("sighting observed_at is required")
	}

	nowStr := formatTime(time.Now().UTC())
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO sightings (
			sighting_id,
			asset_id,
			site_id,
			observation_id,
			job_id,
			observation_type,
			observation_scope,
			observed_at,
			first_seen,
			last_seen,
			confidence,
			source_protocol,
			created_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, uuid.NewString(), assetID, siteID, observationID, trimOptionalStringPointer(params.JobID), strings.TrimSpace(params.ObservationType), strings.TrimSpace(params.ObservationScope), formatTime(params.ObservedAt.UTC()), formatOptionalTime(normalizeOptionalTime(params.FirstSeen)), formatOptionalTime(normalizeOptionalTime(params.LastSeen)), params.Confidence, strings.TrimSpace(params.SourceProtocol), nowStr); err != nil {
		return fmt.Errorf("insert sighting: %w", err)
	}

	return nil
}

func (r *Repository) ListAssets(ctx context.Context, params ListAssetsParams) ([]AssetListItem, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}

	var query strings.Builder
	args := make([]any, 0, 3)
	query.WriteString("SELECT " + assetSelectColumns + "\nFROM assets\nWHERE 1=1\n")

	if siteID := strings.TrimSpace(params.SiteID); siteID != "" {
		args = append(args, siteID)
		query.WriteString("AND site_id = ?\n")
	}
	if !params.IncludeArchived {
		query.WriteString("AND archived_at IS NULL\n")
	}

	args = append(args, normalizeAssetLimit(params.Limit))
	query.WriteString("ORDER BY last_seen DESC, created_at DESC\nLIMIT ?")
	if params.Offset > 0 {
		args = append(args, params.Offset)
		query.WriteString("\nOFFSET ?")
	}

	rows, err := r.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list assets: %w", err)
	}
	defer rows.Close()

	assets := make([]Asset, 0)
	for rows.Next() {
		asset, err := scanAsset(rows)
		if err != nil {
			return nil, fmt.Errorf("scan asset: %w", err)
		}
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate assets: %w", err)
	}

	items := make([]AssetListItem, 0, len(assets))
	for _, asset := range assets {
		item := AssetListItem{Asset: asset}

		identifiers, err := r.listAssetIdentifiers(ctx, asset.ID)
		if err != nil {
			return nil, err
		}
		for _, id := range identifiers {
			switch id.Kind {
			case correlation.IdentifierKindHostname:
				item.Hostnames = append(item.Hostnames, id.Value)
			case correlation.IdentifierKindFQDN:
				if item.FQDN == "" {
					item.FQDN = id.Value
				}
			case correlation.IdentifierKindSerialNumber:
				if item.SerialNumber == "" {
					item.SerialNumber = id.Value
				}
			case correlation.IdentifierKindSystemUUID:
				if item.SystemUUID == "" {
					item.SystemUUID = id.Value
				}
			case correlation.IdentifierKindBIOSUUID:
				if item.BIOSUUID == "" {
					item.BIOSUUID = id.Value
				}
			case correlation.IdentifierKindSNMPEngineID:
				if item.SNMPEngineID == "" {
					item.SNMPEngineID = id.Value
				}
			case correlation.IdentifierKindSSHHostKeyFingerprint:
				item.SSHHostKeyFingerprints = append(item.SSHHostKeyFingerprints, id.Value)
			case correlation.IdentifierKindADObjectGUID:
				if item.ADObjectGUID == "" {
					item.ADObjectGUID = id.Value
				}
			}
		}

		addresses, err := r.listAssetAddresses(ctx, asset.ID)
		if err != nil {
			return nil, err
		}
		for _, addr := range addresses {
			switch addr.Type {
			case correlation.AddressTypeMAC:
				item.MACAddresses = append(item.MACAddresses, addr.Value)
			case correlation.AddressTypeIP:
				item.IPAddresses = append(item.IPAddresses, addr.Value)
			}
		}

		items = append(items, item)
	}

	return items, nil
}

func (r *Repository) GetAssetDetail(ctx context.Context, assetID string) (AssetDetail, error) {
	if r == nil || r.db == nil {
		return AssetDetail{}, fmt.Errorf("repository database is required")
	}

	asset, err := r.getAsset(ctx, assetID)
	if err != nil {
		return AssetDetail{}, err
	}

	identifiers, err := r.listAssetIdentifiers(ctx, asset.ID)
	if err != nil {
		return AssetDetail{}, err
	}

	addresses, err := r.listAssetAddresses(ctx, asset.ID)
	if err != nil {
		return AssetDetail{}, err
	}

	sightings, err := r.listAssetSightings(ctx, asset.ID)
	if err != nil {
		return AssetDetail{}, err
	}

	events, err := r.ListAssetEvents(ctx, ListAssetEventsParams{AssetID: asset.ID, Limit: 50})
	if err != nil {
		return AssetDetail{}, err
	}

	return AssetDetail{
		Asset:       asset,
		Identifiers: identifiers,
		Addresses:   addresses,
		Sightings:   sightings,
		Events:      events,
	}, nil
}

func (r *Repository) UpdateAssetMetadata(ctx context.Context, params UpdateAssetMetadataParams) (Asset, error) {
	if r == nil || r.db == nil {
		return Asset{}, fmt.Errorf("repository database is required")
	}

	assetID := strings.TrimSpace(params.AssetID)
	if assetID == "" {
		return Asset{}, fmt.Errorf("asset id is required")
	}

	status := correlation.NormalizeLifecycleStatus(params.LifecycleStatus)
	if status == "" {
		return Asset{}, fmt.Errorf("lifecycle_status is invalid")
	}

	tags := normalizeTags(params.Tags)
	criticality := strings.TrimSpace(params.Criticality)
	if criticality == "" {
		criticality = correlation.CriticalityFromTags(tags)
	} else {
		criticality = correlation.NormalizeCriticality(criticality)
		if criticality == "" {
			return Asset{}, fmt.Errorf("criticality is invalid")
		}
		// Keep tags in sync if critical/high was passed explicitly
		if (criticality == correlation.CriticalityCritical || criticality == correlation.CriticalityHigh) && !containsTagFold(tags, criticality) {
			tags = normalizeTags(append(tags, criticality))
		}
	}

	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Asset{}, fmt.Errorf("marshal tags: %w", err)
	}

	nowStr := formatTime(time.Now().UTC())
	asset, err := scanAsset(r.db.QueryRowContext(ctx, `
		UPDATE assets
		SET lifecycle_status = ?,
			criticality = ?,
			owner = ?,
			department = ?,
			location = ?,
			tags = ?,
			notes = ?,
			updated_at = ?
		WHERE asset_id = ?
		RETURNING `+assetSelectColumns,
		status,
		criticality,
		strings.TrimSpace(params.Owner),
		strings.TrimSpace(params.Department),
		strings.TrimSpace(params.Location),
		string(tagsJSON),
		strings.TrimSpace(params.Notes),
		nowStr,
		assetID,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Asset{}, ErrAssetNotFound
		}
		return Asset{}, fmt.Errorf("update asset metadata: %w", err)
	}

	return asset, nil
}

func (r *Repository) UpdateAssetTag(ctx context.Context, assetID string, tag string, mode string) (Asset, error) {
	if r == nil || r.db == nil {
		return Asset{}, fmt.Errorf("repository database is required")
	}

	assetID = strings.TrimSpace(assetID)
	tag = strings.TrimSpace(tag)
	if assetID == "" {
		return Asset{}, fmt.Errorf("asset id is required")
	}
	if tag == "" {
		return Asset{}, fmt.Errorf("tag is required")
	}

	asset, err := r.getAsset(ctx, assetID)
	if err != nil {
		return Asset{}, err
	}

	tags := append([]string(nil), asset.Tags...)
	has := containsTagFold(tags, tag)

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "add":
		if !has {
			tags = append(tags, tag)
		}
	case "remove":
		if has {
			filtered := make([]string, 0, len(tags))
			for _, t := range tags {
				if !strings.EqualFold(strings.TrimSpace(t), tag) {
					filtered = append(filtered, t)
				}
			}
			tags = filtered
		}
	default: // toggle
		if has {
			filtered := make([]string, 0, len(tags))
			for _, t := range tags {
				if !strings.EqualFold(strings.TrimSpace(t), tag) {
					filtered = append(filtered, t)
				}
			}
			tags = filtered
		} else {
			tags = append(tags, tag)
		}
	}

	tags = normalizeTags(tags)
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Asset{}, fmt.Errorf("marshal tags: %w", err)
	}
	criticality := correlation.CriticalityFromTags(tags)
	nowStr := formatTime(time.Now().UTC())

	updated, err := scanAsset(r.db.QueryRowContext(ctx, `
		UPDATE assets
		SET tags = ?, criticality = ?, updated_at = ?
		WHERE asset_id = ?
		RETURNING `+assetSelectColumns,
		string(tagsJSON), criticality, nowStr, assetID,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Asset{}, ErrAssetNotFound
		}
		return Asset{}, fmt.Errorf("update asset tags: %w", err)
	}
	return updated, nil
}

func (r *Repository) DeleteTagGlobally(ctx context.Context, tag string) (int, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return 0, fmt.Errorf("tag is required")
	}

	rows, err := r.db.QueryContext(ctx, `SELECT asset_id, tags FROM assets WHERE tags != '[]' AND tags != ''`)
	if err != nil {
		return 0, fmt.Errorf("query assets for tag deletion: %w", err)
	}

	type assetTagsRow struct {
		id   string
		tags []string
	}
	var toUpdate []assetTagsRow
	for rows.Next() {
		var id, tagsRaw string
		if err := rows.Scan(&id, &tagsRaw); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan asset tags: %w", err)
		}
		var parsed []string
		if err := json.Unmarshal([]byte(tagsRaw), &parsed); err != nil {
			continue
		}
		if containsTagFold(parsed, tag) {
			filtered := make([]string, 0, len(parsed))
			for _, t := range parsed {
				if !strings.EqualFold(strings.TrimSpace(t), tag) {
					filtered = append(filtered, t)
				}
			}
			toUpdate = append(toUpdate, assetTagsRow{id: id, tags: normalizeTags(filtered)})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate asset tags: %w", err)
	}
	rows.Close()

	nowStr := formatTime(time.Now().UTC())
	updated := 0
	for _, item := range toUpdate {
		tagsJSON, _ := json.Marshal(item.tags)
		crit := correlation.CriticalityFromTags(item.tags)
		if _, err := r.db.ExecContext(ctx, `
			UPDATE assets SET tags = ?, criticality = ?, updated_at = ? WHERE asset_id = ?
		`, string(tagsJSON), crit, nowStr, item.id); err != nil {
			return updated, fmt.Errorf("remove tag from asset %s: %w", item.id, err)
		}
		updated++
	}
	return updated, nil
}

func (r *Repository) BulkUpdateAssets(ctx context.Context, params BulkUpdateAssetsParams) (int, error) {
	if r == nil || r.db == nil {
		return 0, fmt.Errorf("repository database is required")
	}

	ids := dedupeAssetIDs(params.AssetIDs)
	if len(ids) == 0 {
		return 0, nil
	}

	nowStr := formatTime(time.Now().UTC())
	updated := 0
	for _, id := range ids {
		asset, err := r.getAsset(ctx, id)
		if err != nil {
			if errors.Is(err, ErrAssetNotFound) {
				continue
			}
			return updated, err
		}

		if params.Archive {
			if err := r.ArchiveAsset(ctx, id); err != nil {
				return updated, err
			}
			updated++
			continue
		}

		status := asset.LifecycleStatus
		if strings.TrimSpace(params.LifecycleStatus) != "" {
			if normalized := correlation.NormalizeLifecycleStatus(params.LifecycleStatus); normalized != "" {
				status = normalized
			}
		}

		criticality := asset.Criticality
		if strings.TrimSpace(params.Criticality) != "" {
			if normalized := correlation.NormalizeCriticality(params.Criticality); normalized != "" {
				criticality = normalized
			}
		}

		tags := append([]string(nil), asset.Tags...)
		if addTag := strings.TrimSpace(params.AddTag); addTag != "" {
			tags = normalizeTags(append(tags, addTag))
			if strings.TrimSpace(params.Criticality) == "" {
				derived := correlation.CriticalityFromTags(tags)
				if derived == correlation.CriticalityCritical || (derived == correlation.CriticalityHigh && criticality != correlation.CriticalityCritical) {
					criticality = derived
				}
			}
		}
		tagsJSON, _ := json.Marshal(tags)

		if _, err := r.db.ExecContext(ctx, `
			UPDATE assets
			SET lifecycle_status = ?, criticality = ?, tags = ?, updated_at = ?
			WHERE asset_id = ?
		`, status, criticality, string(tagsJSON), nowStr, id); err != nil {
			return updated, fmt.Errorf("bulk update asset %s: %w", id, err)
		}
		updated++
	}

	return updated, nil
}

func (r *Repository) ArchiveAsset(ctx context.Context, assetID string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return fmt.Errorf("asset id is required")
	}
	nowStr := formatTime(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE assets
		SET archived_at = ?, lifecycle_status = 'retired', updated_at = ?
		WHERE asset_id = ?
	`, nowStr, nowStr, assetID)
	if err != nil {
		return fmt.Errorf("archive asset: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAssetNotFound
	}
	return nil
}

func (r *Repository) UnarchiveAsset(ctx context.Context, assetID string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return fmt.Errorf("asset id is required")
	}
	nowStr := formatTime(time.Now().UTC())
	res, err := r.db.ExecContext(ctx, `
		UPDATE assets
		SET archived_at = NULL,
			lifecycle_status = CASE WHEN lifecycle_status = 'retired' THEN 'unreviewed' ELSE lifecycle_status END,
			updated_at = ?
		WHERE asset_id = ?
	`, nowStr, assetID)
	if err != nil {
		return fmt.Errorf("unarchive asset: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAssetNotFound
	}
	return nil
}

func (r *Repository) DeleteAsset(ctx context.Context, assetID string) error {
	if r == nil || r.db == nil {
		return fmt.Errorf("repository database is required")
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return fmt.Errorf("asset id is required")
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM assets WHERE asset_id = ?`, assetID)
	if err != nil {
		return fmt.Errorf("delete asset: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrAssetNotFound
	}
	return nil
}

func (r *Repository) MergeAssets(ctx context.Context, targetAssetID string, sourceAssetID string) (Asset, error) {
	if r == nil || r.db == nil {
		return Asset{}, fmt.Errorf("repository database is required")
	}

	targetAssetID = strings.TrimSpace(targetAssetID)
	sourceAssetID = strings.TrimSpace(sourceAssetID)
	if targetAssetID == "" || sourceAssetID == "" {
		return Asset{}, fmt.Errorf("target and source asset ids are required")
	}
	if targetAssetID == sourceAssetID {
		return Asset{}, fmt.Errorf("cannot merge an asset into itself")
	}

	target, err := r.getAsset(ctx, targetAssetID)
	if err != nil {
		return Asset{}, err
	}
	source, err := r.getAsset(ctx, sourceAssetID)
	if err != nil {
		return Asset{}, err
	}

	var txDB DBTX = r.db
	var commitFn func() error
	var rollbackFn func()
	if sqlDB, ok := r.db.(*sql.DB); ok {
		tx, err := sqlDB.BeginTx(ctx, nil)
		if err != nil {
			return Asset{}, fmt.Errorf("begin merge tx: %w", err)
		}
		txDB = tx
		commitFn = tx.Commit
		rollbackFn = func() { _ = tx.Rollback() }
		defer rollbackFn()
	}

	// Merge tags
	mergedTags := normalizeTags(append(append([]string(nil), target.Tags...), source.Tags...))
	mergedTagsJSON, _ := json.Marshal(mergedTags)
	mergedNotes := target.Notes
	if source.Notes != "" {
		if mergedNotes == "" {
			mergedNotes = source.Notes
		} else if !strings.Contains(mergedNotes, source.Notes) {
			mergedNotes = mergedNotes + "\n---\n" + source.Notes
		}
	}

	nowStr := formatTime(time.Now().UTC())
	mergedProvisional := target.Provisional && source.Provisional

	// Move identifiers (avoiding unique conflicts on strong identifiers or duplicate PKs)
	if _, err := txDB.ExecContext(ctx, `
		INSERT OR IGNORE INTO asset_identifiers (asset_id, site_id, kind, value, first_seen, last_seen, last_observation_id, created_at, updated_at)
		SELECT ?, site_id, kind, value, first_seen, last_seen, last_observation_id, created_at, ?
		FROM asset_identifiers
		WHERE asset_id = ?
	`, target.ID, nowStr, source.ID); err != nil {
		return Asset{}, fmt.Errorf("merge identifiers: %w", err)
	}
	if _, err := txDB.ExecContext(ctx, `DELETE FROM asset_identifiers WHERE asset_id = ?`, source.ID); err != nil {
		return Asset{}, fmt.Errorf("cleanup source identifiers: %w", err)
	}

	// Move addresses
	if _, err := txDB.ExecContext(ctx, `
		INSERT OR IGNORE INTO asset_addresses (asset_id, site_id, address_type, value, first_seen, last_seen, last_observation_id, created_at, updated_at)
		SELECT ?, site_id, address_type, value, first_seen, last_seen, last_observation_id, created_at, ?
		FROM asset_addresses
		WHERE asset_id = ?
	`, target.ID, nowStr, source.ID); err != nil {
		return Asset{}, fmt.Errorf("merge addresses: %w", err)
	}
	if _, err := txDB.ExecContext(ctx, `DELETE FROM asset_addresses WHERE asset_id = ?`, source.ID); err != nil {
		return Asset{}, fmt.Errorf("cleanup source addresses: %w", err)
	}

	// Move sightings (ignore if same observation already linked to target)
	if _, err := txDB.ExecContext(ctx, `
		UPDATE OR IGNORE sightings SET asset_id = ? WHERE asset_id = ?
	`, target.ID, source.ID); err != nil {
		return Asset{}, fmt.Errorf("merge sightings: %w", err)
	}
	if _, err := txDB.ExecContext(ctx, `DELETE FROM sightings WHERE asset_id = ?`, source.ID); err != nil {
		return Asset{}, fmt.Errorf("cleanup source sightings: %w", err)
	}

	// Move historical events
	if _, err := txDB.ExecContext(ctx, `
		UPDATE asset_events SET asset_id = ? WHERE asset_id = ?
	`, target.ID, source.ID); err != nil {
		return Asset{}, fmt.Errorf("merge asset events: %w", err)
	}

	// Backfill empty facts/metadata on target from source
	pick := func(primary, fallback string) string {
		if strings.TrimSpace(primary) != "" {
			return primary
		}
		return fallback
	}
	pickInt := func(primary, fallback int) int {
		if primary > 0 {
			return primary
		}
		return fallback
	}
	pickFloat := func(primary, fallback float64) float64 {
		if primary > 0 {
			return primary
		}
		return fallback
	}
	mergedLastBoot := target.LastBootAt
	if mergedLastBoot == nil {
		mergedLastBoot = source.LastBootAt
	}
	mergedHW := correlation.MarshalHardwareDetails(correlation.MergeHardwareDetails(target.HardwareDetails, source.HardwareDetails))
	if _, err := txDB.ExecContext(ctx, `
		UPDATE assets
		SET provisional = ?,
			vendor = ?,
			model = ?,
			os_name = ?,
			os_version = ?,
			device_type = ?,
			kernel_version = ?,
			architecture = ?,
			domain = ?,
			sys_descr = ?,
			form_factor = ?,
			is_virtual = ?,
			hypervisor = ?,
			cpu_model = ?,
			cpu_sockets = ?,
			cpu_cores = ?,
			cpu_threads = ?,
			ram_total_gb = ?,
			ram_slots_used = ?,
			ram_slots_total = ?,
			disk_total_gb = ?,
			disk_used_pct = ?,
			bios_version = ?,
			bios_release_date = ?,
			encryption_status = ?,
			tpm_version = ?,
			secure_boot = ?,
			boot_mode = ?,
			last_boot_at = ?,
			last_logged_on_user = ?,
			hardware_details = ?,
			owner = ?,
			department = ?,
			location = ?,
			tags = ?,
			notes = ?,
			first_seen = MIN(first_seen, ?),
			last_seen = MAX(last_seen, ?),
			updated_at = ?
		WHERE asset_id = ?
	`,
		boolToInt(mergedProvisional),
		pick(target.Vendor, source.Vendor),
		pick(target.Model, source.Model),
		pick(target.OSName, source.OSName),
		pick(target.OSVersion, source.OSVersion),
		pick(target.DeviceType, source.DeviceType),
		pick(target.KernelVersion, source.KernelVersion),
		pick(target.Architecture, source.Architecture),
		pick(target.Domain, source.Domain),
		pick(target.SysDescr, source.SysDescr),
		pick(target.FormFactor, source.FormFactor),
		boolToInt(target.IsVirtual || source.IsVirtual),
		pick(target.Hypervisor, source.Hypervisor),
		pick(target.CPUModel, source.CPUModel),
		pickInt(target.CPUSockets, source.CPUSockets),
		pickInt(target.CPUCores, source.CPUCores),
		pickInt(target.CPUThreads, source.CPUThreads),
		pickFloat(target.RAMTotalGB, source.RAMTotalGB),
		pickInt(target.RAMSlotsUsed, source.RAMSlotsUsed),
		pickInt(target.RAMSlotsTotal, source.RAMSlotsTotal),
		pickFloat(target.DiskTotalGB, source.DiskTotalGB),
		pickFloat(target.DiskUsedPct, source.DiskUsedPct),
		pick(target.BIOSVersion, source.BIOSVersion),
		pick(target.BIOSReleaseDate, source.BIOSReleaseDate),
		pick(target.EncryptionStatus, source.EncryptionStatus),
		pick(target.TPMVersion, source.TPMVersion),
		pick(target.SecureBoot, source.SecureBoot),
		pick(target.BootMode, source.BootMode),
		formatOptionalTime(mergedLastBoot),
		pick(target.LastLoggedOnUser, source.LastLoggedOnUser),
		mergedHW,
		pick(target.Owner, source.Owner),
		pick(target.Department, source.Department),
		pick(target.Location, source.Location),
		string(mergedTagsJSON),
		mergedNotes,
		formatTime(source.FirstSeen),
		formatTime(source.LastSeen),
		nowStr,
		target.ID,
	); err != nil {
		return Asset{}, fmt.Errorf("update merged target asset: %w", err)
	}

	if _, err := txDB.ExecContext(ctx, `DELETE FROM assets WHERE asset_id = ?`, source.ID); err != nil {
		return Asset{}, fmt.Errorf("delete merged source asset: %w", err)
	}

	if commitFn != nil {
		if err := commitFn(); err != nil {
			return Asset{}, fmt.Errorf("commit merge tx: %w", err)
		}
	}

	_, _ = r.CreateAssetEvent(ctx, AssetEvent{
		SiteID:    target.SiteID,
		AssetID:   target.ID,
		EventType: correlation.EventTypeAssetMerged,
		Severity:  correlation.EventSeverityInfo,
		Title:     fmt.Sprintf("Merged duplicate asset %s into %s", source.ID[:min(8, len(source.ID))], target.ID[:min(8, len(target.ID))]),
		Summary:   fmt.Sprintf("Combined identifiers, addresses, and sightings from %s", source.ID),
		Details: map[string]any{
			"source_asset_id": source.ID,
			"target_asset_id": target.ID,
		},
		Acknowledged: true,
	})

	return r.getAsset(ctx, target.ID)
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return []string{}
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func containsTagFold(tags []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, t := range tags {
		if strings.ToLower(strings.TrimSpace(t)) == target {
			return true
		}
	}
	return false
}

func (r *Repository) loadAssetSnapshots(ctx context.Context, ids []string) ([]correlation.AssetSnapshot, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	ids = dedupeAssetIDs(ids)
	snapshots := make([]correlation.AssetSnapshot, 0, len(ids))
	for _, assetID := range ids {
		asset, err := r.getAsset(ctx, assetID)
		if err != nil {
			return nil, err
		}

		identifiers, err := r.listAssetIdentifiers(ctx, assetID)
		if err != nil {
			return nil, err
		}

		addresses, err := r.listAssetAddresses(ctx, assetID)
		if err != nil {
			return nil, err
		}

		snapshots = append(snapshots, correlation.AssetSnapshot{
			Asset:       asset,
			Identifiers: identifiers,
			Addresses:   addresses,
		})
	}

	return snapshots, nil
}

func (r *Repository) getAsset(ctx context.Context, assetID string) (Asset, error) {
	asset, err := scanAsset(r.db.QueryRowContext(ctx, `
		SELECT `+assetSelectColumns+`
		FROM assets
		WHERE asset_id = ?
	`, strings.TrimSpace(assetID)))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Asset{}, ErrAssetNotFound
		}

		return Asset{}, fmt.Errorf("select asset: %w", err)
	}

	return asset, nil
}

func (r *Repository) listAssetIdentifiers(ctx context.Context, assetID string) ([]AssetIdentifier, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT asset_id, kind, value, first_seen, last_seen
		FROM asset_identifiers
		WHERE asset_id = ?
		ORDER BY kind, value
	`, strings.TrimSpace(assetID))
	if err != nil {
		return nil, fmt.Errorf("list asset identifiers: %w", err)
	}
	defer rows.Close()

	identifiers := make([]AssetIdentifier, 0)
	for rows.Next() {
		var identifier AssetIdentifier
		var firstSeenRaw, lastSeenRaw string
		if err := rows.Scan(&identifier.AssetID, &identifier.Kind, &identifier.Value, &firstSeenRaw, &lastSeenRaw); err != nil {
			return nil, fmt.Errorf("scan asset identifier: %w", err)
		}
		if identifier.FirstSeen, err = parseTime(firstSeenRaw); err != nil {
			return nil, fmt.Errorf("parse asset identifier first_seen: %w", err)
		}
		if identifier.LastSeen, err = parseTime(lastSeenRaw); err != nil {
			return nil, fmt.Errorf("parse asset identifier last_seen: %w", err)
		}

		identifiers = append(identifiers, identifier)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate asset identifiers: %w", err)
	}

	return identifiers, nil
}

func (r *Repository) listAssetAddresses(ctx context.Context, assetID string) ([]AssetAddress, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT asset_id, address_type, value, first_seen, last_seen
		FROM asset_addresses
		WHERE asset_id = ?
		ORDER BY address_type, value
	`, strings.TrimSpace(assetID))
	if err != nil {
		return nil, fmt.Errorf("list asset addresses: %w", err)
	}
	defer rows.Close()

	addresses := make([]AssetAddress, 0)
	for rows.Next() {
		var address AssetAddress
		var firstSeenRaw, lastSeenRaw string
		if err := rows.Scan(&address.AssetID, &address.Type, &address.Value, &firstSeenRaw, &lastSeenRaw); err != nil {
			return nil, fmt.Errorf("scan asset address: %w", err)
		}
		if address.FirstSeen, err = parseTime(firstSeenRaw); err != nil {
			return nil, fmt.Errorf("parse asset address first_seen: %w", err)
		}
		if address.LastSeen, err = parseTime(lastSeenRaw); err != nil {
			return nil, fmt.Errorf("parse asset address last_seen: %w", err)
		}

		addresses = append(addresses, address)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate asset addresses: %w", err)
	}

	return addresses, nil
}

func (r *Repository) listAssetSightings(ctx context.Context, assetID string) ([]Sighting, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT sighting_id, asset_id, site_id, observation_id, observation_type, observation_scope, job_id, observed_at, first_seen, last_seen, confidence, source_protocol, created_at
		FROM sightings
		WHERE asset_id = ?
		ORDER BY observed_at DESC, created_at DESC
	`, strings.TrimSpace(assetID))
	if err != nil {
		return nil, fmt.Errorf("list asset sightings: %w", err)
	}
	defer rows.Close()

	sightings := make([]Sighting, 0)
	for rows.Next() {
		var sighting Sighting
		var jobID sql.NullString
		var observedAtRaw, createdAtRaw string
		var firstSeenRaw, lastSeenRaw sql.NullString
		if err := rows.Scan(
			&sighting.ID,
			&sighting.AssetID,
			&sighting.SiteID,
			&sighting.ObservationID,
			&sighting.ObservationType,
			&sighting.ObservationScope,
			&jobID,
			&observedAtRaw,
			&firstSeenRaw,
			&lastSeenRaw,
			&sighting.Confidence,
			&sighting.SourceProtocol,
			&createdAtRaw,
		); err != nil {
			return nil, fmt.Errorf("scan asset sighting: %w", err)
		}

		if jobID.Valid {
			v := jobID.String
			sighting.JobID = &v
		}
		if sighting.ObservedAt, err = parseTime(observedAtRaw); err != nil {
			return nil, fmt.Errorf("parse sighting observed_at: %w", err)
		}
		if sighting.FirstSeen, err = parseOptionalTime(firstSeenRaw); err != nil {
			return nil, fmt.Errorf("parse sighting first_seen: %w", err)
		}
		if sighting.LastSeen, err = parseOptionalTime(lastSeenRaw); err != nil {
			return nil, fmt.Errorf("parse sighting last_seen: %w", err)
		}
		if sighting.CreatedAt, err = parseTime(createdAtRaw); err != nil {
			return nil, fmt.Errorf("parse sighting created_at: %w", err)
		}

		sightings = append(sightings, sighting)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate asset sightings: %w", err)
	}

	return sightings, nil
}

func queryAssetIDs(ctx context.Context, db DBTX, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var assetID string
		if err := rows.Scan(&assetID); err != nil {
			return nil, fmt.Errorf("scan asset id: %w", err)
		}

		ids = append(ids, assetID)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate asset ids: %w", err)
	}

	return ids, nil
}

func scanAsset(row rowScanner) (Asset, error) {
	var asset Asset
	var provisionalInt int
	var isVirtualInt int
	var lastBootAtRaw sql.NullString
	var hwDetailsRaw string
	var tagsRaw string
	var archivedAtRaw sql.NullString
	var firstSeenRaw, lastSeenRaw, createdAtRaw, updatedAtRaw string

	err := row.Scan(
		&asset.ID,
		&asset.SiteID,
		&provisionalInt,
		&asset.Vendor,
		&asset.Model,
		&asset.OSName,
		&asset.OSVersion,
		&asset.DeviceType,
		&asset.KernelVersion,
		&asset.Architecture,
		&asset.Domain,
		&asset.SysDescr,
		&asset.FormFactor,
		&isVirtualInt,
		&asset.Hypervisor,
		&asset.CPUModel,
		&asset.CPUSockets,
		&asset.CPUCores,
		&asset.CPUThreads,
		&asset.RAMTotalGB,
		&asset.RAMSlotsUsed,
		&asset.RAMSlotsTotal,
		&asset.DiskTotalGB,
		&asset.DiskUsedPct,
		&asset.BIOSVersion,
		&asset.BIOSReleaseDate,
		&asset.EncryptionStatus,
		&asset.TPMVersion,
		&asset.SecureBoot,
		&asset.BootMode,
		&lastBootAtRaw,
		&asset.LastLoggedOnUser,
		&hwDetailsRaw,
		&asset.LifecycleStatus,
		&asset.Criticality,
		&asset.Owner,
		&asset.Department,
		&asset.Location,
		&tagsRaw,
		&asset.Notes,
		&archivedAtRaw,
		&firstSeenRaw,
		&lastSeenRaw,
		&createdAtRaw,
		&updatedAtRaw,
	)
	if err != nil {
		return Asset{}, err
	}

	asset.Provisional = provisionalInt != 0
	asset.IsVirtual = isVirtualInt != 0
	asset.HardwareDetails = correlation.UnmarshalHardwareDetails(hwDetailsRaw)
	if asset.LastBootAt, err = parseOptionalTime(lastBootAtRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset last_boot_at: %w", err)
	}
	if asset.LifecycleStatus == "" {
		asset.LifecycleStatus = correlation.LifecycleStatusUnreviewed
	}
	if asset.Criticality == "" {
		asset.Criticality = correlation.CriticalityMedium
	}
	if strings.TrimSpace(tagsRaw) != "" && tagsRaw != "[]" {
		var parsed []string
		if err := json.Unmarshal([]byte(tagsRaw), &parsed); err == nil {
			asset.Tags = parsed
		}
	}
	if asset.ArchivedAt, err = parseOptionalTime(archivedAtRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset archived_at: %w", err)
	}
	if asset.FirstSeen, err = parseTime(firstSeenRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset first_seen: %w", err)
	}
	if asset.LastSeen, err = parseTime(lastSeenRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset last_seen: %w", err)
	}
	if asset.CreatedAt, err = parseTime(createdAtRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset created_at: %w", err)
	}
	if asset.UpdatedAt, err = parseTime(updatedAtRaw); err != nil {
		return Asset{}, fmt.Errorf("parse asset updated_at: %w", err)
	}

	return asset, nil
}

func dedupeAssetIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}

		seen[id] = true
		result = append(result, id)
	}

	sort.Strings(result)
	return result
}

func dedupeCorrelationIdentifiers(values []correlation.Identifier) []correlation.Identifier {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	result := make([]correlation.Identifier, 0, len(values))
	for _, value := range values {
		key := strings.TrimSpace(value.Kind) + "\x00" + strings.TrimSpace(value.Value)
		if key == "\x00" || seen[key] {
			continue
		}

		seen[key] = true
		result = append(result, correlation.Identifier{Kind: strings.TrimSpace(value.Kind), Value: strings.TrimSpace(value.Value)})
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		return result[i].Value < result[j].Value
	})

	return result
}

func dedupeCorrelationAddresses(values []correlation.Address) []correlation.Address {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	result := make([]correlation.Address, 0, len(values))
	for _, value := range values {
		key := strings.TrimSpace(value.Type) + "\x00" + strings.TrimSpace(value.Value)
		if key == "\x00" || seen[key] {
			continue
		}

		seen[key] = true
		result = append(result, correlation.Address{Type: strings.TrimSpace(value.Type), Value: strings.TrimSpace(value.Value)})
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Type != result[j].Type {
			return result[i].Type < result[j].Type
		}
		return result[i].Value < result[j].Value
	})

	return result
}

func normalizeSeenWindow(firstSeen time.Time, lastSeen time.Time) (time.Time, time.Time, error) {
	if firstSeen.IsZero() && lastSeen.IsZero() {
		return time.Time{}, time.Time{}, fmt.Errorf("asset seen_at is required")
	}

	if firstSeen.IsZero() {
		firstSeen = lastSeen
	}
	if lastSeen.IsZero() {
		lastSeen = firstSeen
	}

	firstSeen = firstSeen.UTC()
	lastSeen = lastSeen.UTC()
	if firstSeen.After(lastSeen) {
		firstSeen = lastSeen
	}

	return firstSeen, lastSeen, nil
}

func normalizeOptionalTime(value *time.Time) *time.Time {
	if value == nil || value.IsZero() {
		return nil
	}

	copy := value.UTC()
	return &copy
}

const maxAssetQueryLimit = 10000

func normalizeAssetLimit(limit int) int {
	if limit <= 0 {
		return 100
	}

	if limit > maxAssetQueryLimit {
		return maxAssetQueryLimit
	}

	return limit
}
