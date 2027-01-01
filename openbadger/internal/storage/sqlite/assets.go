package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/correlation"
)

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
	MACAddresses           []string `json:"mac_addresses,omitempty"`
	IPAddresses            []string `json:"ip_addresses,omitempty"`
}

type AssetDetail struct {
	Asset       Asset             `json:"asset"`
	Identifiers []AssetIdentifier `json:"identifiers"`
	Addresses   []AssetAddress    `json:"addresses"`
	Sightings   []Sighting        `json:"sightings"`
}

type ListAssetsParams struct {
	SiteID string
	Limit  int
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
	asset := correlation.Asset{
		ID:          uuid.NewString(),
		SiteID:      siteID,
		Provisional: params.Provisional,
		FirstSeen:   firstSeen,
		LastSeen:    lastSeen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO assets (asset_id, site_id, provisional, first_seen, last_seen, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, asset.ID, asset.SiteID, boolToInt(asset.Provisional), formatTime(asset.FirstSeen), formatTime(asset.LastSeen), nowStr, nowStr); err != nil {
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
	asset, err := scanAsset(r.db.QueryRowContext(ctx, `
		UPDATE assets
		SET provisional = ?,
			first_seen = MIN(first_seen, ?),
			last_seen = MAX(last_seen, ?),
			updated_at = ?
		WHERE asset_id = ?
		RETURNING asset_id, site_id, provisional, first_seen, last_seen, created_at, updated_at
	`, boolToInt(params.Provisional), formatTime(firstSeen), formatTime(lastSeen), nowStr, assetID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return correlation.Asset{}, ErrAssetNotFound
		}

		return correlation.Asset{}, fmt.Errorf("update asset: %w", err)
	}

	return asset, nil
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
	args := make([]any, 0, 2)
	query.WriteString(`
		SELECT asset_id, site_id, provisional, first_seen, last_seen, created_at, updated_at
		FROM assets
	`)

	if siteID := strings.TrimSpace(params.SiteID); siteID != "" {
		args = append(args, siteID)
		query.WriteString("WHERE site_id = ?\n")
	}

	args = append(args, normalizeAssetLimit(params.Limit))
	query.WriteString("ORDER BY last_seen DESC, created_at DESC\nLIMIT ?")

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

	return AssetDetail{
		Asset:       asset,
		Identifiers: identifiers,
		Addresses:   addresses,
		Sightings:   sightings,
	}, nil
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
		SELECT asset_id, site_id, provisional, first_seen, last_seen, created_at, updated_at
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
	var firstSeenRaw, lastSeenRaw, createdAtRaw, updatedAtRaw string

	err := row.Scan(
		&asset.ID,
		&asset.SiteID,
		&provisionalInt,
		&firstSeenRaw,
		&lastSeenRaw,
		&createdAtRaw,
		&updatedAtRaw,
	)
	if err != nil {
		return Asset{}, err
	}

	asset.Provisional = provisionalInt != 0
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

func normalizeAssetLimit(limit int) int {
	if limit <= 0 {
		return 100
	}

	if limit > 500 {
		return 500
	}

	return limit
}
