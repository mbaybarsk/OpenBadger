package correlation

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/oui"
)

const (
	IdentifierKindHostname              = "hostname"
	IdentifierKindFQDN                  = "fqdn"
	IdentifierKindSerialNumber          = "serial_number"
	IdentifierKindSystemUUID            = "system_uuid"
	IdentifierKindBIOSUUID              = "bios_uuid"
	IdentifierKindSNMPEngineID          = "snmp_engine_id"
	IdentifierKindSSHHostKeyFingerprint = "ssh_host_key_fingerprint"
	IdentifierKindADObjectGUID          = "ad_object_guid"

	AddressTypeIP  = "ip"
	AddressTypeMAC = "mac"

	LifecycleStatusUnreviewed = "unreviewed"
	LifecycleStatusAuthorized = "authorized"
	LifecycleStatusManaged    = "managed"
	LifecycleStatusRetired    = "retired"

	CriticalityLow      = "low"
	CriticalityMedium   = "medium"
	CriticalityHigh     = "high"
	CriticalityCritical = "critical"

	EventTypeNewDevice            = "new_device"
	EventTypeMACIPDrift           = "mac_ip_drift"
	EventTypeSSHHostKeyChanged    = "ssh_host_key_changed"
	EventTypeCriticalAssetOffline = "critical_asset_offline"
	EventTypeAssetMerged          = "asset_merged"
	EventTypeAssetStatusChanged   = "asset_status_changed"

	EventSeverityInfo     = "info"
	EventSeverityWarning  = "warning"
	EventSeverityCritical = "critical"
)

func NormalizeLifecycleStatus(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case LifecycleStatusAuthorized:
		return LifecycleStatusAuthorized
	case LifecycleStatusManaged:
		return LifecycleStatusManaged
	case LifecycleStatusRetired:
		return LifecycleStatusRetired
	case LifecycleStatusUnreviewed, "":
		return LifecycleStatusUnreviewed
	default:
		return ""
	}
}

func NormalizeCriticality(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case CriticalityLow:
		return CriticalityLow
	case CriticalityMedium, "":
		return CriticalityMedium
	case CriticalityHigh:
		return CriticalityHigh
	case CriticalityCritical:
		return CriticalityCritical
	default:
		return ""
	}
}

// PresetTags are built-in quick-toggle tags shown in the UI.
// Tagging an asset "critical" or "high" elevates its priority for offline alerts and compliance reports.
var PresetTags = []string{"critical", "high", "prod", "pci", "dmz", "infra"}

// CriticalityFromTags derives an asset's effective criticality tier from its tags.
func CriticalityFromTags(tags []string) string {
	hasHigh := false
	for _, t := range tags {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case CriticalityCritical:
			return CriticalityCritical
		case CriticalityHigh:
			hasHigh = true
		}
	}
	if hasHigh {
		return CriticalityHigh
	}
	return CriticalityMedium
}

type Identifier struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type Address struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type AssetFacts struct {
	Vendor           string          `json:"vendor,omitempty"`
	Model            string          `json:"model,omitempty"`
	OSName           string          `json:"os_name,omitempty"`
	OSVersion        string          `json:"os_version,omitempty"`
	DeviceType       string          `json:"device_type,omitempty"`
	KernelVersion    string          `json:"kernel_version,omitempty"`
	Architecture     string          `json:"architecture,omitempty"`
	Domain           string          `json:"domain,omitempty"`
	SysDescr         string          `json:"sys_descr,omitempty"`
	FormFactor       string          `json:"form_factor,omitempty"`
	IsVirtual        bool            `json:"is_virtual,omitempty"`
	Hypervisor       string          `json:"hypervisor,omitempty"`
	CPUModel         string          `json:"cpu_model,omitempty"`
	CPUSockets       int             `json:"cpu_sockets,omitempty"`
	CPUCores         int             `json:"cpu_cores,omitempty"`
	CPUThreads       int             `json:"cpu_threads,omitempty"`
	RAMTotalGB       float64         `json:"ram_total_gb,omitempty"`
	RAMSlotsUsed     int             `json:"ram_slots_used,omitempty"`
	RAMSlotsTotal    int             `json:"ram_slots_total,omitempty"`
	DiskTotalGB      float64         `json:"disk_total_gb,omitempty"`
	DiskUsedPct      float64         `json:"disk_used_pct,omitempty"`
	BIOSVersion      string          `json:"bios_version,omitempty"`
	BIOSReleaseDate  string          `json:"bios_release_date,omitempty"`
	EncryptionStatus string          `json:"encryption_status,omitempty"`
	TPMVersion       string          `json:"tpm_version,omitempty"`
	SecureBoot       string          `json:"secure_boot,omitempty"`
	BootMode         string          `json:"boot_mode,omitempty"`
	LastBootAt       *time.Time      `json:"last_boot_at,omitempty"`
	LastLoggedOnUser string          `json:"last_logged_on_user,omitempty"`
	HardwareDetails  HardwareDetails `json:"hardware_details,omitempty"`
}

type Asset struct {
	ID               string          `json:"asset_id"`
	SiteID           string          `json:"site_id"`
	Provisional      bool            `json:"provisional"`
	Vendor           string          `json:"vendor,omitempty"`
	Model            string          `json:"model,omitempty"`
	OSName           string          `json:"os_name,omitempty"`
	OSVersion        string          `json:"os_version,omitempty"`
	DeviceType       string          `json:"device_type,omitempty"`
	KernelVersion    string          `json:"kernel_version,omitempty"`
	Architecture     string          `json:"architecture,omitempty"`
	Domain           string          `json:"domain,omitempty"`
	SysDescr         string          `json:"sys_descr,omitempty"`
	FormFactor       string          `json:"form_factor,omitempty"`
	IsVirtual        bool            `json:"is_virtual,omitempty"`
	Hypervisor       string          `json:"hypervisor,omitempty"`
	CPUModel         string          `json:"cpu_model,omitempty"`
	CPUSockets       int             `json:"cpu_sockets,omitempty"`
	CPUCores         int             `json:"cpu_cores,omitempty"`
	CPUThreads       int             `json:"cpu_threads,omitempty"`
	RAMTotalGB       float64         `json:"ram_total_gb,omitempty"`
	RAMSlotsUsed     int             `json:"ram_slots_used,omitempty"`
	RAMSlotsTotal    int             `json:"ram_slots_total,omitempty"`
	DiskTotalGB      float64         `json:"disk_total_gb,omitempty"`
	DiskUsedPct      float64         `json:"disk_used_pct,omitempty"`
	BIOSVersion      string          `json:"bios_version,omitempty"`
	BIOSReleaseDate  string          `json:"bios_release_date,omitempty"`
	EncryptionStatus string          `json:"encryption_status,omitempty"`
	TPMVersion       string          `json:"tpm_version,omitempty"`
	SecureBoot       string          `json:"secure_boot,omitempty"`
	BootMode         string          `json:"boot_mode,omitempty"`
	LastBootAt       *time.Time      `json:"last_boot_at,omitempty"`
	LastLoggedOnUser string          `json:"last_logged_on_user,omitempty"`
	HardwareDetails  HardwareDetails `json:"hardware_details,omitempty"`
	LifecycleStatus  string          `json:"lifecycle_status"`
	Criticality      string          `json:"criticality"`
	Owner            string          `json:"owner,omitempty"`
	Department       string          `json:"department,omitempty"`
	Location         string          `json:"location,omitempty"`
	Tags             []string        `json:"tags,omitempty"`
	Notes            string          `json:"notes,omitempty"`
	ArchivedAt       *time.Time      `json:"archived_at,omitempty"`
	FirstSeen        time.Time       `json:"first_seen"`
	LastSeen         time.Time       `json:"last_seen"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

type AssetEvent struct {
	ID           string         `json:"event_id"`
	SiteID       string         `json:"site_id"`
	AssetID      string         `json:"asset_id,omitempty"`
	EventType    string         `json:"event_type"`
	Severity     string         `json:"severity"`
	Title        string         `json:"title"`
	Summary      string         `json:"summary,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
	Acknowledged bool           `json:"acknowledged"`
	CreatedAt    time.Time      `json:"created_at"`
}

type EventRecorder interface {
	RecordEvent(ctx context.Context, event AssetEvent) error
}

type IdentifierRecord struct {
	AssetID   string    `json:"asset_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type AddressRecord struct {
	AssetID   string    `json:"asset_id"`
	Type      string    `json:"type"`
	Value     string    `json:"value"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type Sighting struct {
	ID               string     `json:"sighting_id"`
	AssetID          string     `json:"asset_id"`
	SiteID           string     `json:"site_id"`
	ObservationID    string     `json:"observation_id"`
	ObservationType  string     `json:"observation_type"`
	ObservationScope string     `json:"observation_scope"`
	JobID            *string    `json:"job_id,omitempty"`
	ObservedAt       time.Time  `json:"observed_at"`
	FirstSeen        *time.Time `json:"first_seen,omitempty"`
	LastSeen         *time.Time `json:"last_seen,omitempty"`
	Confidence       float64    `json:"confidence"`
	SourceProtocol   string     `json:"source_protocol,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

type AssetSnapshot struct {
	Asset       Asset              `json:"asset"`
	Identifiers []IdentifierRecord `json:"identifiers"`
	Addresses   []AddressRecord    `json:"addresses"`
}

type CreateAssetParams struct {
	SiteID      string
	Provisional bool
	Facts       AssetFacts
	FirstSeen   time.Time
	LastSeen    time.Time
}

type UpdateAssetParams struct {
	AssetID     string
	Provisional bool
	Facts       AssetFacts
	FirstSeen   time.Time
	LastSeen    time.Time
}

type UpsertAssetIdentifiersParams struct {
	AssetID       string
	SiteID        string
	ObservationID string
	FirstSeen     time.Time
	LastSeen      time.Time
	Identifiers   []Identifier
}

type UpsertAssetAddressesParams struct {
	AssetID       string
	SiteID        string
	ObservationID string
	FirstSeen     time.Time
	LastSeen      time.Time
	Addresses     []Address
}

type CreateSightingParams struct {
	AssetID          string
	SiteID           string
	ObservationID    string
	ObservationType  string
	ObservationScope string
	JobID            *string
	ObservedAt       time.Time
	FirstSeen        *time.Time
	LastSeen         *time.Time
	Confidence       float64
	SourceProtocol   string
}

type Store interface {
	FindAssetsByIdentifiers(ctx context.Context, siteID string, identifiers []Identifier) ([]AssetSnapshot, error)
	FindAssetsByAddresses(ctx context.Context, siteID string, addresses []Address) ([]AssetSnapshot, error)
	CreateAsset(ctx context.Context, params CreateAssetParams) (Asset, error)
	UpdateAsset(ctx context.Context, params UpdateAssetParams) (Asset, error)
	UpsertAssetIdentifiers(ctx context.Context, params UpsertAssetIdentifiersParams) error
	UpsertAssetAddresses(ctx context.Context, params UpsertAssetAddressesParams) error
	CreateSighting(ctx context.Context, params CreateSightingParams) error
}

type Service struct {
	store    Store
	recorder EventRecorder
}

type evidence struct {
	StrongIdentifiers []Identifier
	MediumIdentifiers []Identifier
	AllIdentifiers    []Identifier
	AllAddresses      []Address
	WeakAddresses     []Address
	Facts             AssetFacts
	FirstSeen         time.Time
	LastSeen          time.Time
	SightingFirstSeen *time.Time
	SightingLastSeen  *time.Time
}

func NewService(store Store) *Service {
	return &Service{store: store}
}

func (s *Service) WithEventRecorder(recorder EventRecorder) *Service {
	if s == nil {
		return nil
	}
	s.recorder = recorder
	return s
}

func (s *Service) Correlate(ctx context.Context, observation observations.Observation) (Asset, error) {
	if s == nil || s.store == nil {
		return Asset{}, fmt.Errorf("correlation service is unavailable")
	}

	if strings.EqualFold(strings.TrimSpace(observation.Scope), "relationship") {
		return Asset{}, nil
	}

	evidence := extractEvidence(observation)
	if len(evidence.AllIdentifiers) == 0 && len(evidence.AllAddresses) == 0 {
		return Asset{}, nil
	}

	siteID := strings.TrimSpace(observation.SiteID)
	if siteID == "" {
		return Asset{}, fmt.Errorf("observation site_id is required")
	}

	strongMatches, err := s.store.FindAssetsByIdentifiers(ctx, siteID, evidence.StrongIdentifiers)
	if err != nil {
		return Asset{}, fmt.Errorf("find strong asset matches: %w", err)
	}

	selected := selectStrongMatch(strongMatches, evidence.StrongIdentifiers)
	var candidateMatches []AssetSnapshot
	if selected == nil {
		candidateMatches, err = s.findCandidateMatches(ctx, siteID, evidence)
		if err != nil {
			return Asset{}, err
		}

		if len(candidateMatches) == 1 && !hasStrongConflict(candidateMatches[0], evidence.StrongIdentifiers) {
			selected = &candidateMatches[0]
		}
	}

	// Detect change/security events before/after upserting
	pendingEvents := s.detectCorrelationEvents(ctx, siteID, selected, candidateMatches, evidence)

	blockedStrong := blockedStrongIdentifiers(strongMatches, selected)
	identifiersToStore := filterBlockedIdentifiers(evidence.AllIdentifiers, blockedStrong)
	strongToStore := filterStrongIdentifiers(identifiersToStore)
	provisional := len(strongToStore) == 0

	isNewAsset := selected == nil
	asset, err := s.upsertAsset(ctx, selected, observation, evidence, provisional)
	if err != nil {
		return Asset{}, err
	}

	if len(identifiersToStore) > 0 {
		if err := s.store.UpsertAssetIdentifiers(ctx, UpsertAssetIdentifiersParams{
			AssetID:       asset.ID,
			SiteID:        asset.SiteID,
			ObservationID: strings.TrimSpace(observation.ObservationID),
			FirstSeen:     evidence.FirstSeen,
			LastSeen:      evidence.LastSeen,
			Identifiers:   identifiersToStore,
		}); err != nil {
			return Asset{}, fmt.Errorf("upsert asset identifiers: %w", err)
		}
	}

	if len(evidence.AllAddresses) > 0 {
		if err := s.store.UpsertAssetAddresses(ctx, UpsertAssetAddressesParams{
			AssetID:       asset.ID,
			SiteID:        asset.SiteID,
			ObservationID: strings.TrimSpace(observation.ObservationID),
			FirstSeen:     evidence.FirstSeen,
			LastSeen:      evidence.LastSeen,
			Addresses:     evidence.AllAddresses,
		}); err != nil {
			return Asset{}, fmt.Errorf("upsert asset addresses: %w", err)
		}
	}

	if err := s.store.CreateSighting(ctx, CreateSightingParams{
		AssetID:          asset.ID,
		SiteID:           asset.SiteID,
		ObservationID:    strings.TrimSpace(observation.ObservationID),
		ObservationType:  strings.TrimSpace(observation.Type),
		ObservationScope: strings.TrimSpace(observation.Scope),
		JobID:            optionalStringPointer(observation.JobID),
		ObservedAt:       observation.ObservedAt.UTC(),
		FirstSeen:        evidence.SightingFirstSeen,
		LastSeen:         evidence.SightingLastSeen,
		Confidence:       observationConfidence(observation),
		SourceProtocol:   observationSourceProtocol(observation),
	}); err != nil {
		return Asset{}, fmt.Errorf("create sighting: %w", err)
	}

	if s.recorder != nil {
		if isNewAsset {
			s.emitNewDeviceEvent(ctx, asset, evidence, observation)
		}
		for _, evt := range pendingEvents {
			if evt.AssetID == "" {
				evt.AssetID = asset.ID
			}
			_ = s.recorder.RecordEvent(ctx, evt)
		}
	}

	return asset, nil
}

func (s *Service) detectCorrelationEvents(ctx context.Context, siteID string, selected *AssetSnapshot, candidateMatches []AssetSnapshot, ev evidence) []AssetEvent {
	if s.recorder == nil {
		return nil
	}

	var events []AssetEvent

	// 1. Detect SSH host key change on an existing candidate asset matching same IP/hostname
	incomingSSHKeys := make([]string, 0)
	for _, id := range ev.StrongIdentifiers {
		if id.Kind == IdentifierKindSSHHostKeyFingerprint {
			incomingSSHKeys = append(incomingSSHKeys, id.Value)
		}
	}
	if len(incomingSSHKeys) > 0 && selected == nil {
		for _, candidate := range candidateMatches {
			var existingKeys []string
			for _, id := range candidate.Identifiers {
				if id.Kind == IdentifierKindSSHHostKeyFingerprint {
					existingKeys = append(existingKeys, id.Value)
				}
			}
			if len(existingKeys) > 0 && !sharesAny(existingKeys, incomingSSHKeys) {
				ipVal := firstAddressOfType(ev.AllAddresses, AddressTypeIP)
				events = append(events, AssetEvent{
					SiteID:    siteID,
					AssetID:   candidate.Asset.ID,
					EventType: EventTypeSSHHostKeyChanged,
					Severity:  EventSeverityCritical,
					Title:     fmt.Sprintf("SSH host key changed on %s", fallbackLabel(ipVal, candidate.Asset.ID)),
					Summary:   fmt.Sprintf("Observed new SSH host key %s (previously %s)", incomingSSHKeys[0], existingKeys[0]),
					Details: map[string]any{
						"ip":                    ipVal,
						"previous_fingerprints": existingKeys,
						"new_fingerprints":      incomingSSHKeys,
					},
				})
				break
			}
		}
	}

	// 2. Detect MAC/IP drift: incoming observation has both IP and MAC, and another snapshot (or selected) had that IP with a different MAC
	incomingIPs := addressesOfType(ev.AllAddresses, AddressTypeIP)
	incomingMACs := addressesOfType(ev.AllAddresses, AddressTypeMAC)
	if len(incomingIPs) > 0 && len(incomingMACs) > 0 {
		ipQueries := make([]Address, 0, len(incomingIPs))
		for _, ip := range incomingIPs {
			ipQueries = append(ipQueries, Address{Type: AddressTypeIP, Value: ip})
		}
		if ipMatches, err := s.store.FindAssetsByAddresses(ctx, siteID, ipQueries); err == nil {
			for _, match := range ipMatches {
				var existingMACs []string
				for _, addr := range match.Addresses {
					if addr.Type == AddressTypeMAC {
						existingMACs = append(existingMACs, addr.Value)
					}
				}
				if len(existingMACs) == 0 {
					continue
				}
				if !sharesAny(existingMACs, incomingMACs) {
					events = append(events, AssetEvent{
						SiteID:    siteID,
						AssetID:   match.Asset.ID,
						EventType: EventTypeMACIPDrift,
						Severity:  EventSeverityWarning,
						Title:     fmt.Sprintf("MAC/IP drift detected for %s", incomingIPs[0]),
						Summary:   fmt.Sprintf("IP %s moved from MAC %s to %s", incomingIPs[0], existingMACs[0], incomingMACs[0]),
						Details: map[string]any{
							"ip":            incomingIPs[0],
							"previous_macs": existingMACs,
							"new_macs":      incomingMACs,
						},
					})
					break
				}
			}
		}
	}

	return events
}

func (s *Service) emitNewDeviceEvent(ctx context.Context, asset Asset, ev evidence, observation observations.Observation) {
	ipVal := firstAddressOfType(ev.AllAddresses, AddressTypeIP)
	macVal := firstAddressOfType(ev.AllAddresses, AddressTypeMAC)
	hostname := ""
	for _, id := range ev.MediumIdentifiers {
		if id.Kind == IdentifierKindHostname || id.Kind == IdentifierKindFQDN {
			hostname = id.Value
			break
		}
	}
	label := fallbackLabel(hostname, fallbackLabel(ipVal, fallbackLabel(macVal, asset.ID)))
	severity := EventSeverityWarning
	if !asset.Provisional {
		severity = EventSeverityInfo
	}
	summaryParts := make([]string, 0, 4)
	if ipVal != "" {
		summaryParts = append(summaryParts, "IP "+ipVal)
	}
	if macVal != "" {
		summaryParts = append(summaryParts, "MAC "+macVal)
	}
	if asset.Vendor != "" {
		summaryParts = append(summaryParts, "Vendor "+asset.Vendor)
	}
	if proto := observationSourceProtocol(observation); proto != "" {
		summaryParts = append(summaryParts, "via "+strings.ToUpper(proto))
	}

	_ = s.recorder.RecordEvent(ctx, AssetEvent{
		SiteID:    asset.SiteID,
		AssetID:   asset.ID,
		EventType: EventTypeNewDevice,
		Severity:  severity,
		Title:     fmt.Sprintf("New device discovered: %s", label),
		Summary:   strings.Join(summaryParts, " · "),
		Details: map[string]any{
			"ip":          ipVal,
			"mac":         macVal,
			"hostname":    hostname,
			"vendor":      asset.Vendor,
			"device_type": asset.DeviceType,
			"provisional": asset.Provisional,
			"protocol":    observationSourceProtocol(observation),
		},
	})
}

func addressesOfType(addresses []Address, addrType string) []string {
	var out []string
	for _, a := range addresses {
		if a.Type == addrType && a.Value != "" {
			out = append(out, a.Value)
		}
	}
	return out
}

func firstAddressOfType(addresses []Address, addrType string) string {
	for _, a := range addresses {
		if a.Type == addrType && a.Value != "" {
			return a.Value
		}
	}
	return ""
}

func fallbackLabel(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return strings.TrimSpace(primary)
	}
	return strings.TrimSpace(fallback)
}

func (s *Service) findCandidateMatches(ctx context.Context, siteID string, evidence evidence) ([]AssetSnapshot, error) {
	combined := make(map[string]AssetSnapshot)

	identifierMatches, err := s.store.FindAssetsByIdentifiers(ctx, siteID, evidence.MediumIdentifiers)
	if err != nil {
		return nil, fmt.Errorf("find identifier asset matches: %w", err)
	}
	for _, match := range identifierMatches {
		combined[match.Asset.ID] = match
	}

	addressMatches, err := s.store.FindAssetsByAddresses(ctx, siteID, append([]Address(nil), evidence.AllAddresses...))
	if err != nil {
		return nil, fmt.Errorf("find address asset matches: %w", err)
	}
	for _, match := range addressMatches {
		combined[match.Asset.ID] = match
	}

	ordered := make([]AssetSnapshot, 0, len(combined))
	for _, match := range combined {
		ordered = append(ordered, match)
	}

	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Asset.Provisional != ordered[j].Asset.Provisional {
			return ordered[i].Asset.Provisional && !ordered[j].Asset.Provisional
		}

		if !ordered[i].Asset.LastSeen.Equal(ordered[j].Asset.LastSeen) {
			return ordered[i].Asset.LastSeen.After(ordered[j].Asset.LastSeen)
		}

		return ordered[i].Asset.ID < ordered[j].Asset.ID
	})

	return ordered, nil
}

func (s *Service) upsertAsset(ctx context.Context, selected *AssetSnapshot, observation observations.Observation, evidence evidence, provisional bool) (Asset, error) {
	if selected == nil {
		asset, err := s.store.CreateAsset(ctx, CreateAssetParams{
			SiteID:      strings.TrimSpace(observation.SiteID),
			Provisional: provisional,
			Facts:       evidence.Facts,
			FirstSeen:   evidence.FirstSeen,
			LastSeen:    evidence.LastSeen,
		})
		if err != nil {
			return Asset{}, fmt.Errorf("create asset: %w", err)
		}

		return asset, nil
	}

	asset, err := s.store.UpdateAsset(ctx, UpdateAssetParams{
		AssetID:     selected.Asset.ID,
		Provisional: selected.Asset.Provisional && provisional,
		Facts:       evidence.Facts,
		FirstSeen:   evidence.FirstSeen,
		LastSeen:    evidence.LastSeen,
	})
	if err != nil {
		return Asset{}, fmt.Errorf("update asset: %w", err)
	}

	return asset, nil
}

func selectStrongMatch(matches []AssetSnapshot, strongIdentifiers []Identifier) *AssetSnapshot {
	if len(strongIdentifiers) == 0 {
		return nil
	}

	unique := make(map[string]AssetSnapshot)
	for _, match := range matches {
		unique[match.Asset.ID] = match
	}

	if len(unique) != 1 {
		return nil
	}

	for _, match := range unique {
		if hasStrongConflict(match, strongIdentifiers) {
			return nil
		}

		copy := match
		return &copy
	}

	return nil
}

func blockedStrongIdentifiers(matches []AssetSnapshot, selected *AssetSnapshot) map[string]bool {
	blocked := make(map[string]bool)
	selectedID := ""
	if selected != nil {
		selectedID = selected.Asset.ID
	}

	for _, match := range matches {
		if match.Asset.ID == selectedID {
			continue
		}

		for _, identifier := range match.Identifiers {
			if !isStrongKind(identifier.Kind) {
				continue
			}

			blocked[identifier.Kind+"\x00"+identifier.Value] = true
		}
	}

	return blocked
}

func filterBlockedIdentifiers(identifiers []Identifier, blocked map[string]bool) []Identifier {
	filtered := make([]Identifier, 0, len(identifiers))
	for _, identifier := range identifiers {
		if isStrongKind(identifier.Kind) && blocked[identifier.Kind+"\x00"+identifier.Value] {
			continue
		}

		filtered = append(filtered, identifier)
	}

	return filtered
}

func filterStrongIdentifiers(identifiers []Identifier) []Identifier {
	strong := make([]Identifier, 0, len(identifiers))
	for _, identifier := range identifiers {
		if isStrongKind(identifier.Kind) {
			strong = append(strong, identifier)
		}
	}

	return strong
}

func hasStrongConflict(snapshot AssetSnapshot, incoming []Identifier) bool {
	if len(incoming) == 0 {
		return false
	}

	existing := make(map[string][]string)
	for _, identifier := range snapshot.Identifiers {
		if !isStrongKind(identifier.Kind) {
			continue
		}

		existing[identifier.Kind] = append(existing[identifier.Kind], identifier.Value)
	}

	incomingByKind := make(map[string][]string)
	for _, identifier := range incoming {
		if !isStrongKind(identifier.Kind) {
			continue
		}

		incomingByKind[identifier.Kind] = append(incomingByKind[identifier.Kind], identifier.Value)
	}

	for kind, incomingValues := range incomingByKind {
		existingValues := existing[kind]
		if len(existingValues) == 0 {
			continue
		}

		if kind == IdentifierKindSSHHostKeyFingerprint {
			if !sharesAny(existingValues, incomingValues) {
				return true
			}
			continue
		}

		for _, value := range incomingValues {
			if !containsString(existingValues, value) {
				return true
			}
		}
	}

	return false
}

func sharesAny(left []string, right []string) bool {
	for _, leftValue := range left {
		for _, rightValue := range right {
			if leftValue == rightValue {
				return true
			}
		}
	}

	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}

	return false
}

func extractEvidence(observation observations.Observation) evidence {
	identifiers := make([]Identifier, 0)
	strong := make([]Identifier, 0)
	medium := make([]Identifier, 0)
	addresses := make([]Address, 0)
	weak := make([]Address, 0)

	if observation.Identifiers != nil {
		for _, hostname := range observation.Identifiers.Hostnames {
			if value := normalizeIdentifierValue(IdentifierKindHostname, hostname); value != "" {
				identifier := Identifier{Kind: IdentifierKindHostname, Value: value}
				identifiers = append(identifiers, identifier)
				medium = append(medium, identifier)
			}
		}

		if value := normalizeIdentifierValue(IdentifierKindFQDN, observation.Identifiers.FQDN); value != "" {
			identifier := Identifier{Kind: IdentifierKindFQDN, Value: value}
			identifiers = append(identifiers, identifier)
			medium = append(medium, identifier)
		}

		strong = appendNormalizedIdentifier(strong, IdentifierKindSerialNumber, observation.Identifiers.SerialNumber)
		strong = appendNormalizedIdentifier(strong, IdentifierKindSystemUUID, observation.Identifiers.SystemUUID)
		strong = appendNormalizedIdentifier(strong, IdentifierKindBIOSUUID, observation.Identifiers.BIOSUUID)
		strong = appendNormalizedIdentifier(strong, IdentifierKindSNMPEngineID, observation.Identifiers.SNMPEngineID)
		strong = appendNormalizedIdentifier(strong, IdentifierKindADObjectGUID, observation.Identifiers.ADObjectGUID)

		for _, fingerprint := range observation.Identifiers.SSHHostKeyFingerprints {
			strong = appendNormalizedIdentifier(strong, IdentifierKindSSHHostKeyFingerprint, fingerprint)
		}

		for _, macAddress := range observation.Identifiers.MACAddresses {
			if value := normalizeAddressValue(AddressTypeMAC, macAddress); value != "" {
				address := Address{Type: AddressTypeMAC, Value: value}
				addresses = append(addresses, address)
			}
		}
	}

	identifiers = append(identifiers, strong...)

	if observation.Addresses != nil {
		for _, ipAddress := range observation.Addresses.IPAddresses {
			if value := normalizeAddressValue(AddressTypeIP, ipAddress); value != "" {
				address := Address{Type: AddressTypeIP, Value: value}
				addresses = append(addresses, address)
				weak = append(weak, address)
			}
		}
	}

	if observation.Target != nil {
		if value := normalizeAddressValue(AddressTypeIP, observation.Target.IP); value != "" {
			address := Address{Type: AddressTypeIP, Value: value}
			addresses = append(addresses, address)
			weak = append(weak, address)
		}

		if value := normalizeIdentifierValue(IdentifierKindHostname, observation.Target.Hostname); value != "" {
			identifier := Identifier{Kind: IdentifierKindHostname, Value: value}
			identifiers = append(identifiers, identifier)
			medium = append(medium, identifier)
		}
	}

	identifiers = dedupeIdentifiers(identifiers)
	strong = dedupeIdentifiers(strong)
	medium = dedupeIdentifiers(medium)
	addresses = dedupeAddresses(addresses)
	weak = dedupeAddresses(weak)

	firstSeen, lastSeen, sightingFirstSeen, sightingLastSeen := observationWindow(observation)
	facts := extractAssetFacts(observation, addresses)

	return evidence{
		StrongIdentifiers: strong,
		MediumIdentifiers: medium,
		AllIdentifiers:    identifiers,
		AllAddresses:      addresses,
		WeakAddresses:     weak,
		Facts:             facts,
		FirstSeen:         firstSeen,
		LastSeen:          lastSeen,
		SightingFirstSeen: sightingFirstSeen,
		SightingLastSeen:  sightingLastSeen,
	}
}

func extractAssetFacts(observation observations.Observation, addresses []Address) AssetFacts {
	var facts AssetFacts
	var chassisHint, virtHint string
	raw := observation.Facts
	if raw != nil {
		facts.Vendor = firstFactString(raw, "vendor", "manufacturer")
		facts.Model = firstFactString(raw, "model")
		facts.OSName = firstFactString(raw, "os_pretty_name", "os_name")
		facts.OSVersion = firstFactString(raw, "os_version", "build_number")
		facts.KernelVersion = firstFactString(raw, "kernel_version")
		facts.Architecture = firstFactString(raw, "architecture")
		facts.Domain = firstFactString(raw, "domain")
		facts.SysDescr = firstFactString(raw, "sys_descr")
		facts.DeviceType = firstFactString(raw, "device_type")

		facts.FormFactor = firstFactString(raw, "form_factor")
		facts.IsVirtual = firstFactBool(raw, "is_virtual")
		facts.Hypervisor = NormalizeHypervisor(firstFactString(raw, "hypervisor"))
		chassisHint = firstFactString(raw, "chassis_type")
		virtHint = firstFactString(raw, "virtualization")

		facts.CPUModel = firstFactString(raw, "cpu_model")
		facts.CPUSockets = firstFactInt(raw, "cpu_sockets")
		facts.CPUCores = firstFactInt(raw, "cpu_cores")
		facts.CPUThreads = firstFactInt(raw, "cpu_threads")
		facts.RAMTotalGB = round1(firstFactFloat(raw, "ram_total_gb"))
		facts.RAMSlotsUsed = firstFactInt(raw, "ram_slots_used")
		facts.RAMSlotsTotal = firstFactInt(raw, "ram_slots_total")
		facts.DiskTotalGB = round1(firstFactFloat(raw, "disk_total_gb"))
		facts.DiskUsedPct = round1(firstFactFloat(raw, "disk_used_pct"))
		facts.BIOSVersion = firstFactString(raw, "bios_version")
		facts.BIOSReleaseDate = firstFactString(raw, "bios_release_date")
		facts.EncryptionStatus = strings.ToLower(firstFactString(raw, "encryption_status"))
		facts.TPMVersion = firstFactString(raw, "tpm_version")
		facts.SecureBoot = strings.ToLower(firstFactString(raw, "secure_boot"))
		facts.BootMode = firstFactString(raw, "boot_mode")
		facts.LastLoggedOnUser = firstFactString(raw, "last_logged_on_user")
		if bootStr := firstFactString(raw, "last_boot_at"); bootStr != "" {
			if parsed, err := time.Parse(time.RFC3339, bootStr); err == nil {
				t := parsed.UTC()
				facts.LastBootAt = &t
			}
		}
		facts.HardwareDetails = extractHardwareDetails(raw)
	}

	if facts.Vendor == "" {
		for _, addr := range addresses {
			if addr.Type == AddressTypeMAC {
				if vendor := oui.Lookup(addr.Value); vendor != "" {
					facts.Vendor = vendor
					break
				}
			}
		}
	}

	if facts.DeviceType == "" {
		facts.DeviceType = inferDeviceType(observation, facts)
	}

	batteryPresent := facts.HardwareDetails.Battery != nil && facts.HardwareDetails.Battery.Present
	inferredFF, inferredVirt, inferredHV := ClassifyHardware(
		facts.Vendor,
		facts.Model,
		chassisHint,
		virtHint,
		facts.OSName,
		facts.DeviceType,
		batteryPresent,
	)

	if facts.Hypervisor == "" && inferredHV != "" {
		facts.Hypervisor = inferredHV
	}
	if !facts.IsVirtual && (inferredVirt || facts.Hypervisor != "") {
		facts.IsVirtual = true
	}
	if facts.FormFactor == "" && inferredFF != "" {
		facts.FormFactor = inferredFF
	}
	if facts.IsVirtual && facts.DeviceType == "" {
		facts.DeviceType = "vm"
	} else if facts.IsVirtual && (facts.DeviceType == "workstation" || facts.DeviceType == "server") {
		facts.DeviceType = "vm"
	}

	// Compute aggregate disk totals if not directly provided
	if facts.DiskTotalGB == 0 && len(facts.HardwareDetails.Volumes) > 0 {
		var totalGB, usedGB float64
		for _, v := range facts.HardwareDetails.Volumes {
			if v.TotalGB > 0 {
				totalGB += v.TotalGB
				usedGB += v.TotalGB - v.FreeGB
			}
		}
		if totalGB > 0 {
			facts.DiskTotalGB = round1(totalGB)
			if facts.DiskUsedPct == 0 {
				facts.DiskUsedPct = round1((usedGB / totalGB) * 100)
			}
		}
	} else if facts.DiskTotalGB == 0 && len(facts.HardwareDetails.PhysicalDisks) > 0 {
		var totalGB float64
		for _, d := range facts.HardwareDetails.PhysicalDisks {
			totalGB += d.SizeGB
		}
		facts.DiskTotalGB = round1(totalGB)
	}

	return facts
}

func firstFactString(facts map[string]any, keys ...string) string {
	for _, key := range keys {
		raw, ok := facts[key]
		if !ok || raw == nil {
			continue
		}
		if s, ok := raw.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func firstFactBool(facts map[string]any, keys ...string) bool {
	for _, key := range keys {
		raw, ok := facts[key]
		if !ok || raw == nil {
			continue
		}
		if b, ok := raw.(bool); ok {
			return b
		}
	}
	return false
}

func firstFactInt(facts map[string]any, keys ...string) int {
	for _, key := range keys {
		raw, ok := facts[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			if v > 0 {
				return v
			}
		case int64:
			if v > 0 {
				return int(v)
			}
		case float64:
			if v > 0 {
				return int(v)
			}
		}
	}
	return 0
}

func firstFactFloat(facts map[string]any, keys ...string) float64 {
	for _, key := range keys {
		raw, ok := facts[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if v > 0 {
				return v
			}
		case int:
			if v > 0 {
				return float64(v)
			}
		case int64:
			if v > 0 {
				return float64(v)
			}
		}
	}
	return 0
}

func extractHardwareDetails(facts map[string]any) HardwareDetails {
	var details HardwareDetails
	if raw, ok := facts["hardware_details"]; ok && raw != nil {
		if encoded, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(encoded, &details)
		}
	}
	return details
}

func inferDeviceType(observation observations.Observation, facts AssetFacts) string {
	vendorLower := strings.ToLower(facts.Vendor)
	osLower := strings.ToLower(facts.OSName)
	descrLower := strings.ToLower(facts.SysDescr)
	obsType := strings.ToLower(strings.TrimSpace(observation.Type))

	switch {
	case strings.Contains(vendorLower, "vmware") ||
		strings.Contains(vendorLower, "hyper-v") ||
		strings.Contains(vendorLower, "qemu") ||
		strings.Contains(vendorLower, "virtualbox") ||
		strings.Contains(vendorLower, "xen") ||
		strings.Contains(vendorLower, "parallels"):
		return "vm"
	case strings.Contains(descrLower, "printer") ||
		strings.Contains(descrLower, "laserjet") ||
		strings.Contains(descrLower, "officejet") ||
		vendorLower == "brother" || vendorLower == "canon" || vendorLower == "epson" || vendorLower == "xerox" || vendorLower == "ricoh" || vendorLower == "lexmark":
		return "printer"
	case vendorLower == "synology" || vendorLower == "qnap":
		return "storage"
	case vendorLower == "axis communications" || vendorLower == "hikvision" || vendorLower == "dahua":
		return "camera"
	case obsType == "snmp.system" ||
		vendorLower == "cisco" || vendorLower == "cisco meraki" || vendorLower == "ubiquiti" ||
		vendorLower == "mikrotik" || vendorLower == "juniper" || vendorLower == "aruba" ||
		vendorLower == "fortinet" || vendorLower == "palo alto networks" || vendorLower == "sonicwall" ||
		vendorLower == "watchguard" || vendorLower == "netgear" || vendorLower == "tp-link":
		return "network"
	case obsType == "winrm.windows_host" || obsType == "smb.host":
		if strings.Contains(osLower, "server") {
			return "server"
		}
		return "workstation"
	case obsType == "ad.computer":
		if observation.Facts != nil {
			if isDC, ok := observation.Facts["is_domain_controller"].(bool); ok && isDC {
				return "server"
			}
		}
		if strings.Contains(osLower, "server") {
			return "server"
		}
		return "workstation"
	case obsType == "ssh.host":
		if strings.Contains(osLower, "macos") || strings.Contains(osLower, "darwin") {
			return "workstation"
		}
		return "server"
	default:
		return ""
	}
}

func appendNormalizedIdentifier(target []Identifier, kind string, value string) []Identifier {
	if normalized := normalizeIdentifierValue(kind, value); normalized != "" {
		return append(target, Identifier{Kind: kind, Value: normalized})
	}

	return target
}

func observationWindow(observation observations.Observation) (time.Time, time.Time, *time.Time, *time.Time) {
	observedAt := observation.ObservedAt.UTC()
	firstSeen := observedAt
	lastSeen := observedAt
	var firstSeenPtr *time.Time
	var lastSeenPtr *time.Time

	if observation.Evidence != nil {
		if observation.Evidence.FirstSeen != nil && !observation.Evidence.FirstSeen.IsZero() {
			value := observation.Evidence.FirstSeen.UTC()
			firstSeen = value
			firstSeenPtr = &value
		}

		if observation.Evidence.LastSeen != nil && !observation.Evidence.LastSeen.IsZero() {
			value := observation.Evidence.LastSeen.UTC()
			lastSeen = value
			lastSeenPtr = &value
		}
	}

	if firstSeen.After(lastSeen) {
		firstSeen = lastSeen
		firstSeenPtr = &firstSeen
	}

	if firstSeenPtr == nil && !firstSeen.Equal(observedAt) {
		value := firstSeen
		firstSeenPtr = &value
	}

	if lastSeenPtr == nil && !lastSeen.Equal(observedAt) {
		value := lastSeen
		lastSeenPtr = &value
	}

	return firstSeen, lastSeen, firstSeenPtr, lastSeenPtr
}

func normalizeIdentifierValue(kind string, value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}

	switch kind {
	case IdentifierKindSystemUUID, IdentifierKindBIOSUUID, IdentifierKindADObjectGUID:
		if parsed, err := parseUUIDLike(value); err == nil {
			return parsed
		}
	}

	return value
}

func normalizeAddressValue(addressType string, value string) string {
	switch addressType {
	case AddressTypeIP:
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !addr.IsValid() {
			return ""
		}

		return addr.String()
	case AddressTypeMAC:
		parsed, err := net.ParseMAC(strings.TrimSpace(value))
		if err != nil {
			return ""
		}

		return strings.ToLower(parsed.String())
	default:
		return strings.TrimSpace(strings.ToLower(value))
	}
}

func parseUUIDLike(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if len(value) == 32 && !strings.Contains(value, "-") {
		value = value[0:8] + "-" + value[8:12] + "-" + value[12:16] + "-" + value[16:20] + "-" + value[20:32]
	}

	parsed, err := netip.ParseAddr(value)
	if err == nil && parsed.IsValid() {
		return "", fmt.Errorf("uuid value is an ip address")
	}

	if len(value) != 36 {
		return "", fmt.Errorf("uuid value %q is invalid", value)
	}

	for i, ch := range value {
		switch i {
		case 8, 13, 18, 23:
			if ch != '-' {
				return "", fmt.Errorf("uuid value %q is invalid", value)
			}
		default:
			if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
				return "", fmt.Errorf("uuid value %q is invalid", value)
			}
		}
	}

	return value, nil
}

func dedupeIdentifiers(values []Identifier) []Identifier {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	result := make([]Identifier, 0, len(values))
	for _, value := range values {
		if value.Kind == "" || value.Value == "" {
			continue
		}

		key := value.Kind + "\x00" + value.Value
		if seen[key] {
			continue
		}

		seen[key] = true
		result = append(result, value)
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}

		return result[i].Value < result[j].Value
	})

	return result
}

func dedupeAddresses(values []Address) []Address {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	result := make([]Address, 0, len(values))
	for _, value := range values {
		if value.Type == "" || value.Value == "" {
			continue
		}

		key := value.Type + "\x00" + value.Value
		if seen[key] {
			continue
		}

		seen[key] = true
		result = append(result, value)
	}

	sort.Slice(result, func(i, j int) bool {
		if result[i].Type != result[j].Type {
			return result[i].Type < result[j].Type
		}

		return result[i].Value < result[j].Value
	})

	return result
}

func isStrongKind(kind string) bool {
	switch strings.TrimSpace(kind) {
	case IdentifierKindSerialNumber, IdentifierKindSystemUUID, IdentifierKindBIOSUUID, IdentifierKindSNMPEngineID, IdentifierKindSSHHostKeyFingerprint, IdentifierKindADObjectGUID:
		return true
	default:
		return false
	}
}

func optionalStringPointer(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}

	return &trimmed
}

func observationConfidence(observation observations.Observation) float64 {
	if observation.Evidence == nil {
		return 0
	}

	return observation.Evidence.Confidence
}

func observationSourceProtocol(observation observations.Observation) string {
	if observation.Evidence == nil {
		return ""
	}

	return strings.TrimSpace(strings.ToLower(observation.Evidence.SourceProtocol))
}
