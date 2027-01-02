package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/config"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/mcp"
	"github.com/mbaybarsk/openbadger/internal/oui"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/targets"
	"github.com/mbaybarsk/openbadger/internal/version"
)

const openbadgerMCPInstructions = `OpenBadger is a local network discovery, hardware inventory, IPAM, L2/L3 topology, and compliance tool.
Use read-only tools to inspect discovered assets, compliance posture, topology links, switch ports, IPAM grids, alert events, jobs, sites, target ranges, schedules, and exports.
Admin-scoped tools allow triggering network discovery scans, updating asset governance metadata/tags, archiving/merging assets, acknowledging alerts, creating sites/target ranges, and toggling schedules.
Credential secrets and raw scan job payloads are never exposed.`

type mcpAssetSummary struct {
	AssetID         string     `json:"asset_id"`
	SiteID          string     `json:"site_id"`
	DisplayName     string     `json:"display_name"`
	Hostnames       []string   `json:"hostnames,omitempty"`
	FQDN            string     `json:"fqdn,omitempty"`
	IPAddresses     []string   `json:"ip_addresses,omitempty"`
	MACAddresses    []string   `json:"mac_addresses,omitempty"`
	Vendor          string     `json:"vendor,omitempty"`
	Model           string     `json:"model,omitempty"`
	OSName          string     `json:"os_name,omitempty"`
	OSVersion       string     `json:"os_version,omitempty"`
	DeviceType      string     `json:"device_type,omitempty"`
	Domain          string     `json:"domain,omitempty"`
	Architecture    string     `json:"architecture,omitempty"`
	SerialNumber    string     `json:"serial_number,omitempty"`
	Provisional     bool       `json:"provisional"`
	LifecycleStatus string     `json:"lifecycle_status"`
	Criticality     string     `json:"criticality"`
	Owner           string     `json:"owner,omitempty"`
	Department      string     `json:"department,omitempty"`
	Location        string     `json:"location,omitempty"`
	Tags            []string   `json:"tags,omitempty"`
	Notes           string     `json:"notes,omitempty"`
	ArchivedAt      *time.Time `json:"archived_at,omitempty"`
	FirstSeen       time.Time  `json:"first_seen"`
	LastSeen        time.Time  `json:"last_seen"`
}

type mcpJobSummary struct {
	ID               string          `json:"id"`
	SiteID           string          `json:"site_id"`
	Kind             string          `json:"kind"`
	Capability       string          `json:"capability"`
	Status           jobtypes.Status `json:"status"`
	Targets          string          `json:"targets,omitempty"`
	ErrorSummary     string          `json:"error_summary,omitempty"`
	AssetCount       int             `json:"asset_count"`
	ObservationCount int             `json:"observation_count"`
	CreatedAt        time.Time       `json:"created_at"`
	StartedAt        *time.Time      `json:"started_at,omitempty"`
	CompletedAt      *time.Time      `json:"completed_at,omitempty"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

type mcpJobDetail struct {
	Job              mcpJobSummary               `json:"job"`
	DurationMS       int64                       `json:"duration_ms"`
	ObservationCount int                         `json:"observation_count"`
	Protocols        []string                    `json:"protocols,omitempty"`
	Assets           []sqlite.JobDiscoveredAsset `json:"assets,omitempty"`
	Findings         []sqlite.JobFinding         `json:"findings,omitempty"`
}

func summarizeAssetForMCP(item sqlite.AssetListItem) mcpAssetSummary {
	a := item.Asset
	return mcpAssetSummary{
		AssetID:         a.ID,
		SiteID:          a.SiteID,
		DisplayName:     assetItemDisplayName(item),
		Hostnames:       item.Hostnames,
		FQDN:            item.FQDN,
		IPAddresses:     item.IPAddresses,
		MACAddresses:    item.MACAddresses,
		Vendor:          a.Vendor,
		Model:           a.Model,
		OSName:          a.OSName,
		OSVersion:       a.OSVersion,
		DeviceType:      a.DeviceType,
		Domain:          a.Domain,
		Architecture:    a.Architecture,
		SerialNumber:    item.SerialNumber,
		Provisional:     a.Provisional,
		LifecycleStatus: a.LifecycleStatus,
		Criticality:     a.Criticality,
		Owner:           a.Owner,
		Department:      a.Department,
		Location:        a.Location,
		Tags:            a.Tags,
		Notes:           a.Notes,
		ArchivedAt:      a.ArchivedAt,
		FirstSeen:       a.FirstSeen,
		LastSeen:        a.LastSeen,
	}
}

// sanitizeJobForMCP intentionally omits job.Payload so embedded credentials
// (SNMP communities, SSH/WinRM/AD passwords, private keys) are never exposed.
func sanitizeJobForMCP(job jobtypes.Record, counts sqlite.JobSummaryCounts) mcpJobSummary {
	return mcpJobSummary{
		ID:               job.ID,
		SiteID:           job.SiteID,
		Kind:             job.Kind,
		Capability:       job.Capability,
		Status:           job.Status,
		Targets:          extractJobTargets(job.Payload),
		ErrorSummary:     job.ErrorSummary,
		AssetCount:       counts.AssetCount,
		ObservationCount: counts.ObservationCount,
		CreatedAt:        job.CreatedAt,
		StartedAt:        job.StartedAt,
		CompletedAt:      job.CompletedAt,
		UpdatedAt:        job.UpdatedAt,
	}
}

func mcpHTTPHandler(options HandlerOptions) http.Handler {
	srv := newOpenBadgerMCPServer(options)
	inner := srv.HTTPHandler(options.PublicURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := mcp.WithAdminAccess(r.Context(), apiHasAdminAccess(r.Context()))
		inner.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RunMCPStdio runs the OpenBadger MCP server directly over stdio backed by the
// local SQLite database (WAL mode permits concurrent access alongside the daemon).
// All logging must be directed to stderr; w carries only JSON-RPC frames.
func RunMCPStdio(ctx context.Context, cfg config.DatabaseConfig, encryptionKey string, readOnly bool, r io.Reader, w io.Writer, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	db, err := sqlite.Open(ctx, cfg.Path)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()

	if _, err := sqlite.ApplyMigrations(ctx, db, logger); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	var repoOpts sqlite.RepositoryOptions
	if key := strings.TrimSpace(encryptionKey); key != "" {
		secretBox, err := credentials.NewSecretBox(key)
		if err != nil {
			return fmt.Errorf("create credential secret box: %w", err)
		}
		repoOpts.SecretBox = secretBox
	}

	repository := sqlite.NewRepositoryWithOptions(db, repoOpts)
	alertSvc := newAlertService(repository, logger.With("component", "alerts"))
	assetSvc := newAssetService(repository)
	options := HandlerOptions{
		JobService:               newJobService(repository),
		ObservationService:       newObservationService(repository).WithEventRecorder(alertSvc),
		AssetService:             assetSvc,
		AlertService:             alertSvc,
		SiteService:              newSiteService(repository),
		TargetRangeService:       newTargetRangeService(repository),
		CredentialProfileService: newCredentialProfileService(repository),
		ScanProfileService:       newScanProfileService(repository),
		ScheduleService:          newScheduleService(repository),
		APITokenService:          newAPITokenService(repository),
		TopologyService:          newTopologyService(assetSvc, repository),
		BackupService:            newBackupService(repository, cfg.Path),
		MetricsStore:             repository,
	}

	srv := newOpenBadgerMCPServer(options)
	return srv.ServeStdio(mcp.WithAdminAccess(ctx, !readOnly), r, w)
}

func newOpenBadgerMCPServer(options HandlerOptions) *mcp.Server {
	srv := mcp.NewServer(
		mcp.ServerInfo{
			Name:    version.Name,
			Version: version.Version,
		},
		openbadgerMCPInstructions,
	)

	registerReadOnlyTools(srv, options)
	registerAdminTools(srv, options)
	registerResources(srv, options)
	registerPrompts(srv)

	return srv
}

func readOnlyAnnotations(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    mcp.BoolPtr(true),
		DestructiveHint: mcp.BoolPtr(false),
		IdempotentHint:  mcp.BoolPtr(true),
		OpenWorldHint:   mcp.BoolPtr(false),
	}
}

func writeAnnotations(title string, destructive, idempotent, openWorld bool) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    mcp.BoolPtr(false),
		DestructiveHint: mcp.BoolPtr(destructive),
		IdempotentHint:  mcp.BoolPtr(idempotent),
		OpenWorldHint:   mcp.BoolPtr(openWorld),
	}
}

func decodeToolArgs(raw json.RawMessage, target any) error {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	return json.Unmarshal(raw, target)
}

func registerReadOnlyTools(srv *mcp.Server, options HandlerOptions) {
	// 1. get_network_summary
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_network_summary",
			Description: "Get an overview summary of OpenBadger inventory, lifecycle/device-type/site breakdowns, scan job counts, unacknowledged alerts, observations, and schedules.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			Annotations: readOnlyAnnotations("Network Summary"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.MetricsStore != nil {
				stats, err := options.MetricsStore.CountMetricsStats(ctx, time.Now().UTC())
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{
					"version":                 version.Version,
					"generated_at":            time.Now().UTC(),
					"assets_total":            stats.AssetsTotal,
					"assets_archived":         stats.AssetsArchived,
					"assets_provisional":      stats.AssetsProvisional,
					"assets_verified":         stats.AssetsVerified,
					"assets_stale_30d":        stats.AssetsStale30d,
					"assets_by_lifecycle":     stats.AssetsByLifecycle,
					"assets_by_device_type":   stats.AssetsByDeviceType,
					"assets_by_site":          stats.AssetsBySite,
					"jobs_by_status":          stats.JobsByStatus,
					"unacknowledged_events":   stats.UnackEventsTotal,
					"observations_total":      stats.ObservationsTotal,
					"schedules_enabled_total": stats.SchedulesEnabledTotal,
				})
			}

			summary := map[string]any{
				"version":      version.Version,
				"generated_at": time.Now().UTC(),
			}
			if options.AssetService != nil {
				if assets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{IncludeArchived: true, Limit: 5000}); err == nil {
					active := 0
					archived := 0
					for _, item := range assets {
						if item.Asset.ArchivedAt != nil {
							archived++
						} else {
							active++
						}
					}
					summary["assets_total"] = active
					summary["assets_archived"] = archived
				}
			}
			if options.AlertService != nil {
				if count, err := options.AlertService.CountUnacknowledged(ctx); err == nil {
					summary["unacknowledged_events"] = count
				}
			}
			return mcp.JSONResult(summary)
		},
	})

	// 2. list_assets
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_assets",
			Description: "List and search discovered network assets with optional filters for site, keyword query, device type, lifecycle status, criticality, tag, provisional state, archived state, and staleness.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"site_id":          map[string]any{"type": "string", "description": "Filter by site ID (e.g. default)."},
					"query":            map[string]any{"type": "string", "description": "Case-insensitive search across hostname, FQDN, IP, MAC, vendor, model, OS, owner, location, serial, and tags."},
					"device_type":      map[string]any{"type": "string", "description": "Filter by device type (e.g. server, workstation, network, printer, vm, storage, camera, unknown)."},
					"lifecycle_status": map[string]any{"type": "string", "description": "Filter by lifecycle status (authorized, managed, unreviewed, retired)."},
					"criticality":      map[string]any{"type": "string", "description": "Filter by criticality (critical, high, medium, low)."},
					"tag":              map[string]any{"type": "string", "description": "Filter by exact tag (case-insensitive)."},
					"provisional":      map[string]any{"type": "boolean", "description": "Filter by provisional (true) or verified (false) status."},
					"include_archived": map[string]any{"type": "boolean", "description": "Include archived assets (default false)."},
					"stale_days":       map[string]any{"type": "integer", "description": "Only return assets not seen within this many days."},
					"limit":            map[string]any{"type": "integer", "description": "Maximum assets to return (default 50, max 500)."},
				},
			},
			Annotations: readOnlyAnnotations("List Assets"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				SiteID          string `json:"site_id"`
				Query           string `json:"query"`
				DeviceType      string `json:"device_type"`
				LifecycleStatus string `json:"lifecycle_status"`
				Criticality     string `json:"criticality"`
				Tag             string `json:"tag"`
				Provisional     *bool  `json:"provisional"`
				IncludeArchived bool   `json:"include_archived"`
				StaleDays       int    `json:"stale_days"`
				Limit           int    `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			limit := clampLimit(params.Limit, 50, 500)

			items, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{
				SiteID:          strings.TrimSpace(params.SiteID),
				IncludeArchived: params.IncludeArchived,
				Limit:           5000,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}

			query := strings.ToLower(strings.TrimSpace(params.Query))
			devType := strings.ToLower(strings.TrimSpace(params.DeviceType))
			lifecycle := strings.ToLower(strings.TrimSpace(params.LifecycleStatus))
			crit := strings.ToLower(strings.TrimSpace(params.Criticality))
			tag := strings.ToLower(strings.TrimSpace(params.Tag))
			var staleCutoff time.Time
			if params.StaleDays > 0 {
				staleCutoff = time.Now().UTC().Add(-time.Duration(params.StaleDays) * 24 * time.Hour)
			}

			matched := make([]mcpAssetSummary, 0, min(limit, len(items)))
			totalMatched := 0
			for _, item := range items {
				a := item.Asset
				if devType != "" && strings.ToLower(strings.TrimSpace(a.DeviceType)) != devType {
					continue
				}
				if lifecycle != "" && strings.ToLower(strings.TrimSpace(a.LifecycleStatus)) != lifecycle {
					continue
				}
				if crit != "" && strings.ToLower(strings.TrimSpace(a.Criticality)) != crit {
					continue
				}
				if params.Provisional != nil && a.Provisional != *params.Provisional {
					continue
				}
				if tag != "" && !hasTagFold(a.Tags, tag) {
					continue
				}
				if !staleCutoff.IsZero() && !a.LastSeen.Before(staleCutoff) {
					continue
				}
				if query != "" && !assetMatchesQuery(item, query) {
					continue
				}
				totalMatched++
				if len(matched) < limit {
					matched = append(matched, summarizeAssetForMCP(item))
				}
			}

			return mcp.JSONResult(map[string]any{
				"count":         len(matched),
				"total_matched": totalMatched,
				"assets":        matched,
			})
		},
	})

	// 3. get_asset
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_asset",
			Description: "Look up full details for a single asset by asset_id, IP address, MAC address, or hostname. Includes identifiers, addresses, sightings, events, and switch port bindings.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id": map[string]any{"type": "string", "description": "Exact asset UUID."},
					"ip":       map[string]any{"type": "string", "description": "IP address assigned to the asset."},
					"mac":      map[string]any{"type": "string", "description": "MAC address of the asset."},
					"hostname": map[string]any{"type": "string", "description": "Hostname or FQDN of the asset."},
				},
			},
			Annotations: readOnlyAnnotations("Get Asset Detail"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				AssetID  string `json:"asset_id"`
				IP       string `json:"ip"`
				MAC      string `json:"mac"`
				Hostname string `json:"hostname"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			assetID := strings.TrimSpace(params.AssetID)
			ip := strings.TrimSpace(params.IP)
			mac := normalizeTopoMAC(params.MAC)
			hostname := strings.ToLower(strings.TrimSpace(params.Hostname))

			if assetID == "" && ip == "" && mac == "" && hostname == "" {
				return mcp.ErrorResult("provide at least one of asset_id, ip, mac, or hostname"), nil
			}

			if assetID == "" {
				items, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{IncludeArchived: true, Limit: 5000})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				for _, item := range items {
					if ip != "" && containsExactTrim(item.IPAddresses, ip) {
						assetID = item.Asset.ID
						break
					}
					if mac != "" && containsMAC(item.MACAddresses, mac) {
						assetID = item.Asset.ID
						break
					}
					if hostname != "" && assetMatchesHostname(item, hostname) {
						assetID = item.Asset.ID
						break
					}
				}
				if assetID == "" {
					return mcp.ErrorResult("no matching asset found"), nil
				}
			}

			detail, err := options.AssetService.Detail(ctx, assetID)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}

			var switchPorts []SwitchPortBinding
			if options.TopologyService != nil {
				switchPorts = options.TopologyService.SwitchPortsForAsset(ctx, detail.Asset.ID, detail.Asset.SiteID)
			}

			return mcp.JSONResult(map[string]any{
				"asset":        detail.Asset,
				"identifiers":  detail.Identifiers,
				"addresses":    detail.Addresses,
				"sightings":    detail.Sightings,
				"events":       detail.Events,
				"switch_ports": switchPorts,
			})
		},
	})

	// 4. get_compliance_report
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_compliance_report",
			Description: "Generate the inventory completeness and governance compliance report (grade, verified/owner/reviewed/seen percentages, breakdowns, unreviewed and stale assets).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"site_id":    map[string]any{"type": "string", "description": "Optional site ID filter."},
					"stale_days": map[string]any{"type": "integer", "description": "Days without sighting before an asset is flagged stale (default 30, range 1-365)."},
				},
			},
			Annotations: readOnlyAnnotations("Compliance Report"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				SiteID    string `json:"site_id"`
				StaleDays int    `json:"stale_days"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			staleDays := params.StaleDays
			if staleDays < 1 || staleDays > 365 {
				staleDays = 30
			}
			siteID := strings.TrimSpace(params.SiteID)
			allAssets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{
				SiteID:          siteID,
				IncludeArchived: true,
				Limit:           5000,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			var events []sqlite.AssetEvent
			if options.AlertService != nil {
				events, _ = options.AlertService.ListEvents(ctx, sqlite.ListAssetEventsParams{SiteID: siteID, Limit: 30})
			}
			report := buildComplianceReport(allAssets, events, siteID, staleDays, time.Now().UTC())
			return mcp.JSONResult(report)
		},
	})

	// 5. get_topology
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_topology",
			Description: "Build the Layer 2/Layer 3 network topology graph including nodes, LLDP/CDP/FDB/ARP links, switch port bindings, and optional /24 subnet grouping fallback.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"site_id":                 map[string]any{"type": "string", "description": "Optional site ID filter."},
					"include_subnet_fallback": map[string]any{"type": "boolean", "description": "Group devices lacking SNMP L2/L3 edges under /24 subnet hubs (default true)."},
				},
			},
			Annotations: readOnlyAnnotations("Network Topology"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.TopologyService == nil {
				return mcp.ErrorResult("topology service unavailable"), nil
			}
			var params struct {
				SiteID                string `json:"site_id"`
				IncludeSubnetFallback *bool  `json:"include_subnet_fallback"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			includeFallback := true
			if params.IncludeSubnetFallback != nil {
				includeFallback = *params.IncludeSubnetFallback
			}
			graph, err := options.TopologyService.Build(ctx, strings.TrimSpace(params.SiteID), includeFallback)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(graph)
		},
	})

	// 6. get_ipam
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_ipam",
			Description: "Inspect subnet IP address utilization (active, offline, reserved, free) for a CIDR block or saved target range.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"cidr":               map[string]any{"type": "string", "description": "IPv4 subnet CIDR (e.g. 192.168.1.0/24)."},
					"range_id":           map[string]any{"type": "string", "description": "Saved target range UUID."},
					"site_id":            map[string]any{"type": "string", "description": "Optional site ID filter."},
					"online_hours":       map[string]any{"type": "integer", "description": "Threshold in hours for considering an IP active (default 24)."},
					"block":              map[string]any{"type": "integer", "description": "Zero-based /24 block index for subnets larger than /24 (default 0)."},
					"include_free_cells": map[string]any{"type": "boolean", "description": "Include free/unassigned IP entries in the returned cell list (default false to keep output concise)."},
				},
			},
			Annotations: readOnlyAnnotations("Subnet IPAM"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				CIDR             string `json:"cidr"`
				RangeID          string `json:"range_id"`
				SiteID           string `json:"site_id"`
				OnlineHours      int    `json:"online_hours"`
				Block            int    `json:"block"`
				IncludeFreeCells bool   `json:"include_free_cells"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			resp, err := buildIPAMView(ctx, options.AssetService, options.TargetRangeService, ipamQuery{
				RangeID:       strings.TrimSpace(params.RangeID),
				CIDR:          strings.TrimSpace(params.CIDR),
				SiteID:        strings.TrimSpace(params.SiteID),
				OnlineHours:   params.OnlineHours,
				SelectedBlock: params.Block,
			}, time.Now().UTC())
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if !params.IncludeFreeCells && resp.SelectedBlock >= 0 && resp.SelectedBlock < len(resp.Blocks) {
				filtered := make([]IPAMCell, 0, len(resp.Blocks[resp.SelectedBlock].Cells))
				for _, c := range resp.Blocks[resp.SelectedBlock].Cells {
					if c.Status != "free" {
						filtered = append(filtered, c)
					}
				}
				resp.Blocks[resp.SelectedBlock].Cells = filtered
			}
			return mcp.JSONResult(resp)
		},
	})

	// 7. list_events
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_events",
			Description: "List change and alert events (new devices, MAC/IP drift, SSH host key changes, critical assets offline).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"site_id":             map[string]any{"type": "string"},
					"asset_id":            map[string]any{"type": "string"},
					"event_type":          map[string]any{"type": "string", "description": "e.g. new_device, mac_ip_drift, ssh_host_key_changed, critical_asset_offline."},
					"severity":            map[string]any{"type": "string", "description": "e.g. info, warning, critical."},
					"unacknowledged_only": map[string]any{"type": "boolean"},
					"limit":               map[string]any{"type": "integer", "description": "Maximum events to return (default 50, max 500)."},
				},
			},
			Annotations: readOnlyAnnotations("List Alert Events"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AlertService == nil {
				return mcp.ErrorResult("alert service unavailable"), nil
			}
			var params struct {
				SiteID             string `json:"site_id"`
				AssetID            string `json:"asset_id"`
				EventType          string `json:"event_type"`
				Severity           string `json:"severity"`
				UnacknowledgedOnly bool   `json:"unacknowledged_only"`
				Limit              int    `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			limit := clampLimit(params.Limit, 50, 500)
			fetchLimit := limit
			if params.UnacknowledgedOnly && fetchLimit < 500 {
				fetchLimit = 500
			}
			events, err := options.AlertService.ListEvents(ctx, sqlite.ListAssetEventsParams{
				SiteID:    strings.TrimSpace(params.SiteID),
				AssetID:   strings.TrimSpace(params.AssetID),
				EventType: strings.TrimSpace(params.EventType),
				Severity:  strings.TrimSpace(params.Severity),
				Limit:     fetchLimit,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			if params.UnacknowledgedOnly {
				filtered := make([]sqlite.AssetEvent, 0, min(limit, len(events)))
				for _, evt := range events {
					if !evt.Acknowledged {
						filtered = append(filtered, evt)
						if len(filtered) >= limit {
							break
						}
					}
				}
				events = filtered
			}
			return mcp.JSONResult(map[string]any{"count": len(events), "events": events})
		},
	})

	// 8. list_jobs
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_jobs",
			Description: "List recent network discovery scan jobs with status, targets, and discovery counts (raw job payloads are redacted).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum jobs to return (default 25, max 200)."},
				},
			},
			Annotations: readOnlyAnnotations("List Scan Jobs"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.JobService == nil {
				return mcp.ErrorResult("job service unavailable"), nil
			}
			var params struct {
				Limit int `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			limit := clampLimit(params.Limit, 25, 200)
			jobs, err := options.JobService.List(ctx, limit)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			ids := make([]string, 0, len(jobs))
			for _, j := range jobs {
				ids = append(ids, j.ID)
			}
			counts, _ := options.JobService.SummaryCounts(ctx, ids)
			sanitized := make([]mcpJobSummary, 0, len(jobs))
			for _, j := range jobs {
				sanitized = append(sanitized, sanitizeJobForMCP(j, counts[j.ID]))
			}
			return mcp.JSONResult(map[string]any{"count": len(sanitized), "jobs": sanitized})
		},
	})

	// 9. get_job
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "get_job",
			Description: "Get sanitized details for a specific discovery job including discovered assets, protocols, and findings (raw job payloads are redacted).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id": map[string]any{"type": "string", "description": "Job UUID."},
				},
				"required": []string{"job_id"},
			},
			Annotations: readOnlyAnnotations("Get Scan Job Detail"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.JobService == nil {
				return mcp.ErrorResult("job service unavailable"), nil
			}
			var params struct {
				JobID string `json:"job_id"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			jobID := strings.TrimSpace(params.JobID)
			if jobID == "" {
				return mcp.ErrorResult("job_id is required"), nil
			}
			detail, err := options.JobService.Detail(ctx, jobID)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			counts := sqlite.JobSummaryCounts{
				AssetCount:       len(detail.Assets),
				ObservationCount: detail.ObservationCount,
			}
			return mcp.JSONResult(mcpJobDetail{
				Job:              sanitizeJobForMCP(detail.Job, counts),
				DurationMS:       detail.Duration.Milliseconds(),
				ObservationCount: detail.ObservationCount,
				Protocols:        detail.Protocols,
				Assets:           detail.Assets,
				Findings:         detail.Findings,
			})
		},
	})

	// 10. list_sites
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_sites",
			Description: "List logical sites/groups configured in OpenBadger.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			Annotations: readOnlyAnnotations("List Sites"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.SiteService == nil {
				return mcp.ErrorResult("site service unavailable"), nil
			}
			sites, err := options.SiteService.List(ctx)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"count": len(sites), "sites": sites})
		},
	})

	// 11. list_target_ranges
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_target_ranges",
			Description: "List saved network target CIDR ranges and exclusions.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum target ranges to return (default 100)."},
				},
			},
			Annotations: readOnlyAnnotations("List Target Ranges"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.TargetRangeService == nil {
				return mcp.ErrorResult("target range service unavailable"), nil
			}
			var params struct {
				Limit int `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			items, err := options.TargetRangeService.List(ctx, clampLimit(params.Limit, 100, 500))
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"count": len(items), "target_ranges": items})
		},
	})

	// 12. list_schedules
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_schedules",
			Description: "List recurring cron discovery schedules.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum schedules to return (default 100)."},
				},
			},
			Annotations: readOnlyAnnotations("List Schedules"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.ScheduleService == nil {
				return mcp.ErrorResult("schedule service unavailable"), nil
			}
			var params struct {
				Limit int `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			items, err := options.ScheduleService.List(ctx, clampLimit(params.Limit, 100, 500))
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"count": len(items), "schedules": items})
		},
	})

	// 13. list_scan_profiles
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_scan_profiles",
			Description: "List reusable scan profiles.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum scan profiles to return (default 100)."},
				},
			},
			Annotations: readOnlyAnnotations("List Scan Profiles"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.ScanProfileService == nil {
				return mcp.ErrorResult("scan profile service unavailable"), nil
			}
			var params struct {
				Limit int `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			items, err := options.ScanProfileService.List(ctx, clampLimit(params.Limit, 100, 500))
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"count": len(items), "scan_profiles": items})
		},
	})

	// 14. list_credential_profiles
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "list_credential_profiles",
			Description: "List saved credential profile metadata (names, IDs, protocols, usernames) with all secrets redacted.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum credential profiles to return (default 100)."},
				},
			},
			Annotations: readOnlyAnnotations("List Credential Profiles"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.CredentialProfileService == nil {
				return mcp.ErrorResult("credential profile service unavailable"), nil
			}
			var params struct {
				Limit int `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			items, err := options.CredentialProfileService.List(ctx, clampLimit(params.Limit, 100, 500))
			if err != nil {
				msg := err.Error()
				if strings.Contains(strings.ToLower(msg), "decrypt") || strings.Contains(strings.ToLower(msg), "secret box") {
					msg += " (set OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY to inspect encrypted credential profile metadata in direct stdio mode)"
				}
				return mcp.ErrorResult(msg), nil
			}
			sanitized := make([]credentials.Profile, 0, len(items))
			for _, item := range items {
				sanitized = append(sanitized, item.Sanitized())
			}
			return mcp.JSONResult(map[string]any{"count": len(sanitized), "credential_profiles": sanitized})
		},
	})

	// 15. lookup_oui
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "lookup_oui",
			Description: "Resolve a MAC address to its hardware vendor using OpenBadger's offline IEEE OUI database.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mac": map[string]any{"type": "string", "description": "MAC address in colon, hyphen, or Cisco dot notation."},
				},
				"required": []string{"mac"},
			},
			Annotations: readOnlyAnnotations("Lookup MAC OUI Vendor"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			var params struct {
				MAC string `json:"mac"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			mac := strings.TrimSpace(params.MAC)
			if mac == "" {
				return mcp.ErrorResult("mac is required"), nil
			}
			vendor := oui.Lookup(mac)
			return mcp.JSONResult(map[string]any{
				"mac":    mac,
				"vendor": vendor,
				"found":  vendor != "",
			})
		},
	})

	// 16. detect_local_subnets
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "detect_local_subnets",
			Description: "Detect active local IPv4 subnets attached to the OpenBadger host interfaces.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			Annotations: readOnlyAnnotations("Detect Local Subnets"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			subnets := targets.DetectLocalSubnets()
			return mcp.JSONResult(map[string]any{"count": len(subnets), "subnets": subnets})
		},
	})

	// 17. export_inventory
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "export_inventory",
			Description: "Export the asset inventory in Ansible dynamic inventory JSON, standard CSV, or NetBox device-import CSV format.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"format":  map[string]any{"type": "string", "enum": []string{"ansible", "csv", "netbox_csv"}, "description": "Export format."},
					"site_id": map[string]any{"type": "string", "description": "Optional site ID filter."},
					"limit":   map[string]any{"type": "integer", "description": "Maximum assets to export (default 500, max 1000)."},
				},
				"required": []string{"format"},
			},
			Annotations: readOnlyAnnotations("Export Inventory"),
		},
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				Format string `json:"format"`
				SiteID string `json:"site_id"`
				Limit  int    `json:"limit"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			siteID := strings.TrimSpace(params.SiteID)
			limit := clampLimit(params.Limit, 500, 1000)

			switch strings.ToLower(strings.TrimSpace(params.Format)) {
			case "ansible":
				assets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{
					SiteID:          siteID,
					IncludeArchived: false,
					Limit:           limit,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(buildAnsibleInventory(assets))
			case "csv":
				data, err := options.AssetService.ExportCSV(ctx, siteID, limit)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.TextResult(string(data)), nil
			case "netbox_csv":
				assets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{
					SiteID:          siteID,
					IncludeArchived: false,
					Limit:           limit,
				})
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				data, err := renderNetBoxCSV(assets)
				if err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.TextResult(string(data)), nil
			default:
				return mcp.ErrorResult("format must be one of: ansible, csv, netbox_csv"), nil
			}
		},
	})
}

func registerAdminTools(srv *mcp.Server, options HandlerOptions) {
	// 18. start_scan
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "start_scan",
			Description: "Enqueue an active network discovery scan job (auto, icmp, arp, fingerprint, snmp, ssh, winrm, smb, or ad). Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target":                map[string]any{"type": "string", "description": "CIDR (192.168.1.0/24), IP range (192.168.1.10-50), single IP, or Domain Controller hostname for AD."},
					"capability":            map[string]any{"type": "string", "enum": []string{"auto", "icmp", "arp", "fingerprint", "snmp", "ssh", "winrm", "smb", "ad"}, "description": "Discovery protocol (default auto)."},
					"site_id":               map[string]any{"type": "string", "description": "Site ID (default: default)."},
					"exclusions":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "IPs, ranges, or CIDRs to exclude."},
					"credential_profile_id": map[string]any{"type": "string", "description": "Saved credential profile UUID (required for snmp/ssh/winrm/ad)."},
					"timeout_ms":            map[string]any{"type": "integer", "description": "Per-target timeout in milliseconds."},
					"ad_base_dn":            map[string]any{"type": "string", "description": "Optional Base DN override for AD scans."},
					"ad_security":           map[string]any{"type": "string", "description": "Optional AD transport security (ldaps, starttls, none)."},
					"ad_include_disabled":   map[string]any{"type": "boolean", "description": "Include disabled AD computer accounts."},
				},
			},
			Annotations: writeAnnotations("Start Discovery Scan", false, false, true),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.JobService == nil {
				return mcp.ErrorResult("job service unavailable"), nil
			}
			var params struct {
				Target              string   `json:"target"`
				Capability          string   `json:"capability"`
				SiteID              string   `json:"site_id"`
				Exclusions          []string `json:"exclusions"`
				CredentialProfileID string   `json:"credential_profile_id"`
				TimeoutMS           int      `json:"timeout_ms"`
				ADBaseDN            string   `json:"ad_base_dn"`
				ADSecurity          string   `json:"ad_security"`
				ADIncludeDisabled   bool     `json:"ad_include_disabled"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			capability := strings.ToLower(strings.TrimSpace(params.Capability))
			if capability == "" {
				capability = "auto"
			}
			siteID := strings.TrimSpace(params.SiteID)
			if siteID == "" {
				siteID = sqlite.DefaultSiteID
			}

			prepared, err := prepareDiscoveryJob(ctx, options.CredentialProfileService, discoveryRequest{
				Target:              params.Target,
				Capability:          capability,
				Exclusions:          params.Exclusions,
				TimeoutMS:           params.TimeoutMS,
				CredentialProfileID: params.CredentialProfileID,
				ADBaseDN:            params.ADBaseDN,
				ADSecurity:          params.ADSecurity,
				ADIncludeDisabled:   params.ADIncludeDisabled,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}

			job, err := options.JobService.CreateDebugJob(ctx, jobtypes.DebugCreateRequest{
				SiteID:     siteID,
				Kind:       "scan",
				Capability: prepared.Capability,
				Payload:    prepared.Payload,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}

			return mcp.JSONResult(map[string]any{
				"message": fmt.Sprintf("%s discovery queued for %s.", strings.ToUpper(prepared.Capability), prepared.TargetLabel),
				"job":     sanitizeJobForMCP(job, sqlite.JobSummaryCounts{}),
			})
		},
	})

	// 19. update_asset_metadata
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "update_asset_metadata",
			Description: "Update governance metadata for an asset (lifecycle_status, criticality, owner, department, location, tags, notes). Omitted fields preserve existing values. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id":         map[string]any{"type": "string", "description": "Asset UUID."},
					"lifecycle_status": map[string]any{"type": "string", "enum": []string{"authorized", "managed", "unreviewed", "retired"}},
					"criticality":      map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"}},
					"owner":            map[string]any{"type": "string"},
					"department":       map[string]any{"type": "string"},
					"location":         map[string]any{"type": "string"},
					"tags":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"notes":            map[string]any{"type": "string"},
				},
				"required": []string{"asset_id"},
			},
			Annotations: writeAnnotations("Update Asset Metadata", false, true, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				AssetID         string    `json:"asset_id"`
				LifecycleStatus *string   `json:"lifecycle_status"`
				Criticality     *string   `json:"criticality"`
				Owner           *string   `json:"owner"`
				Department      *string   `json:"department"`
				Location        *string   `json:"location"`
				Tags            *[]string `json:"tags"`
				Notes           *string   `json:"notes"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			assetID := strings.TrimSpace(params.AssetID)
			if assetID == "" {
				return mcp.ErrorResult("asset_id is required"), nil
			}

			existing, err := options.AssetService.Detail(ctx, assetID)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			a := existing.Asset
			update := sqlite.UpdateAssetMetadataParams{
				AssetID:         assetID,
				LifecycleStatus: a.LifecycleStatus,
				Criticality:     a.Criticality,
				Owner:           a.Owner,
				Department:      a.Department,
				Location:        a.Location,
				Tags:            append([]string(nil), a.Tags...),
				Notes:           a.Notes,
			}
			if params.LifecycleStatus != nil {
				update.LifecycleStatus = *params.LifecycleStatus
			}
			if params.Criticality != nil {
				update.Criticality = *params.Criticality
			}
			if params.Owner != nil {
				update.Owner = *params.Owner
			}
			if params.Department != nil {
				update.Department = *params.Department
			}
			if params.Location != nil {
				update.Location = *params.Location
			}
			if params.Tags != nil {
				update.Tags = append([]string(nil), (*params.Tags)...)
			}
			if params.Notes != nil {
				update.Notes = *params.Notes
			}

			updated, err := options.AssetService.UpdateMetadata(ctx, update)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(updated)
		},
	})

	// 20. update_asset_tag
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "update_asset_tag",
			Description: "Add or remove a single tag on an asset. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id": map[string]any{"type": "string", "description": "Asset UUID."},
					"tag":      map[string]any{"type": "string", "description": "Tag name."},
					"mode":     map[string]any{"type": "string", "enum": []string{"add", "remove"}, "description": "Operation mode (default add)."},
				},
				"required": []string{"asset_id", "tag"},
			},
			Annotations: writeAnnotations("Update Asset Tag", false, true, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				AssetID string `json:"asset_id"`
				Tag     string `json:"tag"`
				Mode    string `json:"mode"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			mode := strings.ToLower(strings.TrimSpace(params.Mode))
			if mode == "" {
				mode = "add"
			}
			updated, err := options.AssetService.UpdateTag(ctx, strings.TrimSpace(params.AssetID), strings.TrimSpace(params.Tag), mode)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(updated)
		},
	})

	// 21. archive_asset
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "archive_asset",
			Description: "Archive (default) or unarchive an asset. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"asset_id": map[string]any{"type": "string", "description": "Asset UUID."},
					"archived": map[string]any{"type": "boolean", "description": "true to archive, false to unarchive (default true)."},
				},
				"required": []string{"asset_id"},
			},
			Annotations: writeAnnotations("Archive or Unarchive Asset", true, true, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				AssetID  string `json:"asset_id"`
				Archived *bool  `json:"archived"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			assetID := strings.TrimSpace(params.AssetID)
			if assetID == "" {
				return mcp.ErrorResult("asset_id is required"), nil
			}
			archive := true
			if params.Archived != nil {
				archive = *params.Archived
			}
			if archive {
				if err := options.AssetService.Archive(ctx, assetID); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"asset_id": assetID, "archived": true})
			}
			if err := options.AssetService.Unarchive(ctx, assetID); err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"asset_id": assetID, "archived": false})
		},
	})

	// 22. merge_assets
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "merge_assets",
			Description: "Merge source_asset_id into target_asset_id, combining identifiers, addresses, sightings, and events. Destructive; requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_asset_id": map[string]any{"type": "string", "description": "Destination asset UUID to keep."},
					"source_asset_id": map[string]any{"type": "string", "description": "Duplicate asset UUID to merge and remove."},
				},
				"required": []string{"target_asset_id", "source_asset_id"},
			},
			Annotations: writeAnnotations("Merge Assets", true, false, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AssetService == nil {
				return mcp.ErrorResult("asset service unavailable"), nil
			}
			var params struct {
				TargetAssetID string `json:"target_asset_id"`
				SourceAssetID string `json:"source_asset_id"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			merged, err := options.AssetService.Merge(ctx, strings.TrimSpace(params.TargetAssetID), strings.TrimSpace(params.SourceAssetID))
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(merged)
		},
	})

	// 23. acknowledge_events
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "acknowledge_events",
			Description: "Acknowledge a single alert event by event_id or acknowledge all unacknowledged events. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"event_id":        map[string]any{"type": "string", "description": "Specific event UUID to acknowledge."},
					"acknowledge_all": map[string]any{"type": "boolean", "description": "Set true to acknowledge all unacknowledged events."},
				},
			},
			Annotations: writeAnnotations("Acknowledge Alert Events", false, true, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.AlertService == nil {
				return mcp.ErrorResult("alert service unavailable"), nil
			}
			var params struct {
				EventID        string `json:"event_id"`
				AcknowledgeAll bool   `json:"acknowledge_all"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if params.AcknowledgeAll {
				if err := options.AlertService.AcknowledgeAllEvents(ctx); err != nil {
					return mcp.ErrorResult(err.Error()), nil
				}
				return mcp.JSONResult(map[string]any{"acknowledged_all": true})
			}
			eventID := strings.TrimSpace(params.EventID)
			if eventID == "" {
				return mcp.ErrorResult("provide event_id or set acknowledge_all to true"), nil
			}
			if err := options.AlertService.AcknowledgeEvent(ctx, eventID); err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(map[string]any{"event_id": eventID, "acknowledged": true})
		},
	})

	// 24. create_site
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "create_site",
			Description: "Create a logical site/group for organizing subnets and assets. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":        map[string]any{"type": "string", "description": "Site display name."},
					"slug":        map[string]any{"type": "string", "description": "Optional URL-safe slug (auto-generated if omitted)."},
					"description": map[string]any{"type": "string", "description": "Optional description."},
				},
				"required": []string{"name"},
			},
			Annotations: writeAnnotations("Create Site", false, false, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.SiteService == nil {
				return mcp.ErrorResult("site service unavailable"), nil
			}
			var params sqlite.CreateSiteParams
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			site, err := options.SiteService.Create(ctx, params)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(site)
		},
	})

	// 25. create_target_range
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "create_target_range",
			Description: "Save a reusable network target CIDR range with optional exclusions. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":       map[string]any{"type": "string", "description": "Target range name."},
					"cidr":       map[string]any{"type": "string", "description": "CIDR block, IP range, or single IP."},
					"site_id":    map[string]any{"type": "string", "description": "Site ID (default: default)."},
					"exclusions": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional exclusion IPs/CIDRs."},
				},
				"required": []string{"name", "cidr"},
			},
			Annotations: writeAnnotations("Create Target Range", false, false, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.TargetRangeService == nil {
				return mcp.ErrorResult("target range service unavailable"), nil
			}
			var params struct {
				Name       string   `json:"name"`
				CIDR       string   `json:"cidr"`
				SiteID     string   `json:"site_id"`
				Exclusions []string `json:"exclusions"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			siteID := strings.TrimSpace(params.SiteID)
			if siteID == "" {
				siteID = sqlite.DefaultSiteID
			}
			cidr, err := targets.NormalizeCIDR(params.CIDR)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			exclusions, err := targets.NormalizeExclusions(params.Exclusions)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			record, err := options.TargetRangeService.Create(ctx, targets.CreateRequest{
				SiteID:     siteID,
				Name:       strings.TrimSpace(params.Name),
				CIDR:       cidr,
				Exclusions: exclusions,
			})
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(record)
		},
	})

	// 26. set_schedule_enabled
	srv.RegisterTool(mcp.ToolDef{
		Tool: mcp.Tool{
			Name:        "set_schedule_enabled",
			Description: "Enable or disable a recurring scan schedule. Requires admin scope.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"schedule_id": map[string]any{"type": "string", "description": "Schedule UUID."},
					"enabled":     map[string]any{"type": "boolean", "description": "true to enable, false to disable."},
				},
				"required": []string{"schedule_id", "enabled"},
			},
			Annotations: writeAnnotations("Toggle Schedule", false, true, false),
		},
		RequiresAdmin: true,
		Handler: func(ctx context.Context, args json.RawMessage) (mcp.CallToolResult, error) {
			if options.ScheduleService == nil {
				return mcp.ErrorResult("schedule service unavailable"), nil
			}
			var params struct {
				ScheduleID string `json:"schedule_id"`
				Enabled    *bool  `json:"enabled"`
			}
			if err := decodeToolArgs(args, &params); err != nil {
				return mcp.ErrorResult(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if params.Enabled == nil {
				return mcp.ErrorResult("enabled is required"), nil
			}
			record, err := options.ScheduleService.SetEnabled(ctx, strings.TrimSpace(params.ScheduleID), *params.Enabled)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			return mcp.JSONResult(record)
		},
	})
}

func registerResources(srv *mcp.Server, options HandlerOptions) {
	jsonResource := func(uri string, v any) (mcp.ResourceContents, error) {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return mcp.ResourceContents{}, err
		}
		return mcp.ResourceContents{
			URI:      uri,
			MIMEType: "application/json",
			Text:     string(data),
		}, nil
	}

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://summary",
			Name:        "Network Summary",
			Description: "Aggregate inventory, job, event, and schedule metrics.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.MetricsStore == nil {
				return mcp.ResourceContents{}, errors.New("metrics store unavailable")
			}
			stats, err := options.MetricsStore.CountMetricsStats(ctx, time.Now().UTC())
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, stats)
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://assets",
			Name:        "Discovered Assets",
			Description: "Current active asset inventory.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.AssetService == nil {
				return mcp.ResourceContents{}, errors.New("asset service unavailable")
			}
			items, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{Limit: 5000})
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			out := make([]mcpAssetSummary, 0, len(items))
			for _, item := range items {
				out = append(out, summarizeAssetForMCP(item))
			}
			return jsonResource(uri, map[string]any{"count": len(out), "assets": out})
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://compliance",
			Name:        "Compliance Report",
			Description: "Current inventory completeness and governance compliance report (30-day staleness window).",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.AssetService == nil {
				return mcp.ResourceContents{}, errors.New("asset service unavailable")
			}
			allAssets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{IncludeArchived: true, Limit: 5000})
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			var events []sqlite.AssetEvent
			if options.AlertService != nil {
				events, _ = options.AlertService.ListEvents(ctx, sqlite.ListAssetEventsParams{Limit: 30})
			}
			return jsonResource(uri, buildComplianceReport(allAssets, events, "", 30, time.Now().UTC()))
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://topology",
			Name:        "Network Topology",
			Description: "Current L2/L3 topology graph and switch port bindings.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.TopologyService == nil {
				return mcp.ResourceContents{}, errors.New("topology service unavailable")
			}
			graph, err := options.TopologyService.Build(ctx, "", true)
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, graph)
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://events",
			Name:        "Alert Events",
			Description: "Recent change and security alert events.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.AlertService == nil {
				return mcp.ResourceContents{}, errors.New("alert service unavailable")
			}
			events, err := options.AlertService.ListEvents(ctx, sqlite.ListAssetEventsParams{Limit: 100})
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, map[string]any{"count": len(events), "events": events})
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://sites",
			Name:        "Sites",
			Description: "Configured logical sites.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.SiteService == nil {
				return mcp.ResourceContents{}, errors.New("site service unavailable")
			}
			sites, err := options.SiteService.List(ctx)
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, map[string]any{"count": len(sites), "sites": sites})
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://jobs",
			Name:        "Scan Jobs",
			Description: "Recent sanitized discovery jobs.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.JobService == nil {
				return mcp.ResourceContents{}, errors.New("job service unavailable")
			}
			jobs, err := options.JobService.List(ctx, 50)
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			ids := make([]string, 0, len(jobs))
			for _, j := range jobs {
				ids = append(ids, j.ID)
			}
			counts, _ := options.JobService.SummaryCounts(ctx, ids)
			out := make([]mcpJobSummary, 0, len(jobs))
			for _, j := range jobs {
				out = append(out, sanitizeJobForMCP(j, counts[j.ID]))
			}
			return jsonResource(uri, map[string]any{"count": len(out), "jobs": out})
		},
	})

	srv.RegisterResource(mcp.ResourceDef{
		Resource: mcp.Resource{
			URI:         "openbadger://exports/ansible",
			Name:        "Ansible Dynamic Inventory",
			Description: "Active inventory formatted for Ansible dynamic inventory consumption.",
			MIMEType:    "application/json",
		},
		Handler: func(ctx context.Context, uri string) (mcp.ResourceContents, error) {
			if options.AssetService == nil {
				return mcp.ResourceContents{}, errors.New("asset service unavailable")
			}
			assets, err := options.AssetService.ListWithOptions(ctx, sqlite.ListAssetsParams{Limit: 5000})
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, buildAnsibleInventory(assets))
		},
	})

	// Resource templates
	srv.RegisterResourceTemplate(mcp.ResourceTemplateDef{
		Template: mcp.ResourceTemplate{
			URITemplate: "openbadger://assets/{asset_id}",
			Name:        "Asset Detail",
			Description: "Full detail for a specific asset UUID.",
			MIMEType:    "application/json",
		},
		Match: func(uri string) (map[string]string, bool) {
			if !strings.HasPrefix(uri, "openbadger://assets/") {
				return nil, false
			}
			id := strings.TrimPrefix(uri, "openbadger://assets/")
			if id == "" || strings.Contains(id, "/") {
				return nil, false
			}
			return map[string]string{"asset_id": id}, true
		},
		Handler: func(ctx context.Context, uri string, vars map[string]string) (mcp.ResourceContents, error) {
			if options.AssetService == nil {
				return mcp.ResourceContents{}, errors.New("asset service unavailable")
			}
			detail, err := options.AssetService.Detail(ctx, vars["asset_id"])
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, detail)
		},
	})

	srv.RegisterResourceTemplate(mcp.ResourceTemplateDef{
		Template: mcp.ResourceTemplate{
			URITemplate: "openbadger://jobs/{job_id}",
			Name:        "Scan Job Detail",
			Description: "Sanitized detail for a specific discovery job UUID.",
			MIMEType:    "application/json",
		},
		Match: func(uri string) (map[string]string, bool) {
			if !strings.HasPrefix(uri, "openbadger://jobs/") {
				return nil, false
			}
			id := strings.TrimPrefix(uri, "openbadger://jobs/")
			if id == "" || strings.Contains(id, "/") {
				return nil, false
			}
			return map[string]string{"job_id": id}, true
		},
		Handler: func(ctx context.Context, uri string, vars map[string]string) (mcp.ResourceContents, error) {
			if options.JobService == nil {
				return mcp.ResourceContents{}, errors.New("job service unavailable")
			}
			detail, err := options.JobService.Detail(ctx, vars["job_id"])
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, mcpJobDetail{
				Job:              sanitizeJobForMCP(detail.Job, sqlite.JobSummaryCounts{AssetCount: len(detail.Assets), ObservationCount: detail.ObservationCount}),
				DurationMS:       detail.Duration.Milliseconds(),
				ObservationCount: detail.ObservationCount,
				Protocols:        detail.Protocols,
				Assets:           detail.Assets,
				Findings:         detail.Findings,
			})
		},
	})

	srv.RegisterResourceTemplate(mcp.ResourceTemplateDef{
		Template: mcp.ResourceTemplate{
			URITemplate: "openbadger://ipam/{cidr}",
			Name:        "Subnet IPAM",
			Description: "IP utilization for an IPv4 CIDR (URL-encode slashes as %2F or pass directly, e.g. openbadger://ipam/192.168.1.0%2F24).",
			MIMEType:    "application/json",
		},
		Match: func(uri string) (map[string]string, bool) {
			if !strings.HasPrefix(uri, "openbadger://ipam/") {
				return nil, false
			}
			raw := strings.TrimPrefix(uri, "openbadger://ipam/")
			if raw == "" {
				return nil, false
			}
			cidr, err := url.PathUnescape(raw)
			if err != nil {
				cidr = raw
			}
			return map[string]string{"cidr": cidr}, true
		},
		Handler: func(ctx context.Context, uri string, vars map[string]string) (mcp.ResourceContents, error) {
			if options.AssetService == nil {
				return mcp.ResourceContents{}, errors.New("asset service unavailable")
			}
			resp, err := buildIPAMView(ctx, options.AssetService, options.TargetRangeService, ipamQuery{
				CIDR:        vars["cidr"],
				OnlineHours: 24,
			}, time.Now().UTC())
			if err != nil {
				return mcp.ResourceContents{}, err
			}
			return jsonResource(uri, resp)
		},
	})
}

func registerPrompts(srv *mcp.Server) {
	srv.RegisterPrompt(mcp.PromptDef{
		Prompt: mcp.Prompt{
			Name:        "network_overview",
			Description: "Summarize the current network inventory, topology, active subnets, and notable alerts.",
			Arguments: []mcp.PromptArgument{
				{Name: "site_id", Description: "Optional site ID to scope the summary.", Required: false},
			},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			siteClause := "across all sites"
			if site := strings.TrimSpace(args["site_id"]); site != "" {
				siteClause = fmt.Sprintf("for site %q", site)
			}
			return mcp.GetPromptResult{
				Description: "Executive network overview using OpenBadger tools.",
				Messages: []mcp.PromptMessage{{
					Role: "user",
					Content: mcp.ContentBlock{
						Type: "text",
						Text: fmt.Sprintf("Provide a concise network overview %s using OpenBadger. Call get_network_summary, list_assets, get_topology, and list_events (unacknowledged_only=true). Highlight device composition, switches/uplinks, unreviewed or provisional devices, and any open alerts.", siteClause),
					},
				}},
			}, nil
		},
	})

	srv.RegisterPrompt(mcp.PromptDef{
		Prompt: mcp.Prompt{
			Name:        "compliance_audit",
			Description: "Audit hardware inventory completeness, ownership, lifecycle authorization, and stale devices.",
			Arguments: []mcp.PromptArgument{
				{Name: "site_id", Description: "Optional site ID to audit.", Required: false},
				{Name: "stale_days", Description: "Optional staleness threshold in days (default 30).", Required: false},
			},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			stale := strings.TrimSpace(args["stale_days"])
			if stale == "" {
				stale = "30"
			}
			site := strings.TrimSpace(args["site_id"])
			scope := "all sites"
			if site != "" {
				scope = fmt.Sprintf("site %q", site)
			}
			return mcp.GetPromptResult{
				Description: "Compliance and governance audit.",
				Messages: []mcp.PromptMessage{{
					Role: "user",
					Content: mcp.ContentBlock{
						Type: "text",
						Text: fmt.Sprintf("Perform a hardware inventory compliance audit for %s with stale_days=%s. Call get_compliance_report and list_assets, then summarize the grade, verified/owner/reviewed percentages, unreviewed or stale devices requiring remediation, and prioritized next steps.", scope, stale),
					},
				}},
			}, nil
		},
	})

	srv.RegisterPrompt(mcp.PromptDef{
		Prompt: mcp.Prompt{
			Name:        "investigate_alerts",
			Description: "Triage unacknowledged OpenBadger alerts (new devices, MAC/IP drift, SSH host key changes, offline critical assets).",
			Arguments: []mcp.PromptArgument{
				{Name: "site_id", Description: "Optional site ID filter.", Required: false},
			},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			site := strings.TrimSpace(args["site_id"])
			extra := ""
			if site != "" {
				extra = fmt.Sprintf(" for site %q", site)
			}
			return mcp.GetPromptResult{
				Description: "Alert triage workflow.",
				Messages: []mcp.PromptMessage{{
					Role: "user",
					Content: mcp.ContentBlock{
						Type: "text",
						Text: fmt.Sprintf("Investigate unacknowledged OpenBadger alert events%s. Call list_events with unacknowledged_only=true, then call get_asset on affected assets to correlate MAC/vendor/OS/switch-port details and recommend which alerts are benign vs require action.", extra),
					},
				}},
			}, nil
		},
	})

	srv.RegisterPrompt(mcp.PromptDef{
		Prompt: mcp.Prompt{
			Name:        "investigate_asset",
			Description: "Deep-dive investigation of a specific device by IP, MAC, hostname, or asset ID.",
			Arguments: []mcp.PromptArgument{
				{Name: "query", Description: "IP address, MAC address, hostname, or asset UUID.", Required: true},
			},
		},
		Handler: func(ctx context.Context, args map[string]string) (mcp.GetPromptResult, error) {
			query := strings.TrimSpace(args["query"])
			if query == "" {
				return mcp.GetPromptResult{}, errors.New("query argument is required")
			}
			return mcp.GetPromptResult{
				Description: "Single-asset deep dive.",
				Messages: []mcp.PromptMessage{{
					Role: "user",
					Content: mcp.ContentBlock{
						Type: "text",
						Text: fmt.Sprintf("Investigate the network device matching %q in OpenBadger. Find it via list_assets or get_asset, inspect its identifiers, addresses, sightings, switch port bindings, and recent events, and summarize its identity, risk/governance posture, and connectivity.", query),
					},
				}},
			}, nil
		},
	})
}

func clampLimit(value, def, max int) int {
	if value <= 0 {
		return def
	}
	if value > max {
		return max
	}
	return value
}

func hasTagFold(tags []string, targetLower string) bool {
	for _, t := range tags {
		if strings.ToLower(strings.TrimSpace(t)) == targetLower {
			return true
		}
	}
	return false
}

func containsExactTrim(values []string, target string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) == target {
			return true
		}
	}
	return false
}

func containsMAC(values []string, normalizedMAC string) bool {
	for _, v := range values {
		if normalizeTopoMAC(v) == normalizedMAC {
			return true
		}
	}
	return false
}

func assetMatchesHostname(item sqlite.AssetListItem, targetLower string) bool {
	if strings.ToLower(strings.TrimSpace(item.FQDN)) == targetLower {
		return true
	}
	for _, h := range item.Hostnames {
		hLower := strings.ToLower(strings.TrimSpace(h))
		if hLower == targetLower {
			return true
		}
		if short, _, ok := strings.Cut(hLower, "."); ok && short == targetLower {
			return true
		}
	}
	return false
}

func assetMatchesQuery(item sqlite.AssetListItem, queryLower string) bool {
	a := item.Asset
	fields := []string{
		a.ID, a.Vendor, a.Model, a.OSName, a.OSVersion, a.DeviceType,
		a.Domain, a.Owner, a.Department, a.Location, a.Notes,
		item.FQDN, item.SerialNumber, item.SystemUUID, item.BIOSUUID,
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), queryLower) {
			return true
		}
	}
	for _, slice := range [][]string{item.Hostnames, item.IPAddresses, item.MACAddresses, a.Tags} {
		for _, v := range slice {
			if strings.Contains(strings.ToLower(v), queryLower) {
				return true
			}
		}
	}
	return false
}
