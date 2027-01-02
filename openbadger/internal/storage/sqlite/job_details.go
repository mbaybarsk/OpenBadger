package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
)

var ErrJobNotFound = errors.New("job not found")

type JobSummaryCounts struct {
	AssetCount       int
	ObservationCount int
}

type JobDiscoveredAsset struct {
	AssetID     string
	DisplayName string
	PrimaryIP   string
	PrimaryMAC  string
	Vendor      string
	Model       string
	OSName      string
	OSVersion   string
	DeviceType  string
	Provisional bool
	Protocols   []string
	Summary     string
}

type JobFinding struct {
	ObservationID   string
	AssetID         string
	IP              string
	MAC             string
	Hostname        string
	Protocol        string
	ObservationType string
	Details         string
	ObservedAt      time.Time
}

type JobDetail struct {
	Job              Job
	Duration         time.Duration
	ObservationCount int
	Protocols        []string
	Assets           []JobDiscoveredAsset
	Findings         []JobFinding
}

func (r *Repository) JobSummaryCounts(ctx context.Context, jobIDs []string) (map[string]JobSummaryCounts, error) {
	if r == nil || r.db == nil {
		return nil, fmt.Errorf("repository database is required")
	}
	result := make(map[string]JobSummaryCounts, len(jobIDs))
	if len(jobIDs) == 0 {
		return result, nil
	}

	placeholders := make([]string, len(jobIDs))
	args := make([]any, len(jobIDs))
	for i, id := range jobIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	inClause := strings.Join(placeholders, ",")

	obsRows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT job_id, COUNT(*)
		FROM observations
		WHERE job_id IN (%s)
		GROUP BY job_id
	`, inClause), args...)
	if err != nil {
		return nil, fmt.Errorf("count job observations: %w", err)
	}
	defer obsRows.Close()
	for obsRows.Next() {
		var jobID string
		var count int
		if err := obsRows.Scan(&jobID, &count); err != nil {
			return nil, fmt.Errorf("scan job observation count: %w", err)
		}
		c := result[jobID]
		c.ObservationCount = count
		result[jobID] = c
	}
	if err := obsRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate job observation counts: %w", err)
	}

	assetRows, err := r.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT job_id, COUNT(DISTINCT asset_id)
		FROM sightings
		WHERE job_id IN (%s)
		GROUP BY job_id
	`, inClause), args...)
	if err != nil {
		return nil, fmt.Errorf("count job assets: %w", err)
	}
	defer assetRows.Close()
	for assetRows.Next() {
		var jobID string
		var count int
		if err := assetRows.Scan(&jobID, &count); err != nil {
			return nil, fmt.Errorf("scan job asset count: %w", err)
		}
		c := result[jobID]
		c.AssetCount = count
		result[jobID] = c
	}
	if err := assetRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate job asset counts: %w", err)
	}

	return result, nil
}

func (r *Repository) GetJobDetail(ctx context.Context, jobID string) (JobDetail, error) {
	if r == nil || r.db == nil {
		return JobDetail{}, fmt.Errorf("repository database is required")
	}

	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return JobDetail{}, fmt.Errorf("job id is required")
	}

	job, err := scanJob(r.db.QueryRowContext(ctx, `
		SELECT id, site_id, kind, capability, payload, status, error_summary, created_at, started_at, completed_at, updated_at
		FROM jobs
		WHERE id = ?
	`, jobID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return JobDetail{}, ErrJobNotFound
		}
		return JobDetail{}, fmt.Errorf("get job: %w", err)
	}
	job.Payload, err = r.decryptJSONPayload(job.Payload)
	if err != nil {
		return JobDetail{}, err
	}

	detail := JobDetail{Job: job}
	if job.StartedAt != nil && job.CompletedAt != nil && !job.CompletedAt.Before(*job.StartedAt) {
		detail.Duration = job.CompletedAt.Sub(*job.StartedAt)
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT
			o.observation_id,
			o.type,
			o.observed_at,
			o.payload,
			COALESCE(s.asset_id, ''),
			COALESCE(s.source_protocol, ''),
			COALESCE(a.provisional, 1),
			COALESCE(a.vendor, ''),
			COALESCE(a.model, ''),
			COALESCE(a.os_name, ''),
			COALESCE(a.os_version, ''),
			COALESCE(a.device_type, ''),
			COALESCE(a.sys_descr, '')
		FROM observations AS o
		LEFT JOIN sightings AS s ON s.observation_id = o.observation_id
		LEFT JOIN assets AS a ON a.asset_id = s.asset_id
		WHERE o.job_id = ?
		ORDER BY o.observed_at ASC, o.observation_id ASC
	`, jobID)
	if err != nil {
		return JobDetail{}, fmt.Errorf("list job observations: %w", err)
	}
	defer rows.Close()

	protoSet := make(map[string]struct{})
	assetMap := make(map[string]*JobDiscoveredAsset)
	assetProtos := make(map[string]map[string]struct{})
	assetOrder := make([]string, 0)

	for rows.Next() {
		var obsID, obsType, observedRaw, payloadRaw, assetID, sourceProto string
		var provisionalInt int
		var vendor, model, osName, osVersion, deviceType, sysDescr string

		if err := rows.Scan(
			&obsID,
			&obsType,
			&observedRaw,
			&payloadRaw,
			&assetID,
			&sourceProto,
			&provisionalInt,
			&vendor,
			&model,
			&osName,
			&osVersion,
			&deviceType,
			&sysDescr,
		); err != nil {
			return JobDetail{}, fmt.Errorf("scan job observation: %w", err)
		}

		observedAt, _ := parseTime(observedRaw)

		var obs observations.Observation
		_ = json.Unmarshal([]byte(payloadRaw), &obs)

		ip := extractObservationIP(obs)
		mac := extractObservationMAC(obs)
		hostname := extractObservationHostname(obs)
		proto := strings.TrimSpace(sourceProto)
		if proto == "" && obs.Evidence != nil {
			proto = strings.TrimSpace(obs.Evidence.SourceProtocol)
		}
		if proto == "" && obs.Emitter != nil {
			proto = strings.TrimSpace(obs.Emitter.Capability)
		}
		if proto != "" {
			protoSet[strings.ToLower(proto)] = struct{}{}
		}

		summary := summarizeObservationFacts(obs)

		detail.Findings = append(detail.Findings, JobFinding{
			ObservationID:   obsID,
			AssetID:         assetID,
			IP:              ip,
			MAC:             mac,
			Hostname:        hostname,
			Protocol:        proto,
			ObservationType: obsType,
			Details:         summary,
			ObservedAt:      observedAt,
		})

		if assetID != "" {
			entry, exists := assetMap[assetID]
			if !exists {
				entry = &JobDiscoveredAsset{
					AssetID:     assetID,
					Vendor:      vendor,
					Model:       model,
					OSName:      osName,
					OSVersion:   osVersion,
					DeviceType:  deviceType,
					Provisional: provisionalInt != 0,
					Summary:     sysDescr,
				}
				assetMap[assetID] = entry
				assetProtos[assetID] = make(map[string]struct{})
				assetOrder = append(assetOrder, assetID)
			}
			if entry.PrimaryIP == "" && ip != "" {
				entry.PrimaryIP = ip
			}
			if entry.PrimaryMAC == "" && mac != "" {
				entry.PrimaryMAC = mac
			}
			if entry.DisplayName == "" && hostname != "" {
				entry.DisplayName = hostname
			}
			if entry.Summary == "" && summary != "" {
				entry.Summary = summary
			}
			if proto != "" {
				assetProtos[assetID][strings.ToLower(proto)] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return JobDetail{}, fmt.Errorf("iterate job observations: %w", err)
	}

	detail.ObservationCount = len(detail.Findings)

	for p := range protoSet {
		detail.Protocols = append(detail.Protocols, p)
	}
	sort.Strings(detail.Protocols)

	for _, id := range assetOrder {
		entry := assetMap[id]
		if entry.DisplayName == "" {
			if entry.PrimaryIP != "" {
				entry.DisplayName = entry.PrimaryIP
			} else if entry.PrimaryMAC != "" {
				entry.DisplayName = entry.PrimaryMAC
			} else {
				entry.DisplayName = id
			}
		}
		for p := range assetProtos[id] {
			entry.Protocols = append(entry.Protocols, p)
		}
		sort.Strings(entry.Protocols)
		detail.Assets = append(detail.Assets, *entry)
	}

	sort.Slice(detail.Assets, func(i, j int) bool {
		if detail.Assets[i].PrimaryIP != detail.Assets[j].PrimaryIP {
			return detail.Assets[i].PrimaryIP < detail.Assets[j].PrimaryIP
		}
		return detail.Assets[i].DisplayName < detail.Assets[j].DisplayName
	})

	return detail, nil
}

func extractObservationIP(obs observations.Observation) string {
	if obs.Target != nil && strings.TrimSpace(obs.Target.IP) != "" {
		return strings.TrimSpace(obs.Target.IP)
	}
	if obs.Addresses != nil && len(obs.Addresses.IPAddresses) > 0 {
		return strings.TrimSpace(obs.Addresses.IPAddresses[0])
	}
	return ""
}

func extractObservationMAC(obs observations.Observation) string {
	if obs.Identifiers != nil && len(obs.Identifiers.MACAddresses) > 0 {
		return strings.TrimSpace(obs.Identifiers.MACAddresses[0])
	}
	return ""
}

func extractObservationHostname(obs observations.Observation) string {
	if obs.Identifiers != nil {
		if len(obs.Identifiers.Hostnames) > 0 && strings.TrimSpace(obs.Identifiers.Hostnames[0]) != "" {
			return strings.TrimSpace(obs.Identifiers.Hostnames[0])
		}
		if strings.TrimSpace(obs.Identifiers.FQDN) != "" {
			return strings.TrimSpace(obs.Identifiers.FQDN)
		}
	}
	if obs.Target != nil && strings.TrimSpace(obs.Target.Hostname) != "" {
		return strings.TrimSpace(obs.Target.Hostname)
	}
	return ""
}

func summarizeObservationFacts(obs observations.Observation) string {
	if len(obs.Facts) == 0 {
		return ""
	}
	var parts []string

	if rtt, ok := obs.Facts["rtt_ms"]; ok {
		if f, ok := rtt.(float64); ok {
			parts = append(parts, fmt.Sprintf("RTT %.1f ms", f))
		}
	}
	if ttl, ok := obs.Facts["ttl"]; ok {
		if f, ok := ttl.(float64); ok && f > 0 {
			parts = append(parts, fmt.Sprintf("TTL %d", int(f)))
		}
	}
	if portsRaw, ok := obs.Facts["open_ports"]; ok {
		if list, ok := portsRaw.([]any); ok && len(list) > 0 {
			pStrs := make([]string, 0, len(list))
			for _, item := range list {
				if f, ok := item.(float64); ok {
					pStrs = append(pStrs, strconv.Itoa(int(f)))
				}
			}
			if len(pStrs) > 0 {
				parts = append(parts, "Ports: "+strings.Join(pStrs, ", "))
			}
		}
	}
	if title := factString(obs.Facts, "http_title"); title != "" {
		parts = append(parts, "Title: "+title)
	}
	if server := factString(obs.Facts, "http_server"); server != "" {
		parts = append(parts, "Server: "+server)
	}
	if cn := factString(obs.Facts, "tls_cn"); cn != "" {
		parts = append(parts, "TLS CN: "+cn)
	}
	if banner := factString(obs.Facts, "ssh_banner"); banner != "" {
		parts = append(parts, banner)
	}
	if ssdp := factString(obs.Facts, "ssdp_server"); ssdp != "" {
		parts = append(parts, "SSDP: "+ssdp)
	}
	if osName := factString(obs.Facts, "os_pretty_name", "os_name"); osName != "" {
		osVer := factString(obs.Facts, "os_version", "build_number")
		if osVer != "" && !strings.Contains(strings.ToLower(osName), strings.ToLower(osVer)) {
			parts = append(parts, osName+" "+osVer)
		} else {
			parts = append(parts, osName)
		}
	}
	if vendor := factString(obs.Facts, "vendor", "manufacturer"); vendor != "" {
		model := factString(obs.Facts, "model")
		if model != "" {
			parts = append(parts, vendor+" "+model)
		} else {
			parts = append(parts, vendor)
		}
	}
	if domain := factString(obs.Facts, "domain"); domain != "" {
		parts = append(parts, "Domain: "+domain)
	}
	if ou := factString(obs.Facts, "ad_ou"); ou != "" {
		parts = append(parts, "OU: "+ou)
	}
	if isDC, ok := obs.Facts["is_domain_controller"].(bool); ok && isDC {
		parts = append(parts, "Domain Controller")
	}
	if enabled, ok := obs.Facts["ad_enabled"].(bool); ok && !enabled {
		parts = append(parts, "Disabled")
	}
	if ptr := factString(obs.Facts, "ptr_fqdn", "ptr_hostname"); ptr != "" {
		parts = append(parts, "PTR: "+ptr)
	}
	if len(parts) == 0 {
		if descr := factString(obs.Facts, "sys_descr"); descr != "" {
			parts = append(parts, descr)
		}
	}

	joined := strings.Join(parts, " · ")
	if len(joined) > 220 {
		return joined[:220] + "…"
	}
	return joined
}

func factString(facts map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := facts[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}
