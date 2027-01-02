package ad

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/observations"
)

type NormalizeContext struct {
	SiteID            string
	JobID             string
	NodeKind          string
	NodeID            string
	NodeName          string
	Version           string
	Server            string
	Port              int
	ObservedAt        time.Time
	CredentialProfile string
}

func NormalizeObservations(ctx NormalizeContext, result Result) ([]observations.Observation, error) {
	if strings.TrimSpace(ctx.SiteID) == "" {
		return nil, fmt.Errorf("ad observation site id is required")
	}
	if strings.TrimSpace(ctx.NodeID) == "" {
		return nil, fmt.Errorf("ad observation node id is required")
	}
	if ctx.ObservedAt.IsZero() {
		return nil, fmt.Errorf("ad observation observed_at is required")
	}

	observedAt := ctx.ObservedAt.UTC().Truncate(time.Second)
	server := strings.TrimSpace(ctx.Server)
	if server == "" {
		server = strings.TrimSpace(result.Server)
	}
	port := ctx.Port
	if port <= 0 {
		port = result.Port
	}
	if port <= 0 {
		port = credentials.DefaultADPort(0, credentials.ADSecurityLDAPS)
	}

	out := make([]observations.Observation, 0, len(result.Computers))
	for _, comp := range result.Computers {
		hostnameRaw := strings.TrimSpace(comp.Hostname)
		fqdn := strings.ToLower(strings.Trim(strings.TrimSpace(comp.FQDN), "."))
		hostname := normalizeHostname(hostnameRaw)
		if hostname == "" && fqdn != "" {
			hostname = normalizeHostname(fqdn)
		}
		if !strings.Contains(fqdn, ".") {
			fqdn = ""
		}

		// Filter strictly to valid literal IPs belonging to the computer itself (never the DC).
		ips := filterValidIPs(comp.IPAddresses)

		guid := strings.ToLower(strings.TrimSpace(comp.ObjectGUID))
		if hostname == "" && fqdn == "" && guid == "" && len(ips) == 0 {
			continue
		}

		identifiers := &observations.Identifiers{}
		if hostname != "" {
			identifiers.Hostnames = []string{hostname}
		}
		if fqdn != "" {
			identifiers.FQDN = fqdn
		}
		if guid != "" {
			identifiers.ADObjectGUID = guid
		}

		var addresses *observations.Addresses
		if len(ips) > 0 {
			addresses = &observations.Addresses{IPAddresses: ips}
		}

		targetInput := fqdn
		if targetInput == "" {
			targetInput = hostname
		}
		if targetInput == "" {
			targetInput = comp.SAMAccountName
		}

		target := &observations.Target{
			Input:    targetInput,
			Hostname: hostname,
			Protocol: "ad",
			Port:     port,
		}
		if len(ips) > 0 {
			target.IP = ips[0]
		}

		facts := map[string]any{
			"ad_enabled":           comp.Enabled,
			"is_domain_controller": comp.IsDomainController,
		}
		if hostnameRaw != "" {
			facts["hostname"] = hostnameRaw
		} else if hostname != "" {
			facts["hostname"] = hostname
		}
		if fqdn != "" {
			facts["fqdn"] = fqdn
		}
		if d := strings.TrimSpace(comp.Domain); d != "" {
			facts["domain"] = d
		} else if d := strings.TrimSpace(result.Domain); d != "" {
			facts["domain"] = d
		}
		if v := strings.TrimSpace(comp.OSName); v != "" {
			facts["os_name"] = v
		}
		if v := strings.TrimSpace(comp.OSVersion); v != "" {
			facts["os_version"] = v
		}
		if v := strings.TrimSpace(comp.Description); v != "" {
			facts["sys_descr"] = v
		}
		if deviceType := inferADDeviceType(comp); deviceType != "" {
			facts["device_type"] = deviceType
		}
		if v := strings.TrimSpace(comp.DistinguishedName); v != "" {
			facts["ad_dn"] = v
		}
		if v := strings.TrimSpace(comp.OU); v != "" {
			facts["ad_ou"] = v
		}
		if v := strings.TrimSpace(comp.SAMAccountName); v != "" {
			facts["ad_sam_account_name"] = v
		}
		if v := strings.TrimSpace(comp.Location); v != "" {
			facts["ad_location"] = v
		}
		if v := strings.TrimSpace(comp.ManagedBy); v != "" {
			facts["ad_managed_by"] = v
		}
		if comp.LastLogon != nil && !comp.LastLogon.IsZero() {
			facts["ad_last_logon"] = comp.LastLogon.UTC().Format(time.RFC3339)
		}
		if comp.CreatedAt != nil && !comp.CreatedAt.IsZero() {
			facts["ad_created_at"] = comp.CreatedAt.UTC().Format(time.RFC3339)
		}
		if server != "" {
			facts["ad_server"] = server
		}

		confidence := 0.85
		if guid != "" {
			confidence = 0.95
		}

		out = append(out, observations.Observation{
			SchemaVersion: observations.SchemaVersion,
			ObservationID: uuid.NewString(),
			Type:          "ad.computer",
			Scope:         "asset",
			SiteID:        strings.TrimSpace(ctx.SiteID),
			JobID:         strings.TrimSpace(ctx.JobID),
			Emitter: &observations.Emitter{
				Kind:       strings.TrimSpace(ctx.NodeKind),
				ID:         strings.TrimSpace(ctx.NodeID),
				Name:       strings.TrimSpace(ctx.NodeName),
				Version:    strings.TrimSpace(ctx.Version),
				Capability: "ad",
			},
			ObservedAt:  observedAt,
			Target:      target,
			Identifiers: identifiers,
			Addresses:   addresses,
			Facts:       facts,
			Evidence: &observations.Evidence{
				Confidence:        confidence,
				SourceProtocol:    "ad",
				CredentialProfile: strings.TrimSpace(ctx.CredentialProfile),
			},
		})
	}

	return out, nil
}

func normalizeHostname(value string) string {
	value = strings.ToLower(strings.Trim(strings.TrimSpace(value), "."))
	if value == "" {
		return ""
	}
	if idx := strings.IndexByte(value, '.'); idx > 0 {
		return value[:idx]
	}
	return value
}

func inferADDeviceType(comp Computer) string {
	if comp.IsDomainController {
		return "server"
	}
	if strings.Contains(strings.ToLower(comp.OSName), "server") {
		return "server"
	}
	return "workstation"
}

func filterValidIPs(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		s := addr.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
