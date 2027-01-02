package smb

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/observations"
)

type NormalizeContext struct {
	SiteID            string
	JobID             string
	NodeKind          string
	NodeID            string
	NodeName          string
	Version           string
	TargetInput       string
	TargetIP          string
	Port              int
	ObservedAt        time.Time
	CredentialProfile string
}

func NormalizeObservations(ctx NormalizeContext, result Result) ([]observations.Observation, error) {
	if strings.TrimSpace(ctx.SiteID) == "" {
		return nil, fmt.Errorf("smb observation site id is required")
	}
	if strings.TrimSpace(ctx.NodeID) == "" {
		return nil, fmt.Errorf("smb observation node id is required")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ctx.TargetIP))
	if err != nil || !addr.IsValid() {
		return nil, fmt.Errorf("smb observation target ip is required")
	}
	if ctx.ObservedAt.IsZero() {
		return nil, fmt.Errorf("smb observation observed_at is required")
	}

	observedAt := ctx.ObservedAt.UTC().Truncate(time.Second)
	targetIP := addr.Unmap().String()
	targetInput := strings.TrimSpace(ctx.TargetInput)
	if targetInput == "" {
		targetInput = targetIP
	}

	hostname := strings.ToLower(strings.TrimSpace(result.Hostname))
	fqdn := strings.ToLower(strings.Trim(strings.TrimSpace(result.FQDN), "."))
	if hostname == "" && fqdn != "" {
		if idx := strings.IndexByte(fqdn, '.'); idx > 0 {
			hostname = fqdn[:idx]
		} else {
			hostname = fqdn
		}
	}
	if !strings.Contains(fqdn, ".") {
		fqdn = ""
	}

	identifiers := &observations.Identifiers{}
	if hostname != "" {
		identifiers.Hostnames = []string{hostname}
	}
	if fqdn != "" {
		identifiers.FQDN = fqdn
	}

	facts := map[string]any{}
	if result.Hostname != "" {
		facts["hostname"] = result.Hostname
	}
	if fqdn != "" {
		facts["fqdn"] = fqdn
	}
	if d := strings.TrimSpace(result.DNSDomain); d != "" {
		facts["domain"] = d
	} else if d := strings.TrimSpace(result.Domain); d != "" {
		facts["domain"] = d
	}
	if result.OSName != "" {
		facts["os_name"] = result.OSName
	}
	if result.OSVersion != "" {
		facts["os_version"] = result.OSVersion
	}
	if result.BuildNumber != "" {
		facts["build_number"] = result.BuildNumber
	}
	if result.Dialect != "" {
		facts["smb_dialect"] = result.Dialect
	}
	if result.ServerGUID != "" {
		facts["smb_server_guid"] = result.ServerGUID
	}
	if result.Authenticated {
		facts["smb_authenticated"] = true
	}

	port := ctx.Port
	if port <= 0 {
		port = DefaultPort
	}

	confidence := 0.90
	if result.Authenticated {
		confidence = 0.96
	}

	obs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: uuid.NewString(),
		Type:          "smb.host",
		Scope:         "asset",
		SiteID:        strings.TrimSpace(ctx.SiteID),
		JobID:         strings.TrimSpace(ctx.JobID),
		Emitter: &observations.Emitter{
			Kind:       strings.TrimSpace(ctx.NodeKind),
			ID:         strings.TrimSpace(ctx.NodeID),
			Name:       strings.TrimSpace(ctx.NodeName),
			Version:    strings.TrimSpace(ctx.Version),
			Capability: "smb",
		},
		ObservedAt: observedAt,
		Target: &observations.Target{
			Input:    targetInput,
			IP:       targetIP,
			Protocol: "smb",
			Port:     port,
		},
		Identifiers: identifiers,
		Addresses: &observations.Addresses{
			IPAddresses: []string{targetIP},
		},
		Facts: facts,
		Evidence: &observations.Evidence{
			Confidence:        confidence,
			SourceProtocol:    "smb",
			CredentialProfile: strings.TrimSpace(ctx.CredentialProfile),
		},
	}

	return []observations.Observation{obs}, nil
}
