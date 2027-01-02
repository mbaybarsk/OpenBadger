package fingerprint

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/mbaybarsk/openbadger/internal/observations"
)

type NormalizeRequest struct {
	SiteID      string
	JobID       string
	NodeKind    string
	NodeID      string
	NodeName    string
	Version     string
	TargetInput string
	MAC         string
	Result      Result
}

func NormalizeObservation(req NormalizeRequest) (observations.Observation, error) {
	siteID := strings.TrimSpace(req.SiteID)
	if siteID == "" {
		return observations.Observation{}, fmt.Errorf("fingerprint observation site_id is required")
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(req.Result.IP))
	if err != nil || !addr.IsValid() {
		return observations.Observation{}, fmt.Errorf("fingerprint observation ip %q is invalid", req.Result.IP)
	}
	ipStr := addr.Unmap().String()

	observedAt := req.Result.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}

	targetInput := strings.TrimSpace(req.TargetInput)
	if targetInput == "" {
		targetInput = ipStr
	}

	identifiers := &observations.Identifiers{}
	if mac := strings.ToLower(strings.TrimSpace(req.MAC)); mac != "" {
		identifiers.MACAddresses = []string{mac}
	}
	if host := strings.TrimSpace(req.Result.Hostname); host != "" {
		identifiers.Hostnames = []string{host}
	}
	if fqdn := strings.TrimSpace(req.Result.FQDN); fqdn != "" {
		identifiers.FQDN = fqdn
	}
	if len(identifiers.MACAddresses) == 0 && len(identifiers.Hostnames) == 0 && identifiers.FQDN == "" {
		identifiers = nil
	}

	facts := map[string]any{
		"open_ports": req.Result.OpenPorts,
		"services":   req.Result.Services,
	}
	if req.Result.Vendor != "" {
		facts["vendor"] = req.Result.Vendor
	}
	if req.Result.Model != "" {
		facts["model"] = req.Result.Model
	}
	if req.Result.OSName != "" {
		facts["os_name"] = req.Result.OSName
	}
	if req.Result.DeviceType != "" {
		facts["device_type"] = req.Result.DeviceType
	}
	if req.Result.Summary != "" {
		facts["sys_descr"] = req.Result.Summary
	}
	if req.Result.SSDPServer != "" {
		facts["ssdp_server"] = req.Result.SSDPServer
	}
	if req.Result.SSDPLocation != "" {
		facts["ssdp_location"] = req.Result.SSDPLocation
	}
	for _, svc := range req.Result.Services {
		if svc.HTTPTitle != "" && facts["http_title"] == nil {
			facts["http_title"] = svc.HTTPTitle
		}
		if svc.HTTPServer != "" && facts["http_server"] == nil {
			facts["http_server"] = svc.HTTPServer
		}
		if svc.TLSCommonName != "" && facts["tls_cn"] == nil {
			facts["tls_cn"] = svc.TLSCommonName
		}
		if svc.Banner != "" && facts["ssh_banner"] == nil {
			facts["ssh_banner"] = svc.Banner
		}
	}

	firstSeen := observedAt
	lastSeen := observedAt

	obs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: uuid.NewString(),
		Type:          "fingerprint.host",
		Scope:         "asset",
		SiteID:        siteID,
		JobID:         strings.TrimSpace(req.JobID),
		Emitter: &observations.Emitter{
			Kind:       strings.TrimSpace(req.NodeKind),
			ID:         strings.TrimSpace(req.NodeID),
			Name:       strings.TrimSpace(req.NodeName),
			Version:    strings.TrimSpace(req.Version),
			Capability: "fingerprint",
		},
		ObservedAt: observedAt,
		Target: &observations.Target{
			Input:    targetInput,
			IP:       ipStr,
			Hostname: strings.TrimSpace(req.Result.Hostname),
			Protocol: "fingerprint",
		},
		Identifiers: identifiers,
		Addresses: &observations.Addresses{
			IPAddresses: []string{ipStr},
		},
		Facts: facts,
		Evidence: &observations.Evidence{
			Confidence:     0.78,
			SourceProtocol: "fingerprint",
			FirstSeen:      &firstSeen,
			LastSeen:       &lastSeen,
		},
	}

	if err := obs.Validate(); err != nil {
		return observations.Observation{}, err
	}

	return obs, nil
}
