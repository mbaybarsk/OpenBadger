package arp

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
	IP          string
	MAC         string
	Hostname    string
	FQDN        string
	ObservedAt  time.Time
}

func NormalizeObservation(req NormalizeRequest) (observations.Observation, error) {
	siteID := strings.TrimSpace(req.SiteID)
	if siteID == "" {
		return observations.Observation{}, fmt.Errorf("arp observation site_id is required")
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || !addr.IsValid() {
		return observations.Observation{}, fmt.Errorf("arp observation ip %q is invalid", req.IP)
	}
	ipStr := addr.Unmap().String()

	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	if mac == "" {
		return observations.Observation{}, fmt.Errorf("arp observation mac is required")
	}

	observedAt := req.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}

	targetInput := strings.TrimSpace(req.TargetInput)
	if targetInput == "" {
		targetInput = ipStr
	}

	identifiers := &observations.Identifiers{
		MACAddresses: []string{mac},
	}
	facts := map[string]any{
		"mac_address": mac,
		"source":      "local_arp_table",
	}

	hostname := strings.TrimSpace(req.Hostname)
	fqdn := strings.TrimSpace(req.FQDN)
	if hostname != "" {
		identifiers.Hostnames = []string{hostname}
		facts["ptr_hostname"] = hostname
	}
	if fqdn != "" {
		identifiers.FQDN = fqdn
		facts["ptr_fqdn"] = fqdn
	}

	firstSeen := observedAt
	lastSeen := observedAt

	obs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: uuid.NewString(),
		Type:          "arp.neighbor",
		Scope:         "sighting",
		SiteID:        siteID,
		JobID:         strings.TrimSpace(req.JobID),
		Emitter: &observations.Emitter{
			Kind:       strings.TrimSpace(req.NodeKind),
			ID:         strings.TrimSpace(req.NodeID),
			Name:       strings.TrimSpace(req.NodeName),
			Version:    strings.TrimSpace(req.Version),
			Capability: "arp",
		},
		ObservedAt: observedAt,
		Target: &observations.Target{
			Input:    targetInput,
			IP:       ipStr,
			Hostname: hostname,
			Protocol: "arp",
		},
		Identifiers: identifiers,
		Addresses: &observations.Addresses{
			IPAddresses: []string{ipStr},
		},
		Facts: facts,
		Evidence: &observations.Evidence{
			Confidence:     0.75,
			SourceProtocol: "arp",
			FirstSeen:      &firstSeen,
			LastSeen:       &lastSeen,
		},
	}

	if err := obs.Validate(); err != nil {
		return observations.Observation{}, err
	}

	return obs, nil
}
