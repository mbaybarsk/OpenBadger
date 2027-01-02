package correlation

import (
	"context"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
)

func TestCorrelateARPAndFingerprintObservations(t *testing.T) {
	t.Parallel()

	store := newMemoryStore()
	service := NewService(store)
	now := time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)

	// 1. ARP neighbor sighting with Apple OUI MAC and PTR hostname.
	arpObs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-arp-1",
		Type:          "arp.neighbor",
		Scope:         "sighting",
		SiteID:        "default",
		ObservedAt:    now,
		Emitter:       &observations.Emitter{Kind: "monolith", ID: "local", Capability: "arp"},
		Target:        &observations.Target{IP: "192.168.1.42", Hostname: "nas-01", Protocol: "arp"},
		Identifiers: &observations.Identifiers{
			MACAddresses: []string{"00:11:32:aa:bb:cc"}, // Synology OUI
			Hostnames:    []string{"nas-01"},
			FQDN:         "nas-01.office.local",
		},
		Addresses: &observations.Addresses{IPAddresses: []string{"192.168.1.42"}},
		Facts:     map[string]any{"mac_address": "00:11:32:aa:bb:cc"},
		Evidence:  &observations.Evidence{Confidence: 0.75, SourceProtocol: "arp"},
	}

	asset, err := service.Correlate(context.Background(), arpObs)
	if err != nil {
		t.Fatalf("Correlate(arp) error = %v", err)
	}
	if asset.Vendor != "Synology" {
		t.Fatalf("asset.Vendor = %q, want Synology", asset.Vendor)
	}
	if asset.DeviceType != "storage" {
		t.Fatalf("asset.DeviceType = %q, want storage", asset.DeviceType)
	}

	// 2. Follow-up fingerprint.host observation enriches OS and SysDescr on the same asset.
	fpObs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-fp-1",
		Type:          "fingerprint.host",
		Scope:         "asset",
		SiteID:        "default",
		ObservedAt:    now.Add(5 * time.Second),
		Emitter:       &observations.Emitter{Kind: "monolith", ID: "local", Capability: "fingerprint"},
		Target:        &observations.Target{IP: "192.168.1.42", Protocol: "fingerprint"},
		Addresses:     &observations.Addresses{IPAddresses: []string{"192.168.1.42"}},
		Facts: map[string]any{
			"vendor":      "Synology",
			"os_name":     "Synology DSM",
			"device_type": "storage",
			"sys_descr":   "Open ports: 5000/http-dsm, 5001/https-dsm · Synology DiskStation",
		},
		Evidence: &observations.Evidence{Confidence: 0.78, SourceProtocol: "fingerprint"},
	}

	asset2, err := service.Correlate(context.Background(), fpObs)
	if err != nil {
		t.Fatalf("Correlate(fingerprint) error = %v", err)
	}
	if asset2.ID != asset.ID {
		t.Fatalf("expected fingerprint observation to correlate to existing asset %s, got %s", asset.ID, asset2.ID)
	}
	if asset2.OSName != "Synology DSM" {
		t.Fatalf("asset2.OSName = %q, want Synology DSM", asset2.OSName)
	}
	if asset2.SysDescr == "" {
		t.Fatalf("expected non-empty SysDescr after fingerprint correlation")
	}
}
