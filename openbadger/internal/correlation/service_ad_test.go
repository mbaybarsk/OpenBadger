package correlation

import (
	"context"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
)

func TestCorrelateADComputerMergesWithWinRMAndTracksIPChange(t *testing.T) {
	t.Parallel()

	store := newMemoryStore()
	service := NewService(store)
	ctx := context.Background()
	now := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)

	adObs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-ad-1",
		Type:          "ad.computer",
		Scope:         "asset",
		SiteID:        "default",
		Emitter:       &observations.Emitter{Kind: "monolith", ID: "local", Capability: "ad"},
		ObservedAt:    now,
		Identifiers: &observations.Identifiers{
			Hostnames:    []string{"win-app01"},
			FQDN:         "win-app01.corp.local",
			ADObjectGUID: "11111111-2222-3333-4444-555555555555",
		},
		Addresses: &observations.Addresses{IPAddresses: []string{"10.0.10.20"}},
		Facts: map[string]any{
			"os_name": "Windows Server 2022",
			"domain":  "corp.local",
		},
		Evidence: &observations.Evidence{Confidence: 0.95, SourceProtocol: "ad"},
	}

	asset1, err := service.Correlate(ctx, adObs)
	if err != nil {
		t.Fatalf("Correlate(ad1) error = %v", err)
	}
	if asset1.Provisional {
		t.Fatal("AD computer with ad_object_guid must be verified (non-provisional)")
	}
	if asset1.DeviceType != "server" {
		t.Fatalf("asset1.DeviceType = %q, want server", asset1.DeviceType)
	}

	// Subsequent WinRM observation with bios_uuid & serial should merge into the same asset.
	winrmObs := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: "obs-winrm-1",
		Type:          "winrm.windows_host",
		Scope:         "asset",
		SiteID:        "default",
		Emitter:       &observations.Emitter{Kind: "monolith", ID: "local", Capability: "winrm"},
		ObservedAt:    now.Add(time.Minute),
		Identifiers: &observations.Identifiers{
			Hostnames:    []string{"win-app01"},
			FQDN:         "win-app01.corp.local",
			BIOSUUID:     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			SerialNumber: "SN123456",
		},
		Addresses: &observations.Addresses{IPAddresses: []string{"10.0.10.20"}},
		Facts: map[string]any{
			"manufacturer": "Dell Inc.",
			"model":        "PowerEdge R650",
		},
		Evidence: &observations.Evidence{Confidence: 0.98, SourceProtocol: "winrm"},
	}

	asset2, err := service.Correlate(ctx, winrmObs)
	if err != nil {
		t.Fatalf("Correlate(winrm) error = %v", err)
	}
	if asset2.ID != asset1.ID {
		t.Fatalf("WinRM asset ID = %q, want merged with AD asset %q", asset2.ID, asset1.ID)
	}

	// Re-sync AD computer after IP changed: must match via ad_object_guid.
	adObs2 := adObs
	adObs2.ObservationID = "obs-ad-2"
	adObs2.ObservedAt = now.Add(2 * time.Minute)
	adObs2.Addresses = &observations.Addresses{IPAddresses: []string{"10.0.10.99"}}

	asset3, err := service.Correlate(ctx, adObs2)
	if err != nil {
		t.Fatalf("Correlate(ad2) error = %v", err)
	}
	if asset3.ID != asset1.ID {
		t.Fatalf("AD re-sync asset ID = %q, want existing %q", asset3.ID, asset1.ID)
	}
}
