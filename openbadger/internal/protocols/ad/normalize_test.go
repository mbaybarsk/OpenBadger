package ad

import (
	"testing"
	"time"
)

func TestNormalizeObservationsNeverUsesDCIP(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	lastLogon := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	res := Result{
		Server: "10.0.0.10", // Domain controller IP
		Port:   636,
		Domain: "corp.local",
		Computers: []Computer{
			{
				Hostname:           "WS-01",
				FQDN:               "ws-01.corp.local",
				SAMAccountName:     "WS-01$",
				DistinguishedName:  "CN=WS-01,OU=Workstations,DC=corp,DC=local",
				OU:                 "Workstations",
				Domain:             "corp.local",
				ObjectGUID:         "11111111-2222-3333-4444-555555555555",
				OSName:             "Windows 11 Pro",
				OSVersion:          "10.0 (22631)",
				Enabled:            true,
				IsDomainController: false,
				LastLogon:          &lastLogon,
				IPAddresses:        nil, // DNS unresolved
			},
			{
				Hostname:           "DC02",
				FQDN:               "dc02.corp.local",
				ObjectGUID:         "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				OSName:             "Windows Server 2022",
				Enabled:            true,
				IsDomainController: true,
				IPAddresses:        []string{"10.0.0.11"},
			},
		},
	}

	obs, err := NormalizeObservations(NormalizeContext{
		SiteID:            "default",
		JobID:             "job-ad-1",
		NodeKind:          "monolith",
		NodeID:            "local",
		NodeName:          "openbadger",
		Version:           "0.1.0",
		Server:            "10.0.0.10",
		Port:              636,
		ObservedAt:        observedAt,
		CredentialProfile: "corp-ad",
	}, res)
	if err != nil {
		t.Fatalf("NormalizeObservations() error = %v", err)
	}
	if len(obs) != 2 {
		t.Fatalf("len(obs) = %d, want 2", len(obs))
	}

	for _, o := range obs {
		if err := o.Validate(); err != nil {
			t.Fatalf("observation Validate() error = %v", err)
		}
	}

	// Unresolved workstation must NOT receive DC IP 10.0.0.10 anywhere in Target.IP or Addresses.
	ws := obs[0]
	if ws.Type != "ad.computer" || ws.Scope != "asset" {
		t.Fatalf("ws type/scope = %s/%s, want ad.computer/asset", ws.Type, ws.Scope)
	}
	if ws.Target.IP != "" {
		t.Fatalf("ws.Target.IP = %q, want empty (must not use DC IP)", ws.Target.IP)
	}
	if ws.Addresses != nil && len(ws.Addresses.IPAddresses) > 0 {
		t.Fatalf("ws.Addresses.IPAddresses = %v, want empty", ws.Addresses.IPAddresses)
	}
	if ws.Facts["ad_server"] != "10.0.0.10" {
		t.Fatalf("ws.Facts[ad_server] = %v, want 10.0.0.10", ws.Facts["ad_server"])
	}
	if ws.Facts["device_type"] != "workstation" {
		t.Fatalf("ws.Facts[device_type] = %v, want workstation", ws.Facts["device_type"])
	}
	if ws.Identifiers.ADObjectGUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("ws.Identifiers.ADObjectGUID = %q", ws.Identifiers.ADObjectGUID)
	}
	if ws.Evidence.Confidence != 0.95 {
		t.Fatalf("ws.Evidence.Confidence = %v, want 0.95", ws.Evidence.Confidence)
	}

	dc := obs[1]
	if dc.Target.IP != "10.0.0.11" || dc.Addresses == nil || dc.Addresses.IPAddresses[0] != "10.0.0.11" {
		t.Fatalf("dc target/addresses mismatch: %+v / %+v", dc.Target, dc.Addresses)
	}
	if dc.Facts["device_type"] != "server" {
		t.Fatalf("dc.Facts[device_type] = %v, want server", dc.Facts["device_type"])
	}
}
