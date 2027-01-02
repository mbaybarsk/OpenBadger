package winrm

import (
	"testing"
	"time"
)

func TestParseAndNormalizeHardwareInventory(t *testing.T) {
	raw := `{
		"hostname": "LAPTOP-JDOE",
		"domain": "corp.local",
		"part_of_domain": true,
		"os_name": "Microsoft Windows 11 Pro",
		"os_version": "10.0.22631",
		"build_number": "22631",
		"manufacturer": "Lenovo",
		"model": "ThinkPad T14 Gen 4",
		"serial_number": "PF4ABCD1",
		"system_uuid": "7d9c1a4d-3f4f-4f0b-9159-9e4f7acb2d83",
		"network_addresses": ["10.10.20.50"],
		"chassis_type": "10",
		"cpu_model": "13th Gen Intel(R) Core(TM) i7-1365U",
		"cpu_sockets": 1,
		"cpu_cores": 10,
		"cpu_threads": 12,
		"ram_total_gb": 16.0,
		"ram_slots_used": 1,
		"ram_slots_total": 2,
		"bios_version": "N3QET44W",
		"bios_release_date": "2024-06-01",
		"encryption_status": "enabled",
		"tpm_version": "2.0",
		"secure_boot": "enabled",
		"boot_mode": "UEFI",
		"last_boot_at": "2026-12-30T08:00:00Z",
		"last_logged_on_user": "CORP\\jdoe",
		"physical_disks": [{"model":"Samsung PM9B1","size_gb":512.0,"media_type":"NVMe","health_status":"Healthy","bus_type":"NVMe"}],
		"volumes": [{"mount_point":"C:","filesystem":"NTFS","total_gb":475.5,"free_gb":190.2,"used_pct":60.0}],
		"network_adapters": [{"name":"Wi-Fi","mac":"aa:bb:cc:dd:ee:ff","type":"wifi","is_physical":true,"speed_mbps":1200,"status":"Up"}],
		"gpus": ["Intel(R) Iris(R) Xe Graphics"],
		"battery": {"present":true,"health_pct":91}
	}`

	res, err := parseInventoryResult(raw)
	if err != nil {
		t.Fatalf("parseInventoryResult() error = %v", err)
	}
	if res.CPUCores != 10 || res.RAMTotalGB != 16.0 || res.RAMSlotsTotal != 2 {
		t.Fatalf("unexpected compute facts: %+v", res)
	}
	if len(res.PhysicalDisks) != 1 || res.PhysicalDisks[0].MediaType != "NVMe" {
		t.Fatalf("unexpected physical disks: %+v", res.PhysicalDisks)
	}
	if res.Battery == nil || !res.Battery.Present || res.Battery.HealthPct != 91 {
		t.Fatalf("unexpected battery: %+v", res.Battery)
	}

	obs, err := NormalizeObservations(NormalizeContext{
		SiteID:     "default",
		NodeKind:   "collector",
		NodeID:     "col-1",
		TargetIP:   "10.10.20.50",
		ObservedAt: time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC),
	}, res)
	if err != nil {
		t.Fatalf("NormalizeObservations() error = %v", err)
	}
	if len(obs) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(obs))
	}
	if obs[0].Facts["encryption_status"] != "enabled" || obs[0].Facts["tpm_version"] != "2.0" {
		t.Fatalf("missing security facts: %+v", obs[0].Facts)
	}
	if len(obs[0].Identifiers.MACAddresses) != 1 || obs[0].Identifiers.MACAddresses[0] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected physical NIC MAC in identifiers, got %+v", obs[0].Identifiers.MACAddresses)
	}
}

func TestBuildCandidateEndpointsAutoFallback(t *testing.T) {
	cands := buildCandidateEndpoints(Request{})
	if len(cands) != 2 || cands[0].port != 5986 || !cands[0].useHTTPS || cands[1].port != 5985 || cands[1].useHTTPS {
		t.Fatalf("unexpected default candidates: %+v", cands)
	}

	custom := buildCandidateEndpoints(Request{Port: 5987})
	if len(custom) != 3 || custom[0].port != 5987 || custom[1].port != 5986 || custom[2].port != 5985 {
		t.Fatalf("unexpected custom candidates: %+v", custom)
	}
}
