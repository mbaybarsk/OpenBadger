package correlation

import (
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
)

func TestClassifyHardware(t *testing.T) {
	cases := []struct {
		name           string
		vendor         string
		model          string
		chassis        string
		virt           string
		osName         string
		deviceType     string
		batteryPresent bool
		wantFF         string
		wantVirt       bool
		wantHV         string
	}{
		{"dell laptop by model", "Dell Inc.", "Latitude 5440", "", "", "Windows 11 Pro", "workstation", false, "laptop", false, ""},
		{"hp desktop by chassis", "HP", "ProDesk 400 G9", "3", "", "Windows 11 Pro", "workstation", false, "desktop", false, ""},
		{"dell server", "Dell Inc.", "PowerEdge R650", "23", "", "Windows Server 2022", "server", false, "server", false, ""},
		{"hyper-v vm", "Microsoft Corporation", "Virtual Machine", "", "", "Windows Server 2022", "server", false, "vm", true, "Hyper-V"},
		{"vmware vm", "VMware, Inc.", "VMware Virtual Platform", "", "vmware", "Ubuntu 24.04", "server", false, "vm", true, "VMware"},
		{"proxmox kvm vm", "QEMU", "Standard PC (Q35 + ICH9, 2009)", "", "kvm", "Debian 12", "server", false, "vm", true, "KVM/QEMU"},
		{"proxmox branded", "Proxmox", "Virtual Machine", "", "kvm", "Ubuntu 24.04", "server", false, "vm", true, "Proxmox"},
		{"virtualbox vm", "innotek GmbH", "VirtualBox", "", "oracle", "Ubuntu 22.04", "server", false, "vm", true, "VirtualBox"},
		{"laptop by battery", "Generic", "Custom Book", "", "", "Ubuntu 24.04", "", true, "laptop", false, ""},
		{"mini-pc", "Intel", "NUC12WSKi7", "35", "", "Ubuntu 24.04", "", false, "mini-pc", false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff, isVirt, hv := ClassifyHardware(tc.vendor, tc.model, tc.chassis, tc.virt, tc.osName, tc.deviceType, tc.batteryPresent)
			if ff != tc.wantFF || isVirt != tc.wantVirt || hv != tc.wantHV {
				t.Fatalf("ClassifyHardware() = (%q, %v, %q), want (%q, %v, %q)", ff, isVirt, hv, tc.wantFF, tc.wantVirt, tc.wantHV)
			}
		})
	}
}

func TestExtractAssetFactsHardwareAndOUIVM(t *testing.T) {
	now := time.Now().UTC()
	obs := observations.Observation{
		Type:       "winrm.windows_host",
		Scope:      "asset",
		ObservedAt: now,
		Facts: map[string]any{
			"manufacturer":       "Dell Inc.",
			"model":              "Latitude 5440",
			"chassis_type":       "10",
			"cpu_model":          "Intel Core i7-1365U",
			"cpu_cores":          10,
			"cpu_threads":        12,
			"ram_total_gb":       16.0,
			"ram_slots_used":     1,
			"ram_slots_total":    2,
			"bios_version":       "1.14.0",
			"bios_release_date":  "2024-03-15",
			"encryption_status":  "enabled",
			"tpm_version":        "2.0",
			"secure_boot":        "enabled",
			"boot_mode":          "UEFI",
			"last_logged_on_user": "CORP\\jdoe",
			"hardware_details": map[string]any{
				"volumes": []map[string]any{
					{"mount_point": "C:", "filesystem": "NTFS", "total_gb": 500.0, "free_gb": 100.0, "used_pct": 80.0},
				},
			},
		},
	}

	facts := extractAssetFacts(obs, nil)
	if facts.FormFactor != "laptop" || facts.IsVirtual {
		t.Fatalf("unexpected classification: form_factor=%q is_virtual=%v", facts.FormFactor, facts.IsVirtual)
	}
	if facts.DiskTotalGB != 500.0 || facts.DiskUsedPct != 80.0 {
		t.Fatalf("unexpected disk rollup: total=%v used=%v", facts.DiskTotalGB, facts.DiskUsedPct)
	}
	if facts.EncryptionStatus != "enabled" || facts.TPMVersion != "2.0" || facts.BootMode != "UEFI" {
		t.Fatalf("unexpected security posture: enc=%q tpm=%q boot=%q", facts.EncryptionStatus, facts.TPMVersion, facts.BootMode)
	}

	// Unauthenticated/passive VM detected purely via VMware MAC OUI
	passiveObs := observations.Observation{
		Type:       "arp.neighbor",
		Scope:      "sighting",
		ObservedAt: now,
		Facts:      map[string]any{},
	}
	vmFacts := extractAssetFacts(passiveObs, []Address{{Type: AddressTypeMAC, Value: "00:50:56:ab:cd:ef"}})
	if !vmFacts.IsVirtual || vmFacts.Hypervisor != "VMware" || vmFacts.FormFactor != "vm" {
		t.Fatalf("expected OUI VM classification, got virt=%v hv=%q ff=%q", vmFacts.IsVirtual, vmFacts.Hypervisor, vmFacts.FormFactor)
	}
}
