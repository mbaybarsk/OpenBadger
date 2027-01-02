package correlation

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

type PhysicalDisk struct {
	Model        string  `json:"model,omitempty"`
	SizeGB       float64 `json:"size_gb,omitempty"`
	MediaType    string  `json:"media_type,omitempty"`    // NVMe, SSD, HDD, Unknown
	HealthStatus string  `json:"health_status,omitempty"` // Healthy, Warning, Failing, Unknown
	BusType      string  `json:"bus_type,omitempty"`
}

type DiskVolume struct {
	MountPoint string  `json:"mount_point"`
	Filesystem string  `json:"filesystem,omitempty"`
	TotalGB    float64 `json:"total_gb,omitempty"`
	FreeGB     float64 `json:"free_gb,omitempty"`
	UsedPct    float64 `json:"used_pct,omitempty"`
}

type NetworkAdapter struct {
	Name       string `json:"name"`
	MAC        string `json:"mac,omitempty"`
	Type       string `json:"type,omitempty"` // ethernet, wifi, virtual, other
	IsPhysical bool   `json:"is_physical"`
	SpeedMbps  int64  `json:"speed_mbps,omitempty"`
	Status     string `json:"status,omitempty"`
}

type BatteryInfo struct {
	Present   bool `json:"present"`
	HealthPct int  `json:"health_pct,omitempty"`
}

type HardwareDetails struct {
	PhysicalDisks   []PhysicalDisk   `json:"physical_disks,omitempty"`
	Volumes         []DiskVolume     `json:"volumes,omitempty"`
	NetworkAdapters []NetworkAdapter `json:"network_adapters,omitempty"`
	GPUs            []string         `json:"gpus,omitempty"`
	Battery         *BatteryInfo     `json:"battery,omitempty"`
}

func (h HardwareDetails) IsEmpty() bool {
	return len(h.PhysicalDisks) == 0 &&
		len(h.Volumes) == 0 &&
		len(h.NetworkAdapters) == 0 &&
		len(h.GPUs) == 0 &&
		(h.Battery == nil || !h.Battery.Present)
}

// MergeHardwareDetails returns a copy of primary with any empty sections
// backfilled from fallback.
func MergeHardwareDetails(primary, fallback HardwareDetails) HardwareDetails {
	out := primary
	if len(out.PhysicalDisks) == 0 && len(fallback.PhysicalDisks) > 0 {
		out.PhysicalDisks = append([]PhysicalDisk(nil), fallback.PhysicalDisks...)
	}
	if len(out.Volumes) == 0 && len(fallback.Volumes) > 0 {
		out.Volumes = append([]DiskVolume(nil), fallback.Volumes...)
	}
	if len(out.NetworkAdapters) == 0 && len(fallback.NetworkAdapters) > 0 {
		out.NetworkAdapters = append([]NetworkAdapter(nil), fallback.NetworkAdapters...)
	}
	if len(out.GPUs) == 0 && len(fallback.GPUs) > 0 {
		out.GPUs = append([]string(nil), fallback.GPUs...)
	}
	if (out.Battery == nil || !out.Battery.Present) && fallback.Battery != nil && fallback.Battery.Present {
		copyBat := *fallback.Battery
		out.Battery = &copyBat
	}
	return out
}

func MarshalHardwareDetails(details HardwareDetails) string {
	if details.IsEmpty() {
		return "{}"
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func UnmarshalHardwareDetails(raw string) HardwareDetails {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return HardwareDetails{}
	}
	var details HardwareDetails
	if err := json.Unmarshal([]byte(trimmed), &details); err != nil {
		return HardwareDetails{}
	}
	return details
}

// NormalizeHypervisor canonicalizes hypervisor/virtualization names.
func NormalizeHypervisor(value string) string {
	lower := strings.ToLower(strings.TrimSpace(value))
	switch {
	case lower == "" || lower == "none" || lower == "physical" || lower == "bare-metal":
		return ""
	case strings.Contains(lower, "vmware"):
		return "VMware"
	case strings.Contains(lower, "hyper-v") || strings.Contains(lower, "hyperv") || lower == "microsoft":
		return "Hyper-V"
	case strings.Contains(lower, "proxmox"):
		return "Proxmox"
	case strings.Contains(lower, "qemu") || strings.Contains(lower, "kvm") || strings.Contains(lower, "bochs") || strings.Contains(lower, "ovirt") || strings.Contains(lower, "redhat"):
		return "KVM/QEMU"
	case strings.Contains(lower, "virtualbox") || strings.Contains(lower, "oracle") || strings.Contains(lower, "innotek"):
		return "VirtualBox"
	case strings.Contains(lower, "xen"):
		return "Xen"
	case strings.Contains(lower, "parallels"):
		return "Parallels"
	case strings.Contains(lower, "amazon") || strings.Contains(lower, "aws") || strings.Contains(lower, "ec2"):
		return "AWS"
	case strings.Contains(lower, "azure"):
		return "Azure"
	case strings.Contains(lower, "google") || strings.Contains(lower, "gcp") || strings.Contains(lower, "gce"):
		return "GCP"
	case strings.Contains(lower, "lxc") || strings.Contains(lower, "docker") || strings.Contains(lower, "podman") || strings.Contains(lower, "container") || strings.Contains(lower, "openvz"):
		return "Container"
	default:
		return strings.TrimSpace(value)
	}
}

// ClassifyHardware infers form_factor, is_virtual, and hypervisor from
// vendor, model, chassis type, virtualization hints, OS, and battery presence.
func ClassifyHardware(vendor, model, chassisHint, virtHint, osName, deviceType string, batteryPresent bool) (formFactor string, isVirtual bool, hypervisor string) {
	vendorLower := strings.ToLower(strings.TrimSpace(vendor))
	modelLower := strings.ToLower(strings.TrimSpace(model))
	combined := strings.TrimSpace(vendorLower + " " + modelLower)
	virtLower := strings.ToLower(strings.TrimSpace(virtHint))

	// 1. Explicit virtualization hint (e.g. systemd-detect-virt or collector detection)
	if h := NormalizeHypervisor(virtLower); h != "" {
		if h == "Container" {
			return "container", true, h
		}
		if h == "KVM/QEMU" && strings.Contains(combined, "proxmox") {
			h = "Proxmox"
		}
		return "vm", true, h
	}

	// 2. Vendor/Model/OUI virtualization signatures
	switch {
	case strings.Contains(combined, "vmware"):
		return "vm", true, "VMware"
	case strings.Contains(combined, "hyper-v") ||
		(strings.Contains(vendorLower, "microsoft") && (strings.Contains(modelLower, "virtual machine") || strings.Contains(modelLower, "virtual"))):
		return "vm", true, "Hyper-V"
	case strings.Contains(combined, "proxmox"):
		return "vm", true, "Proxmox"
	case strings.Contains(combined, "qemu") || strings.Contains(combined, "kvm") || strings.Contains(combined, "bochs") ||
		strings.Contains(modelLower, "standard pc (q35") || strings.Contains(modelLower, "standard pc (i440fx"):
		return "vm", true, "KVM/QEMU"
	case strings.Contains(combined, "virtualbox") || strings.Contains(vendorLower, "innotek"):
		return "vm", true, "VirtualBox"
	case strings.Contains(combined, "xen") || strings.Contains(modelLower, "hvm domu"):
		return "vm", true, "Xen"
	case strings.Contains(combined, "parallels"):
		return "vm", true, "Parallels"
	case strings.Contains(combined, "amazon ec2") || strings.Contains(vendorLower, "amazon"):
		if strings.Contains(modelLower, "ec2") || strings.Contains(combined, "nitro") {
			return "vm", true, "AWS"
		}
	case strings.Contains(combined, "google compute engine"):
		return "vm", true, "GCP"
	}

	// 3. Explicit chassis hint (numeric SMBIOS code or string)
	if ff := formFactorFromChassis(chassisHint); ff != "" {
		return ff, false, ""
	}

	// 4. Branded model heuristics (Dell, HP, Lenovo, Apple, Intel NUC, etc.)
	switch {
	case strings.Contains(modelLower, "macbook") ||
		strings.Contains(modelLower, "thinkpad") ||
		strings.Contains(modelLower, "latitude") ||
		strings.Contains(modelLower, "elitebook") ||
		strings.Contains(modelLower, "probook") ||
		strings.Contains(modelLower, "zbook") ||
		strings.Contains(modelLower, "surface laptop") ||
		strings.Contains(modelLower, "surface book") ||
		strings.Contains(modelLower, "surface pro") ||
		strings.Contains(modelLower, "xps 13") || strings.Contains(modelLower, "xps 15") || strings.Contains(modelLower, "xps 17") ||
		strings.Contains(modelLower, "inspiron") && strings.Contains(modelLower, "laptop") ||
		strings.Contains(modelLower, "ideapad") || strings.Contains(modelLower, "yoga"):
		return "laptop", false, ""
	case strings.Contains(modelLower, "poweredge") ||
		strings.Contains(modelLower, "proliant") ||
		strings.Contains(modelLower, "thinksystem") ||
		strings.Contains(modelLower, "system x") ||
		strings.Contains(modelLower, "powervault") ||
		strings.Contains(vendorLower, "supermicro"):
		return "server", false, ""
	case strings.Contains(modelLower, "nuc") ||
		strings.Contains(modelLower, "mac mini") ||
		strings.Contains(modelLower, "optiplex micro") ||
		strings.Contains(modelLower, "tiny") ||
		strings.Contains(modelLower, "elitedesk") && strings.Contains(modelLower, "mini") ||
		strings.Contains(modelLower, "prodesk") && strings.Contains(modelLower, "mini") ||
		strings.Contains(vendorLower, "raspberry pi"):
		return "mini-pc", false, ""
	case strings.Contains(modelLower, "precision") ||
		strings.Contains(modelLower, "thinkstation") ||
		strings.Contains(modelLower, "mac studio") ||
		strings.Contains(modelLower, "mac pro") ||
		strings.Contains(modelLower, "hp z2") || strings.Contains(modelLower, "hp z4") || strings.Contains(modelLower, "hp z6") || strings.Contains(modelLower, "hp z8"):
		return "workstation", false, ""
	case strings.Contains(modelLower, "optiplex") ||
		strings.Contains(modelLower, "thinkcentre") ||
		strings.Contains(modelLower, "prodesk") ||
		strings.Contains(modelLower, "elitedesk") ||
		strings.Contains(modelLower, "imac"):
		return "desktop", false, ""
	}

	// 5. Battery presence strongly indicates a laptop
	if batteryPresent {
		return "laptop", false, ""
	}

	// 6. Fallback from OS or deviceType
	osLower := strings.ToLower(strings.TrimSpace(osName))
	switch strings.ToLower(strings.TrimSpace(deviceType)) {
	case "vm":
		return "vm", true, ""
	case "server":
		return "server", false, ""
	case "workstation":
		return "desktop", false, ""
	case "network":
		return "network", false, ""
	case "printer":
		return "printer", false, ""
	case "storage":
		return "storage", false, ""
	case "camera":
		return "camera", false, ""
	}

	if strings.Contains(osLower, "server") {
		return "server", false, ""
	}

	return "", false, ""
}

// formFactorFromChassis maps SMBIOS ChassisTypes integer codes or normalized
// strings to OpenBadger's form_factor vocabulary.
func formFactorFromChassis(hint string) string {
	h := strings.ToLower(strings.TrimSpace(hint))
	if h == "" {
		return ""
	}

	switch h {
	case "laptop", "notebook", "portable", "tablet", "convertible":
		return "laptop"
	case "desktop", "tower", "all-in-one":
		return "desktop"
	case "workstation":
		return "workstation"
	case "server", "rack", "blade":
		return "server"
	case "mini-pc", "mini_pc", "minipc", "nuc":
		return "mini-pc"
	case "vm", "virtual":
		return "vm"
	case "container":
		return "container"
	case "network", "printer", "storage", "camera":
		return h
	}

	code, err := strconv.Atoi(h)
	if err != nil {
		return ""
	}

	switch code {
	case 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32: // Portable, Laptop, Notebook, Hand Held, Docking, Sub Notebook, Tablet, Convertible, Detachable
		return "laptop"
	case 35, 36: // Mini PC, Stick PC
		return "mini-pc"
	case 3, 4, 5, 6, 7, 13, 15, 16, 24, 34: // Desktop, Low Profile, Pizza Box, Mini Tower, Tower, All in One, Space-saving, Lunch Box, Sealed-case, Embedded
		return "desktop"
	case 17, 23, 25, 28, 29: // Main Server Chassis, Rack Mount, Multi-system, Blade, Blade Enclosure
		return "server"
	default:
		return ""
	}
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10) / 10
}
