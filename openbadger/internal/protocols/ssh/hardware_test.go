package ssh

import (
	"testing"
	"time"
)

func TestSSHHardwareParsers(t *testing.T) {
	model, sockets, cores, threads := parseCPUInfo("Architecture: x86_64\nCPU(s): 8\nCore(s) per socket: 4\nSocket(s): 1\nModel name: AMD EPYC 7543P\n")
	if model != "AMD EPYC 7543P" || sockets != 1 || cores != 4 || threads != 8 {
		t.Fatalf("parseCPUInfo() = (%q, %d, %d, %d)", model, sockets, cores, threads)
	}

	if gb := parseMemTotalGB("MemTotal:       16384000 kB\n"); gb < 15.5 || gb > 16.0 {
		t.Fatalf("parseMemTotalGB() = %v", gb)
	}

	disks := parsePhysicalDisks("nvme0n1 512110190592 0 nvme disk Samsung SSD 980 PRO\nsda 2000398934016 1 sata disk WDC WD20EZAZ\n")
	if len(disks) != 2 || disks[0].MediaType != "NVMe" || disks[1].MediaType != "HDD" {
		t.Fatalf("unexpected disks: %+v", disks)
	}

	vols := parseDiskVolumes("/\text4\t107374182400\t21474836480\t80%\n/boot/efi\tvfat\t536870912\t500000000\t7%\n")
	if len(vols) != 2 || vols[0].MountPoint != "/" || vols[0].UsedPct != 80 {
		t.Fatalf("unexpected volumes: %+v", vols)
	}

	nics := parseNetworkAdapters("eth0\t52:54:00:11:22:33\t1000\t1\t0\tup\ndocker0\t02:42:ac:11:00:01\t-1\t0\t0\tdown\n")
	if len(nics) != 2 || !nics[0].IsPhysical || nics[0].SpeedMbps != 1000 || nics[1].Type != "virtual" {
		t.Fatalf("unexpected nics: %+v", nics)
	}

	bat := parseBattery("present=1\ndesign=50000000\nfull=42500000\n")
	if bat == nil || !bat.Present || bat.HealthPct != 85 {
		t.Fatalf("unexpected battery: %+v", bat)
	}

	boot := parseLastBootAt("2026-12-20 05:30:00", time.Now().UTC())
	if boot != "2026-12-20T05:30:00Z" {
		t.Fatalf("parseLastBootAt() = %q", boot)
	}
}
