package icmp

import (
	"net/netip"
	"testing"
)

func TestParseWindowsARP(t *testing.T) {
	raw := `
Interface: 172.20.1.50 --- 0x6
  Internet Address      Physical Address      Type
  172.20.1.1            00-11-32-aa-bb-cc     dynamic
  172.20.1.255          ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
`
	got := parseWindowsARP(raw)
	if got["172.20.1.1"] != "00:11:32:aa:bb:cc" {
		t.Fatalf("172.20.1.1 = %q, want 00:11:32:aa:bb:cc", got["172.20.1.1"])
	}
	if _, ok := got["172.20.1.255"]; ok {
		t.Fatal("broadcast MAC should be ignored")
	}
	if _, ok := got["224.0.0.22"]; ok {
		t.Fatal("multicast MAC should be ignored")
	}
}

func TestParseProcNetARP(t *testing.T) {
	raw := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.10     0x1         0x2         b8:27:eb:12:34:56     *        eth0
192.168.1.11     0x1         0x0         00:00:00:00:00:00     *        eth0
`
	got := parseProcNetARP(raw)
	if got["192.168.1.10"] != "b8:27:eb:12:34:56" {
		t.Fatalf("192.168.1.10 = %q, want b8:27:eb:12:34:56", got["192.168.1.10"])
	}
	if _, ok := got["192.168.1.11"]; ok {
		t.Fatal("incomplete all-zero MAC should be ignored")
	}
}

func TestParseUnixARP(t *testing.T) {
	raw := `? (10.0.0.5) at 00:0c:29:ab:cd:ef on en0 ifscope [ethernet]
? (10.0.0.6) at (incomplete) on en0 ifscope [ethernet]
`
	got := parseUnixARP(raw)
	if got["10.0.0.5"] != "00:0c:29:ab:cd:ef" {
		t.Fatalf("10.0.0.5 = %q, want 00:0c:29:ab:cd:ef", got["10.0.0.5"])
	}
	if _, ok := got["10.0.0.6"]; ok {
		t.Fatal("incomplete entry should be ignored")
	}
}

func TestFilterProxyARPMACs(t *testing.T) {
	raw := `
Interface: 192.168.1.39 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           fc-f5-28-03-5d-d0     dynamic
  192.168.1.3           68-1d-ef-40-fe-4f     dynamic

Interface: 172.20.3.11 --- 0x13
  Internet Address      Physical Address      Type
  3.93.83.3             00-60-73-65-fc-3c     dynamic
  172.20.0.1            00-60-73-65-fc-3c     dynamic
  172.20.1.136          00-60-73-65-fc-3c     dynamic
  172.20.0.12           00-60-73-65-fc-3c     dynamic
  8.8.8.8               aa-bb-cc-dd-ee-ff     dynamic
`
	entries := parseWindowsARP(raw)
	subnets := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("172.20.0.0/22"),
	}

	got := FilterProxyARPMACs(entries, subnets)

	// Real local LAN hosts with unique MACs are preserved.
	if got["192.168.1.1"] != "fc:f5:28:03:5d:d0" {
		t.Fatalf("192.168.1.1 = %q, want fc:f5:28:03:5d:d0", got["192.168.1.1"])
	}
	if got["192.168.1.3"] != "68:1d:ef:40:fe:4f" {
		t.Fatalf("192.168.1.3 = %q, want 68:1d:ef:40:fe:4f", got["192.168.1.3"])
	}

	// VPN / Proxy-ARP entries sharing the gateway MAC 00:60:73:65:fc:3c must all be dropped.
	for _, ip := range []string{"3.93.83.3", "172.20.0.1", "172.20.1.136", "172.20.0.12"} {
		if mac, ok := got[ip]; ok {
			t.Fatalf("expected proxy-ARP entry %s (%s) to be filtered out", ip, mac)
		}
	}

	// Non-local IP outside all local subnets must be dropped even with a unique MAC.
	if mac, ok := got["8.8.8.8"]; ok {
		t.Fatalf("expected non-local IP 8.8.8.8 (%s) to be filtered out", mac)
	}
}
