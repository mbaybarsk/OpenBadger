package oui

import "testing"

func TestLookup(t *testing.T) {
	tests := []struct {
		name string
		mac  string
		want string
	}{
		{name: "colon lowercase", mac: "00:11:32:aa:bb:cc", want: "Synology"},
		{name: "hyphen uppercase", mac: "B8-27-EB-12-34-56", want: "Raspberry Pi"},
		{name: "cisco dot format", mac: "000c.29ab.cdef", want: "VMware"},
		{name: "qemu locally administered exception", mac: "52:54:00:12:34:56", want: "QEMU/KVM"},
		{name: "locally administered ignored", mac: "02:11:32:aa:bb:cc", want: ""},
		{name: "multicast ignored", mac: "01:00:5e:00:00:01", want: ""},
		{name: "unknown vendor", mac: "00:de:ad:be:ef:01", want: ""},
		{name: "invalid mac", mac: "not-a-mac", want: ""},
		{name: "empty", mac: "", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Lookup(tc.mac); got != tc.want {
				t.Fatalf("Lookup(%q) = %q, want %q", tc.mac, got, tc.want)
			}
		})
	}
}
