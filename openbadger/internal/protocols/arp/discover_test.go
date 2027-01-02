package arp

import (
	"context"
	"testing"
	"time"
)

func TestParsePTRHostnames(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		input    []string
		wantHost string
		wantFQDN string
	}{
		{
			name:     "fqdn with trailing dot",
			input:    []string{"printer-01.office.local."},
			wantHost: "printer-01",
			wantFQDN: "printer-01.office.local",
		},
		{
			name:     "short hostname",
			input:    []string{"workstation-7."},
			wantHost: "workstation-7",
			wantFQDN: "",
		},
		{
			name:     "ignores arpa and ip literals",
			input:    []string{"10.1.168.192.in-addr.arpa.", "192.168.1.10", "nas.lan."},
			wantHost: "nas",
			wantFQDN: "nas.lan",
		},
		{
			name:     "empty",
			input:    nil,
			wantHost: "",
			wantFQDN: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotHost, gotFQDN := ParsePTRHostnames(tc.input)
			if gotHost != tc.wantHost || gotFQDN != tc.wantFQDN {
				t.Fatalf("ParsePTRHostnames(%v) = (%q, %q), want (%q, %q)", tc.input, gotHost, gotFQDN, tc.wantHost, tc.wantFQDN)
			}
		})
	}
}

func TestDefaultDiscoverer(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	nudged := make(map[string]bool)

	d := &DefaultDiscoverer{
		LookupNeighbors: func(context.Context) map[string]string {
			return map[string]string{
				"192.168.1.10": "aa:bb:cc:dd:ee:01",
				"192.168.1.20": "aa:bb:cc:dd:ee:02",
				"10.0.0.99":    "aa:bb:cc:dd:ee:99", // outside target set
			}
		},
		LookupPTR: func(_ context.Context, ip string) ([]string, error) {
			if ip == "192.168.1.10" {
				return []string{"macbook-pro.office.local."}, nil
			}
			return nil, nil
		},
		Nudge: func(_ context.Context, ip string, _ time.Duration) {
			nudged[ip] = true
		},
		Concurrency: 1,
		Now:         func() time.Time { return fixedNow },
	}

	results, err := d.Discover(context.Background(), []string{"192.168.1.10", "192.168.1.11", "192.168.1.20"}, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("Discover() returned %d neighbors, want 2", len(results))
	}
	if !nudged["192.168.1.10"] || !nudged["192.168.1.11"] || !nudged["192.168.1.20"] {
		t.Fatalf("expected all target IPs to be nudged, got %v", nudged)
	}

	if results[0].IP != "192.168.1.10" || results[0].MAC != "aa:bb:cc:dd:ee:01" || results[0].Hostname != "macbook-pro" || results[0].FQDN != "macbook-pro.office.local" {
		t.Fatalf("unexpected first neighbor: %+v", results[0])
	}
	if results[1].IP != "192.168.1.20" || results[1].MAC != "aa:bb:cc:dd:ee:02" || results[1].Hostname != "" {
		t.Fatalf("unexpected second neighbor: %+v", results[1])
	}

	obs, err := NormalizeObservation(NormalizeRequest{
		SiteID:     "default",
		JobID:      "job-arp-1",
		NodeKind:   "monolith",
		NodeID:     "local",
		NodeName:   "openbadger",
		IP:         results[0].IP,
		MAC:        results[0].MAC,
		Hostname:   results[0].Hostname,
		FQDN:       results[0].FQDN,
		ObservedAt: results[0].ObservedAt,
	})
	if err != nil {
		t.Fatalf("NormalizeObservation() error = %v", err)
	}
	if obs.Type != "arp.neighbor" || obs.Evidence.SourceProtocol != "arp" {
		t.Fatalf("unexpected observation type/protocol: %+v", obs)
	}
	if len(obs.Identifiers.MACAddresses) != 1 || obs.Identifiers.MACAddresses[0] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected MAC identifiers: %+v", obs.Identifiers)
	}
	if obs.Identifiers.FQDN != "macbook-pro.office.local" {
		t.Fatalf("unexpected FQDN: %+v", obs.Identifiers)
	}
}
