package fingerprint

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestInferFacts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		res            Result
		wantVendor     string
		wantOS         string
		wantDeviceType string
		wantHost       string
	}{
		{
			name: "synology nas via http title",
			res: Result{
				IP:        "192.168.1.50",
				OpenPorts: []int{5000, 5001},
				Services: []ServiceInfo{
					{Port: 5000, Protocol: "tcp", Service: "http-dsm", HTTPTitle: "Synology DiskStation - DSM"},
				},
			},
			wantVendor:     "Synology",
			wantOS:         "Synology DSM",
			wantDeviceType: "storage",
		},
		{
			name: "hp laserjet printer",
			res: Result{
				IP:        "192.168.1.60",
				OpenPorts: []int{80, 9100},
				Services: []ServiceInfo{
					{Port: 80, Protocol: "tcp", Service: "http", HTTPTitle: "HP LaserJet Pro M404dn"},
					{Port: 9100, Protocol: "tcp", Service: "jetdirect"},
				},
			},
			wantVendor:     "HP",
			wantDeviceType: "printer",
		},
		{
			name: "ubuntu linux server via ssh banner",
			res: Result{
				IP:        "192.168.1.70",
				OpenPorts: []int{22},
				Services: []ServiceInfo{
					{Port: 22, Protocol: "tcp", Service: "ssh", Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
				},
			},
			wantOS:         "Ubuntu Linux",
			wantDeviceType: "server",
		},
		{
			name: "windows workstation via rdp and smb",
			res: Result{
				IP:        "192.168.1.80",
				OpenPorts: []int{445, 3389},
				Services: []ServiceInfo{
					{Port: 445, Protocol: "tcp", Service: "smb"},
					{Port: 3389, Protocol: "tcp", Service: "rdp"},
				},
			},
			wantOS:         "Windows",
			wantDeviceType: "workstation",
		},
		{
			name: "ubiquiti unifi via tls cn",
			res: Result{
				IP:        "192.168.1.2",
				OpenPorts: []int{443, 8443},
				Services: []ServiceInfo{
					{Port: 8443, Protocol: "tcp", Service: "https-alt", TLSCommonName: "unifi-gw.office.local", TLSOrg: "Ubiquiti Inc."},
				},
			},
			wantVendor:     "Ubiquiti",
			wantDeviceType: "network",
			wantHost:       "unifi-gw",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.res
			InferFacts(&res)
			if tc.wantVendor != "" && res.Vendor != tc.wantVendor {
				t.Fatalf("Vendor = %q, want %q", res.Vendor, tc.wantVendor)
			}
			if tc.wantOS != "" && res.OSName != tc.wantOS {
				t.Fatalf("OSName = %q, want %q", res.OSName, tc.wantOS)
			}
			if tc.wantDeviceType != "" && res.DeviceType != tc.wantDeviceType {
				t.Fatalf("DeviceType = %q, want %q", res.DeviceType, tc.wantDeviceType)
			}
			if tc.wantHost != "" && res.Hostname != tc.wantHost {
				t.Fatalf("Hostname = %q, want %q", res.Hostname, tc.wantHost)
			}
		})
	}
}

func TestDefaultProberLocalHTTPAndNormalize(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24")
		_, _ = w.Write([]byte("<html><head><title>Proxmox Virtual Environment</title></head><body>ok</body></html>"))
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort() error = %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) error = %v", portStr, err)
	}

	prober := NewProber()
	prober.DisablePTR = true

	res, err := prober.Probe(context.Background(), "127.0.0.1", []int{port}, time.Second)
	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if len(res.OpenPorts) != 1 || res.OpenPorts[0] != port {
		t.Fatalf("OpenPorts = %v, want [%d]", res.OpenPorts, port)
	}

	obs, err := NormalizeObservation(NormalizeRequest{
		SiteID:   "default",
		JobID:    "job-fp-1",
		NodeKind: "monolith",
		NodeID:   "local",
		NodeName: "openbadger",
		MAC:      "aa:bb:cc:dd:ee:10",
		Result:   res,
	})
	if err != nil {
		t.Fatalf("NormalizeObservation() error = %v", err)
	}
	if obs.Type != "fingerprint.host" || obs.Evidence.SourceProtocol != "fingerprint" {
		t.Fatalf("unexpected observation: %+v", obs)
	}
}
