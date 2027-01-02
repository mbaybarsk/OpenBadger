package collector

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	protocolarp "github.com/mbaybarsk/openbadger/internal/protocols/arp"
	protocolfp "github.com/mbaybarsk/openbadger/internal/protocols/fingerprint"
	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
	protocolsmb "github.com/mbaybarsk/openbadger/internal/protocols/smb"
	protocolssh "github.com/mbaybarsk/openbadger/internal/protocols/ssh"
	protocolwinrm "github.com/mbaybarsk/openbadger/internal/protocols/winrm"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type stubARPDiscoverer struct {
	neighbors []protocolarp.Neighbor
}

func (s stubARPDiscoverer) Discover(_ context.Context, _ []string, _ time.Duration) ([]protocolarp.Neighbor, error) {
	return s.neighbors, nil
}

type stubFPProber struct {
	results map[string]protocolfp.Result
}

func (s stubFPProber) Probe(_ context.Context, ip string, _ []int, _ time.Duration) (protocolfp.Result, error) {
	if res, ok := s.results[ip]; ok {
		return res, nil
	}
	return protocolfp.Result{IP: ip}, nil
}

type stubAutoICMPProber struct {
	alive map[string]bool
}

func (s stubAutoICMPProber) Probe(_ context.Context, ip netip.Addr, _ time.Duration) (protocolicmp.Result, error) {
	if s.alive[ip.String()] {
		return protocolicmp.Result{IP: ip, RTT: time.Millisecond, TTL: 64, ObservedAt: time.Now().UTC()}, nil
	}
	return protocolicmp.Result{}, protocolicmp.ErrNoReply
}

type recordingSSHCollector struct {
	targets []string
}

func (r *recordingSSHCollector) Collect(_ context.Context, req protocolssh.Request) (protocolssh.Result, error) {
	r.targets = append(r.targets, req.Target)
	return protocolssh.Result{Hostname: "linux-box", OSRelease: protocolssh.OSRelease{Name: "Ubuntu"}}, nil
}

type recordingSMBCollector struct {
	targets []string
}

func (r *recordingSMBCollector) Collect(_ context.Context, req protocolsmb.Request) (protocolsmb.Result, error) {
	r.targets = append(r.targets, req.Target)
	return protocolsmb.Result{Hostname: "WIN-PC01", OSName: "Windows 11"}, nil
}

type recordingWinRMCollector struct {
	targets []string
}

func (r *recordingWinRMCollector) Collect(_ context.Context, req protocolwinrm.Request) (protocolwinrm.Result, error) {
	r.targets = append(r.targets, req.Target)
	return protocolwinrm.Result{Hostname: "WIN-PC01", OSName: "Windows 11"}, nil
}

func TestAutoRunnerPortGuidedEnrichment(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2027, 1, 1, 16, 0, 0, 0, time.UTC)
	sshRec := &recordingSSHCollector{}
	smbRec := &recordingSMBCollector{}
	winrmRec := &recordingWinRMCollector{}

	runner := autoRunner{
		icmpProber: stubAutoICMPProber{
			alive: map[string]bool{"192.168.1.10": true},
		},
		arpDiscoverer: stubARPDiscoverer{
			// 192.168.1.20 is ping-silent but caught by ARP!
			neighbors: []protocolarp.Neighbor{
				{IP: "192.168.1.20", MAC: "aa:bb:cc:dd:ee:20", Hostname: "win-pc01", ObservedAt: fixedNow},
			},
		},
		fpProber: stubFPProber{
			results: map[string]protocolfp.Result{
				"192.168.1.10": {
					IP:         "192.168.1.10",
					OpenPorts:  []int{22},
					Services:   []protocolfp.ServiceInfo{{Port: 22, Protocol: "tcp", Service: "ssh"}},
					DeviceType: "server",
					ObservedAt: fixedNow,
				},
				"192.168.1.20": {
					IP:         "192.168.1.20",
					OpenPorts:  []int{445, 5985},
					Services:   []protocolfp.ServiceInfo{{Port: 445, Protocol: "tcp", Service: "smb"}, {Port: 5985, Protocol: "tcp", Service: "winrm-http"}},
					DeviceType: "workstation",
					ObservedAt: fixedNow,
				},
			},
		},
		sshCollector:   sshRec,
		smbCollector:   smbRec,
		winrmCollector: winrmRec,
		expander:       targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		now:            func() time.Time { return fixedNow },
	}

	payloadBytes, err := json.Marshal(jobtypes.AutoScanPayload{
		Targets: []jobtypes.AutoScanTarget{{CIDR: "192.168.1.10-20"}},
		CredentialProfiles: []credentials.Profile{
			{Name: "linux-ssh", Protocol: credentials.ProtocolSSH, SSH: &credentials.SSHProfile{Username: "admin", Password: "secret"}},
			{Name: "win-smb", Protocol: credentials.ProtocolSMB, SMB: &credentials.SMBProfile{Username: "Administrator", Password: "secret"}},
		},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	obs, err := runner.Run(context.Background(), RunRequest{
		Job:    jobtypes.Record{ID: "job-auto-1", SiteID: "default", Kind: "scan", Capability: "auto", Payload: payloadBytes},
		SiteID: "default",
	})
	if err != nil {
		t.Fatalf("autoRunner.Run() error = %v", err)
	}
	if len(obs) == 0 {
		t.Fatalf("expected observations from autoRunner")
	}

	// Verify port-guided routing: SSH only hit .10, SMB & WinRM only hit .20!
	if len(sshRec.targets) != 1 || sshRec.targets[0] != "192.168.1.10" {
		t.Fatalf("ssh targets = %v, want [192.168.1.10]", sshRec.targets)
	}
	if len(smbRec.targets) != 1 || smbRec.targets[0] != "192.168.1.20" {
		t.Fatalf("smb targets = %v, want [192.168.1.20]", smbRec.targets)
	}
	if len(winrmRec.targets) != 1 || winrmRec.targets[0] != "192.168.1.20" {
		t.Fatalf("winrm targets = %v, want [192.168.1.20]", winrmRec.targets)
	}
}
