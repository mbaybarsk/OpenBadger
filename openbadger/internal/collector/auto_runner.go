package collector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolarp "github.com/mbaybarsk/openbadger/internal/protocols/arp"
	protocolfp "github.com/mbaybarsk/openbadger/internal/protocols/fingerprint"
	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
	protocolsmb "github.com/mbaybarsk/openbadger/internal/protocols/smb"
	protocolsnmp "github.com/mbaybarsk/openbadger/internal/protocols/snmp"
	protocolssh "github.com/mbaybarsk/openbadger/internal/protocols/ssh"
	protocolwinrm "github.com/mbaybarsk/openbadger/internal/protocols/winrm"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const (
	defaultAutoLivenessConcurrency = 64
	defaultAutoEnrichConcurrency   = 24
	smallTargetDirectProbeLimit    = 32
)

type autoRunner struct {
	icmpProber     protocolicmp.Prober
	arpDiscoverer  protocolarp.Discoverer
	fpProber       protocolfp.Prober
	smbCollector   protocolsmb.Collector
	sshCollector   protocolssh.Collector
	winrmCollector protocolwinrm.Collector
	snmpCollector  protocolsnmp.Collector
	expander       targets.Expander
	now            func() time.Time
}

func newAutoRunner(now func() time.Time) Runner {
	if now == nil {
		now = time.Now
	}

	return autoRunner{
		icmpProber:     protocolicmp.NewRawProber(),
		arpDiscoverer:  protocolarp.NewDiscoverer(),
		fpProber:       protocolfp.NewProber(),
		smbCollector:   protocolsmb.NewCollector(),
		sshCollector:   protocolssh.NewCollector(),
		winrmCollector: protocolwinrm.NewCollector(),
		snmpCollector:  protocolsnmp.NewCollector(nil),
		expander:       targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		now:            now,
	}
}

func (r autoRunner) Capability() string {
	return "auto"
}

func (r autoRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseAutoScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	expanded, err := r.expander.Expand(payload.TargetRanges())
	if err != nil {
		return nil, fmt.Errorf("expand auto targets: %w", err)
	}
	if len(expanded) == 0 {
		return nil, nil
	}

	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}

	timeout := payload.Timeout()
	livenessTimeout := timeout
	if livenessTimeout > 800*time.Millisecond {
		livenessTimeout = 800 * time.Millisecond
	}

	inputByIP := make(map[string]string, len(expanded))
	allIPs := make([]string, 0, len(expanded))
	for _, t := range expanded {
		inputByIP[t.IP] = t.Input
		allIPs = append(allIPs, t.IP)
	}

	var allObs []observations.Observation
	aliveSet := make(map[string]bool)
	macByIP := make(map[string]string)

	// Start best-effort SSDP multicast discovery in parallel with Stage 1.
	ssdpCh := make(chan map[string]protocolfp.SSDPInfo, 1)
	go func() {
		ssdpCh <- protocolfp.DiscoverSSDP(ctx, 700*time.Millisecond)
	}()

	// Stage 1A: Fast concurrent ICMP liveness sweep.
	if r.icmpProber != nil {
		icmpSlots := make([]*observations.Observation, len(expanded))
		workers := defaultAutoLivenessConcurrency
		if workers > len(expanded) {
			workers = len(expanded)
		}
		type item struct {
			idx    int
			target targets.ExpandedTarget
		}
		ch := make(chan item)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for it := range ch {
					if ctx.Err() != nil {
						return
					}
					ip, parseErr := netip.ParseAddr(it.target.IP)
					if parseErr != nil {
						continue
					}
					probe, probeErr := r.icmpProber.Probe(ctx, ip, livenessTimeout)
					if probeErr != nil {
						continue
					}
					obsAt := probe.ObservedAt
					if obsAt.IsZero() {
						obsAt = nowFn().UTC()
					}
					obs, normErr := protocolicmp.NormalizeAliveObservation(protocolicmp.NormalizeRequest{
						SiteID:      request.SiteID,
						JobID:       strings.TrimSpace(request.Job.ID),
						NodeKind:    request.EmitterKind,
						NodeID:      request.EmitterID,
						NodeName:    request.EmitterName,
						Version:     request.Version,
						TargetInput: it.target.Input,
						IP:          probe.IP,
						ObservedAt:  obsAt,
						RTT:         probe.RTT,
						TTL:         probe.TTL,
					})
					if normErr != nil {
						continue
					}
					obsCopy := obs
					icmpSlots[it.idx] = &obsCopy
				}
			}()
		}
		for idx, t := range expanded {
			select {
			case <-ctx.Done():
			case ch <- item{idx: idx, target: t}:
			}
			if ctx.Err() != nil {
				break
			}
		}
		close(ch)
		wg.Wait()

		for _, obs := range icmpSlots {
			if obs != nil {
				allObs = append(allObs, *obs)
				if obs.Target != nil && obs.Target.IP != "" {
					aliveSet[obs.Target.IP] = true
				}
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Stage 1B: Local ARP / neighbor table discovery + Reverse DNS (catches ping-silent hosts).
	if r.arpDiscoverer != nil {
		neighbors, arpErr := r.arpDiscoverer.Discover(ctx, allIPs, livenessTimeout)
		if arpErr == nil {
			for _, n := range neighbors {
				aliveSet[n.IP] = true
				if n.MAC != "" {
					macByIP[n.IP] = n.MAC
				}
				obsAt := n.ObservedAt
				if obsAt.IsZero() {
					obsAt = nowFn().UTC()
				}
				obs, normErr := protocolarp.NormalizeObservation(protocolarp.NormalizeRequest{
					SiteID:      request.SiteID,
					JobID:       strings.TrimSpace(request.Job.ID),
					NodeKind:    request.EmitterKind,
					NodeID:      request.EmitterID,
					NodeName:    request.EmitterName,
					Version:     request.Version,
					TargetInput: inputByIP[n.IP],
					IP:          n.IP,
					MAC:         n.MAC,
					Hostname:    n.Hostname,
					FQDN:        n.FQDN,
					ObservedAt:  obsAt,
				})
				if normErr == nil {
					allObs = append(allObs, obs)
				}
			}
		}
	}

	ssdpMap := <-ssdpCh
	for ip := range ssdpMap {
		if _, inTarget := inputByIP[ip]; inTarget {
			aliveSet[ip] = true
		}
	}

	// For small ranges or single-host rescans, probe all expanded IPs even if ICMP/ARP missed them.
	probeIPs := make([]string, 0, len(aliveSet))
	if len(expanded) <= smallTargetDirectProbeLimit {
		probeIPs = append(probeIPs, allIPs...)
	} else {
		for ip := range aliveSet {
			probeIPs = append(probeIPs, ip)
		}
		sort.Strings(probeIPs)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Stage 2: Lightweight TCP port & service fingerprinting on active candidates.
	openPortsByIP := make(map[string]map[int]bool, len(probeIPs))
	if r.fpProber != nil && len(probeIPs) > 0 {
		fpResults := make([]*protocolfp.Result, len(probeIPs))
		workers := defaultAutoEnrichConcurrency
		if workers > len(probeIPs) {
			workers = len(probeIPs)
		}
		idxCh := make(chan int)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range idxCh {
					if ctx.Err() != nil {
						return
					}
					res, fpErr := r.fpProber.Probe(ctx, probeIPs[idx], protocolfp.DefaultPorts, minAutoDuration(timeout, 1200*time.Millisecond))
					if fpErr != nil || len(res.OpenPorts) == 0 {
						continue
					}
					resCopy := res
					fpResults[idx] = &resCopy
				}
			}()
		}
		for idx := range probeIPs {
			select {
			case <-ctx.Done():
			case idxCh <- idx:
			}
			if ctx.Err() != nil {
				break
			}
		}
		close(idxCh)
		wg.Wait()

		for idx, res := range fpResults {
			ip := probeIPs[idx]
			ssdpInfo, hasSSDP := ssdpMap[ip]
			if res == nil && !hasSSDP {
				continue
			}
			aliveSet[ip] = true
			if res == nil {
				rCopy := protocolfp.Result{
					IP:           ip,
					SSDPServer:   ssdpInfo.Server,
					SSDPLocation: ssdpInfo.Location,
					ObservedAt:   nowFn().UTC(),
				}
				protocolfp.InferFacts(&rCopy)
				res = &rCopy
			} else if hasSSDP {
				res.SSDPServer = ssdpInfo.Server
				res.SSDPLocation = ssdpInfo.Location
				protocolfp.InferFacts(res)
			}

			if len(res.OpenPorts) > 0 {
				portMap := make(map[int]bool, len(res.OpenPorts))
				for _, p := range res.OpenPorts {
					portMap[p] = true
				}
				openPortsByIP[ip] = portMap
			}

			obs, normErr := protocolfp.NormalizeObservation(protocolfp.NormalizeRequest{
				SiteID:      request.SiteID,
				JobID:       strings.TrimSpace(request.Job.ID),
				NodeKind:    request.EmitterKind,
				NodeID:      request.EmitterID,
				NodeName:    request.EmitterName,
				Version:     request.Version,
				TargetInput: inputByIP[ip],
				MAC:         macByIP[ip],
				Result:      *res,
			})
			if normErr == nil {
				allObs = append(allObs, obs)
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Stage 3: Port-guided protocol enrichment on confirmed alive hosts.
	aliveList := make([]string, 0, len(aliveSet))
	for ip := range aliveSet {
		aliveList = append(aliveList, ip)
	}
	sort.Strings(aliveList)

	creds := indexAutoCredentials(payload.CredentialProfiles)

	if len(aliveList) > 0 {
		enrichSlots := make([][]observations.Observation, len(aliveList))
		workers := defaultAutoEnrichConcurrency
		if workers > len(aliveList) {
			workers = len(aliveList)
		}
		idxCh := make(chan int)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range idxCh {
					if ctx.Err() != nil {
						return
					}
					ip := aliveList[idx]
					ports := openPortsByIP[ip]
					enrichSlots[idx] = r.enrichHost(ctx, request, ip, inputByIP[ip], ports, creds, timeout)
				}
			}()
		}
		for idx := range aliveList {
			select {
			case <-ctx.Done():
			case idxCh <- idx:
			}
			if ctx.Err() != nil {
				break
			}
		}
		close(idxCh)
		wg.Wait()

		for _, list := range enrichSlots {
			allObs = append(allObs, list...)
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Best-effort neighbor MAC attachment for any observations still missing a MAC.
	if len(allObs) > 0 {
		if len(macByIP) == 0 {
			macByIP = protocolicmp.LookupNeighborMACs(ctx)
		}
		for i := range allObs {
			if allObs[i].Target == nil {
				continue
			}
			if allObs[i].Identifiers != nil && len(allObs[i].Identifiers.MACAddresses) > 0 {
				continue
			}
			if mac, ok := macByIP[allObs[i].Target.IP]; ok && mac != "" {
				if allObs[i].Identifiers == nil {
					allObs[i].Identifiers = &observations.Identifiers{}
				}
				allObs[i].Identifiers.MACAddresses = []string{mac}
			}
		}
	}

	return allObs, nil
}

type autoCredentialSet struct {
	snmp  []credentials.Profile
	ssh   []credentials.Profile
	winrm []credentials.Profile
	smb   []credentials.Profile
}

func indexAutoCredentials(profiles []credentials.Profile) autoCredentialSet {
	var set autoCredentialSet
	for _, p := range profiles {
		switch credentials.NormalizeProtocol(p.Protocol) {
		case credentials.ProtocolSNMP:
			if p.SNMP != nil {
				set.snmp = append(set.snmp, p)
			}
		case credentials.ProtocolSSH:
			if p.SSH != nil {
				set.ssh = append(set.ssh, p)
			}
		case credentials.ProtocolWinRM:
			if p.WinRM != nil {
				set.winrm = append(set.winrm, p)
				// Also derive SMB credential from WinRM credential for port 445 enrichment.
				derived := p
				derived.Protocol = credentials.ProtocolSMB
				derived.SMB = &credentials.SMBProfile{
					Username: p.WinRM.Username,
					Password: p.WinRM.Password,
				}
				set.smb = append(set.smb, derived)
			}
		case credentials.ProtocolSMB:
			if p.SMB != nil {
				set.smb = append(set.smb, p)
				// Also derive WinRM HTTP credential from SMB credential for port 5985 enrichment.
				username := strings.TrimSpace(p.SMB.Username)
				if d := strings.TrimSpace(p.SMB.Domain); d != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
					username = d + `\` + username
				}
				useHTTPS := false
				derived := p
				derived.Protocol = credentials.ProtocolWinRM
				derived.WinRM = &credentials.WinRMProfile{
					Username:  username,
					Password:  p.SMB.Password,
					UseHTTPS:  &useHTTPS,
					AllowHTTP: true,
				}
				set.winrm = append(set.winrm, derived)
			}
		}
	}
	return set
}

func (r autoRunner) enrichHost(
	ctx context.Context,
	request RunRequest,
	ip string,
	targetInput string,
	openPorts map[int]bool,
	creds autoCredentialSet,
	timeout time.Duration,
) []observations.Observation {
	var out []observations.Observation
	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}

	// 1. Port-guided SMB enrichment when TCP 445 is open (works with or without credentials).
	if openPorts[445] && r.smbCollector != nil {
		var smbCred *credentials.SMBProfile
		var credRef string
		if len(creds.smb) > 0 {
			smbCred = creds.smb[0].SMB
			credRef = creds.smb[0].Reference()
		}
		res, err := r.smbCollector.Collect(ctx, protocolsmb.Request{
			Target:     ip,
			Port:       445,
			Timeout:    timeout,
			Credential: smbCred,
		})
		if err == nil || (errors.Is(err, protocolsmb.ErrAuthentication) && (res.Hostname != "" || res.OSName != "")) {
			if err != nil {
				res.AuthError = err.Error()
			}
			if obsList, normErr := protocolsmb.NormalizeObservations(protocolsmb.NormalizeContext{
				SiteID:            request.SiteID,
				JobID:             strings.TrimSpace(request.Job.ID),
				NodeKind:          request.EmitterKind,
				NodeID:            request.EmitterID,
				NodeName:          request.EmitterName,
				Version:           request.Version,
				TargetInput:       targetInput,
				TargetIP:          ip,
				Port:              445,
				ObservedAt:        nowFn().UTC(),
				CredentialProfile: credRef,
			}, res); normErr == nil {
				out = append(out, obsList...)
			}
		}
	}

	// 2. Port-guided SSH enrichment when TCP 22 is open and SSH credentials are available.
	if openPorts[22] && r.sshCollector != nil && len(creds.ssh) > 0 {
		for _, prof := range creds.ssh {
			if ctx.Err() != nil {
				break
			}
			port := credentials.DefaultSSHPort(prof.SSH.Port)
			res, err := r.sshCollector.Collect(ctx, protocolssh.Request{
				Target:     ip,
				Port:       port,
				Timeout:    timeout,
				Credential: *prof.SSH,
			})
			if err != nil {
				continue
			}
			if obsList, normErr := protocolssh.NormalizeObservations(protocolssh.NormalizeContext{
				SiteID:            request.SiteID,
				JobID:             strings.TrimSpace(request.Job.ID),
				NodeKind:          request.EmitterKind,
				NodeID:            request.EmitterID,
				NodeName:          request.EmitterName,
				Version:           request.Version,
				TargetInput:       targetInput,
				TargetIP:          ip,
				Port:              port,
				ObservedAt:        nowFn().UTC(),
				CredentialProfile: prof.Reference(),
			}, res); normErr == nil {
				out = append(out, obsList...)
			}
			break
		}
	}

	// 3. Port-guided WinRM enrichment when TCP 5985 or 5986 is open and WinRM/SMB credentials exist.
	if (openPorts[5985] || openPorts[5986]) && r.winrmCollector != nil && len(creds.winrm) > 0 {
		for _, prof := range creds.winrm {
			if ctx.Err() != nil {
				break
			}
			winrmCred := *prof.WinRM
			useHTTPS := credentials.WinRMUsesHTTPS(&winrmCred)
			// Match transport to whichever WinRM port is actually open on this host.
			if useHTTPS && !openPorts[5986] && openPorts[5985] {
				f := false
				winrmCred.UseHTTPS = &f
				winrmCred.AllowHTTP = true
				useHTTPS = false
			} else if !useHTTPS && !openPorts[5985] && openPorts[5986] {
				t := true
				winrmCred.UseHTTPS = &t
				winrmCred.InsecureTLS = true
				useHTTPS = true
			}
			port := credentials.DefaultWinRMPort(winrmCred.Port, useHTTPS)
			winrmTimeout := timeout
			if winrmTimeout < 45*time.Second {
				winrmTimeout = 45 * time.Second
			}
			res, err := r.winrmCollector.Collect(ctx, protocolwinrm.Request{
				Target:     ip,
				Port:       port,
				Timeout:    winrmTimeout,
				Credential: winrmCred,
			})
			if err != nil {
				continue
			}
			if obsList, normErr := protocolwinrm.NormalizeObservations(protocolwinrm.NormalizeContext{
				SiteID:            request.SiteID,
				JobID:             strings.TrimSpace(request.Job.ID),
				NodeKind:          request.EmitterKind,
				NodeID:            request.EmitterID,
				NodeName:          request.EmitterName,
				Version:           request.Version,
				TargetInput:       targetInput,
				TargetIP:          ip,
				Port:              port,
				ObservedAt:        nowFn().UTC(),
				CredentialProfile: prof.Reference(),
			}, res); normErr == nil {
				out = append(out, obsList...)
			}
			break
		}
	}

	// 4. SNMP enrichment on alive hosts when SNMP credentials are available.
	if r.snmpCollector != nil && len(creds.snmp) > 0 {
		for _, prof := range creds.snmp {
			if ctx.Err() != nil {
				break
			}
			port := credentials.DefaultSNMPPort(prof.SNMP.Port)
			res, err := r.snmpCollector.Collect(ctx, protocolsnmp.Request{
				Target:     ip,
				Port:       port,
				Timeout:    minAutoDuration(timeout, 1500*time.Millisecond),
				Retries:    1,
				Credential: *prof.SNMP,
			})
			if err != nil {
				continue
			}
			if obsList, normErr := protocolsnmp.NormalizeObservations(protocolsnmp.NormalizeContext{
				SiteID:            request.SiteID,
				JobID:             strings.TrimSpace(request.Job.ID),
				NodeKind:          request.EmitterKind,
				NodeID:            request.EmitterID,
				NodeName:          request.EmitterName,
				Version:           request.Version,
				TargetInput:       targetInput,
				TargetIP:          ip,
				Port:              port,
				ObservedAt:        nowFn().UTC(),
				CredentialProfile: prof.Reference(),
			}, res); normErr == nil {
				out = append(out, obsList...)
			}
			break
		}
	}

	return out
}

func minAutoDuration(a, b time.Duration) time.Duration {
	if a > 0 && a < b {
		return a
	}
	return b
}
