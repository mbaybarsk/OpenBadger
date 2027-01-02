package collector

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolfp "github.com/mbaybarsk/openbadger/internal/protocols/fingerprint"
	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const defaultFingerprintConcurrency = 32

type fingerprintRunner struct {
	prober      protocolfp.Prober
	expander    targets.Expander
	concurrency int
	now         func() time.Time
}

func newFingerprintRunner(prober protocolfp.Prober, now func() time.Time) Runner {
	if prober == nil {
		prober = protocolfp.NewProber()
	}
	if now == nil {
		now = time.Now
	}

	return fingerprintRunner{
		prober:      prober,
		expander:    targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		concurrency: defaultFingerprintConcurrency,
		now:         now,
	}
}

func (r fingerprintRunner) Capability() string {
	return "fingerprint"
}

func (r fingerprintRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseFingerprintScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	expanded, err := r.expander.Expand(payload.TargetRanges())
	if err != nil {
		return nil, fmt.Errorf("expand fingerprint targets: %w", err)
	}
	if len(expanded) == 0 {
		return nil, nil
	}

	// Best-effort local SSDP multicast discovery in parallel with TCP probing.
	ssdpCh := make(chan map[string]protocolfp.SSDPInfo, 1)
	go func() {
		ssdpCh <- protocolfp.DiscoverSSDP(ctx, 700*time.Millisecond)
	}()

	workers := r.concurrency
	if workers <= 0 {
		workers = defaultFingerprintConcurrency
	}
	if workers > len(expanded) {
		workers = len(expanded)
	}

	timeout := payload.Timeout()
	ports := payload.Ports
	if len(ports) == 0 {
		ports = protocolfp.DefaultPorts
	}

	resultsByIdx := make([]*protocolfp.Result, len(expanded))
	type workItem struct {
		index  int
		target targets.ExpandedTarget
	}

	workCh := make(chan workItem)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range workCh {
				if ctx.Err() != nil {
					return
				}
				res, err := r.prober.Probe(ctx, item.target.IP, ports, timeout)
				if err != nil || len(res.OpenPorts) == 0 {
					continue
				}
				resCopy := res
				resultsByIdx[item.index] = &resCopy
			}
		}()
	}

	for idx, target := range expanded {
		select {
		case <-ctx.Done():
		case workCh <- workItem{index: idx, target: target}:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(workCh)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ssdpMap := <-ssdpCh
	neighborMACs := protocolicmp.LookupNeighborMACs(ctx)

	emitted := make([]observations.Observation, 0)
	for idx, res := range resultsByIdx {
		target := expanded[idx]
		ssdpInfo, hasSSDP := ssdpMap[target.IP]
		if res == nil && !hasSSDP {
			continue
		}
		if res == nil {
			rCopy := protocolfp.Result{
				IP:           target.IP,
				SSDPServer:   ssdpInfo.Server,
				SSDPLocation: ssdpInfo.Location,
				ObservedAt:   r.now().UTC(),
			}
			protocolfp.InferFacts(&rCopy)
			res = &rCopy
		} else if hasSSDP {
			res.SSDPServer = ssdpInfo.Server
			res.SSDPLocation = ssdpInfo.Location
			protocolfp.InferFacts(res)
		}

		obs, err := protocolfp.NormalizeObservation(protocolfp.NormalizeRequest{
			SiteID:      request.SiteID,
			JobID:       strings.TrimSpace(request.Job.ID),
			NodeKind:    request.EmitterKind,
			NodeID:      request.EmitterID,
			NodeName:    request.EmitterName,
			Version:     request.Version,
			TargetInput: target.Input,
			MAC:         neighborMACs[target.IP],
			Result:      *res,
		})
		if err != nil {
			continue
		}
		emitted = append(emitted, obs)
	}

	return emitted, nil
}
