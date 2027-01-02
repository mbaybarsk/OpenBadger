package collector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolarp "github.com/mbaybarsk/openbadger/internal/protocols/arp"
	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const defaultICMPConcurrency = 64

type icmpRunner struct {
	prober      protocolicmp.Prober
	expander    targets.Expander
	concurrency int
	now         func() time.Time
}

func newICMPRunner(prober protocolicmp.Prober, now func() time.Time) Runner {
	if prober == nil {
		prober = protocolicmp.NewRawProber()
	}

	if now == nil {
		now = time.Now
	}

	return icmpRunner{
		prober:      prober,
		expander:    targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		concurrency: defaultICMPConcurrency,
		now:         now,
	}
}

func (r icmpRunner) Capability() string {
	return "icmp"
}

func (r icmpRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseICMPScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	expanded, err := r.expander.Expand(payload.TargetRanges())
	if err != nil {
		return nil, fmt.Errorf("expand icmp targets: %w", err)
	}

	if len(expanded) == 0 {
		return nil, nil
	}

	workers := r.concurrency
	if workers <= 0 {
		workers = defaultICMPConcurrency
	}
	if workers > len(expanded) {
		workers = len(expanded)
	}

	timeout := payload.Timeout()
	slots := make([]*observations.Observation, len(expanded))
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type workItem struct {
		index  int
		target targets.ExpandedTarget
	}

	workCh := make(chan workItem)
	var firstErr error
	var errOnce sync.Once
	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range workCh {
				if runCtx.Err() != nil {
					return
				}

				ip, err := netip.ParseAddr(item.target.IP)
				if err != nil {
					setErr(fmt.Errorf("parse expanded target %q: %w", item.target.IP, err))
					return
				}

				probe, err := r.prober.Probe(runCtx, ip, timeout)
				if err != nil {
					if errors.Is(err, protocolicmp.ErrNoReply) || errors.Is(err, context.Canceled) {
						continue
					}
					setErr(fmt.Errorf("probe target %q: %w", item.target.IP, err))
					return
				}

				observedAt := probe.ObservedAt
				if observedAt.IsZero() {
					observedAt = r.now().UTC()
				}

				observation, err := protocolicmp.NormalizeAliveObservation(protocolicmp.NormalizeRequest{
					SiteID:      request.SiteID,
					JobID:       strings.TrimSpace(request.Job.ID),
					NodeKind:    request.EmitterKind,
					NodeID:      request.EmitterID,
					NodeName:    request.EmitterName,
					Version:     request.Version,
					TargetInput: item.target.Input,
					IP:          probe.IP,
					ObservedAt:  observedAt,
					RTT:         probe.RTT,
					TTL:         probe.TTL,
				})
				if err != nil {
					setErr(fmt.Errorf("normalize icmp observation for %q: %w", item.target.IP, err))
					return
				}

				obsCopy := observation
				slots[item.index] = &obsCopy
			}
		}()
	}

	for idx, target := range expanded {
		select {
		case <-runCtx.Done():
			break
		case workCh <- workItem{index: idx, target: target}:
		}
		if runCtx.Err() != nil {
			break
		}
	}
	close(workCh)
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	results := make([]observations.Observation, 0, len(expanded))
	for _, obs := range slots {
		if obs != nil {
			results = append(results, *obs)
		}
	}

	if len(results) > 0 {
		neighborMACs := protocolicmp.LookupNeighborMACs(ctx)
		for i := range results {
			if results[i].Target == nil {
				continue
			}
			if mac, ok := neighborMACs[results[i].Target.IP]; ok && mac != "" {
				if results[i].Identifiers == nil {
					results[i].Identifiers = &observations.Identifiers{}
				}
				results[i].Identifiers.MACAddresses = []string{mac}
			}
			if host, fqdn := protocolarp.ResolvePTR(ctx, results[i].Target.IP, 300*time.Millisecond); host != "" {
				if results[i].Identifiers == nil {
					results[i].Identifiers = &observations.Identifiers{}
				}
				results[i].Identifiers.Hostnames = []string{host}
				if fqdn != "" {
					results[i].Identifiers.FQDN = fqdn
				}
				results[i].Target.Hostname = host
			}
		}
	}

	return results, nil
}
