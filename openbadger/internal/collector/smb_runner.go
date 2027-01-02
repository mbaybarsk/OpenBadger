package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
	protocolsmb "github.com/mbaybarsk/openbadger/internal/protocols/smb"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const defaultSMBConcurrency = 32

type smbRunner struct {
	collector   protocolsmb.Collector
	expander    targets.Expander
	concurrency int
	now         func() time.Time
}

func newSMBRunner(collector protocolsmb.Collector, now func() time.Time) Runner {
	if collector == nil {
		collector = protocolsmb.NewCollector()
	}
	if now == nil {
		now = time.Now
	}
	return smbRunner{
		collector:   collector,
		expander:    targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		concurrency: defaultSMBConcurrency,
		now:         now,
	}
}

func (r smbRunner) Capability() string {
	return "smb"
}

func (r smbRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseSMBScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	expanded, err := r.expander.Expand(payload.TargetRanges())
	if err != nil {
		return nil, fmt.Errorf("expand smb targets: %w", err)
	}
	if len(expanded) == 0 {
		return nil, nil
	}

	workers := r.concurrency
	if workers <= 0 {
		workers = defaultSMBConcurrency
	}
	if workers > len(expanded) {
		workers = len(expanded)
	}

	timeout := payload.Timeout()
	port := payload.EffectivePort()
	cred := payload.Credential()
	credRef := payload.CredentialReference()

	slots := make([][]observations.Observation, len(expanded))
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

				res, err := r.collector.Collect(ctx, protocolsmb.Request{
					Target:     item.target.IP,
					Port:       port,
					Timeout:    timeout,
					Credential: cred,
				})
				if err != nil {
					if errors.Is(err, protocolsmb.ErrNoResponse) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						continue
					}
					// If authentication failed but we still got NTLM Type 2 host info, still emit the discovery observation!
					if errors.Is(err, protocolsmb.ErrAuthentication) && (res.Hostname != "" || res.OSName != "") {
						res.AuthError = err.Error()
					} else {
						continue
					}
				}

				obsList, err := protocolsmb.NormalizeObservations(protocolsmb.NormalizeContext{
					SiteID:            request.SiteID,
					JobID:             strings.TrimSpace(request.Job.ID),
					NodeKind:          request.EmitterKind,
					NodeID:            request.EmitterID,
					NodeName:          request.EmitterName,
					Version:           request.Version,
					TargetInput:       item.target.Input,
					TargetIP:          item.target.IP,
					Port:              port,
					ObservedAt:        r.now().UTC(),
					CredentialProfile: credRef,
				}, res)
				if err != nil {
					continue
				}
				slots[item.index] = obsList
			}
		}()
	}

	for idx, target := range expanded {
		select {
		case <-ctx.Done():
			break
		case workCh <- workItem{index: idx, target: target}:
		}
	}
	close(workCh)
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	results := make([]observations.Observation, 0)
	for _, list := range slots {
		results = append(results, list...)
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
		}
	}

	return results, nil
}
