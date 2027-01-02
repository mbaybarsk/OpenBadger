package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolarp "github.com/mbaybarsk/openbadger/internal/protocols/arp"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type arpRunner struct {
	discoverer protocolarp.Discoverer
	expander   targets.Expander
	now        func() time.Time
}

func newARPRunner(discoverer protocolarp.Discoverer, now func() time.Time) Runner {
	if discoverer == nil {
		discoverer = protocolarp.NewDiscoverer()
	}
	if now == nil {
		now = time.Now
	}

	return arpRunner{
		discoverer: discoverer,
		expander:   targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		now:        now,
	}
}

func (r arpRunner) Capability() string {
	return "arp"
}

func (r arpRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseARPScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	expanded, err := r.expander.Expand(payload.TargetRanges())
	if err != nil {
		return nil, fmt.Errorf("expand arp targets: %w", err)
	}
	if len(expanded) == 0 {
		return nil, nil
	}

	ips := make([]string, 0, len(expanded))
	inputByIP := make(map[string]string, len(expanded))
	for _, target := range expanded {
		ips = append(ips, target.IP)
		inputByIP[target.IP] = target.Input
	}

	neighbors, err := r.discoverer.Discover(ctx, ips, payload.Timeout())
	if err != nil {
		return nil, fmt.Errorf("arp discover: %w", err)
	}

	results := make([]observations.Observation, 0, len(neighbors))
	for _, n := range neighbors {
		observedAt := n.ObservedAt
		if observedAt.IsZero() {
			observedAt = r.now().UTC()
		}
		obs, err := protocolarp.NormalizeObservation(protocolarp.NormalizeRequest{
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
			ObservedAt:  observedAt,
		})
		if err != nil {
			continue
		}
		results = append(results, obs)
	}

	return results, nil
}
