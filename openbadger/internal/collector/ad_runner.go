package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
	protocolad "github.com/mbaybarsk/openbadger/internal/protocols/ad"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type adRunner struct {
	collector protocolad.Collector
	expander  targets.Expander
	now       func() time.Time
}

func newADRunner(collector protocolad.Collector, now func() time.Time) Runner {
	if collector == nil {
		collector = protocolad.NewCollector()
	}
	if now == nil {
		now = time.Now
	}

	return adRunner{
		collector: collector,
		expander:  targets.Expander{MaxTargets: targets.DefaultMaxExpandedTargets},
		now:       now,
	}
}

func (r adRunner) Capability() string {
	return "ad"
}

func (r adRunner) Run(ctx context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	payload, err := jobtypes.ParseADScanPayload(request.Job.Payload)
	if err != nil {
		return nil, err
	}

	servers, err := r.resolveServers(payload)
	if err != nil {
		return nil, err
	}

	cred := payload.Credential()
	baseDN := payload.EffectiveBaseDN()
	security := payload.EffectiveSecurity()
	port := payload.EffectivePort()
	timeout := payload.Timeout()
	resolveDNS := payload.ShouldResolveDNS()

	nowFn := r.now
	if nowFn == nil {
		nowFn = time.Now
	}

	seen := make(map[string]struct{})
	results := make([]observations.Observation, 0)
	var firstErr error
	succeeded := 0

	for _, server := range servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		res, err := r.collector.Collect(ctx, protocolad.Request{
			Server:          server,
			Port:            port,
			BaseDN:          baseDN,
			Security:        security,
			Timeout:         timeout,
			IncludeDisabled: payload.IncludeDisabled,
			ResolveDNS:      resolveDNS,
			Credential:      cred,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if len(servers) == 1 {
				return nil, fmt.Errorf("collect ad server %q: %w", server, err)
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("collect ad server %q: %w", server, err)
			}
			continue
		}

		succeeded++
		deduped := make([]protocolad.Computer, 0, len(res.Computers))
		for _, comp := range res.Computers {
			key := computerDedupKey(comp)
			if key != "" {
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
			}
			deduped = append(deduped, comp)
		}
		res.Computers = deduped

		observedAt := nowFn().UTC()
		normalized, err := protocolad.NormalizeObservations(protocolad.NormalizeContext{
			SiteID:            request.SiteID,
			JobID:             strings.TrimSpace(request.Job.ID),
			NodeKind:          request.EmitterKind,
			NodeID:            request.EmitterID,
			NodeName:          request.EmitterName,
			Version:           request.Version,
			Server:            server,
			Port:              port,
			ObservedAt:        observedAt,
			CredentialProfile: payload.CredentialReference(),
		}, res)
		if err != nil {
			return nil, fmt.Errorf("normalize ad observations for %q: %w", server, err)
		}

		results = append(results, normalized...)
	}

	if succeeded == 0 && firstErr != nil {
		return nil, firstErr
	}

	return results, nil
}

func (r adRunner) resolveServers(payload jobtypes.ADScanPayload) ([]string, error) {
	if s := strings.TrimSpace(payload.Server); s != "" {
		return []string{s}, nil
	}
	if len(payload.Targets) > 0 {
		expanded, err := r.expander.Expand(payload.TargetRanges())
		if err != nil {
			return nil, fmt.Errorf("expand ad targets: %w", err)
		}
		servers := make([]string, 0, len(expanded))
		for _, t := range expanded {
			servers = append(servers, t.IP)
		}
		return servers, nil
	}
	if s := payload.EffectiveServer(); s != "" {
		return []string{s}, nil
	}
	return nil, fmt.Errorf("ad server or targets are required")
}

func computerDedupKey(comp protocolad.Computer) string {
	if guid := strings.ToLower(strings.TrimSpace(comp.ObjectGUID)); guid != "" {
		return "guid:" + guid
	}
	if dn := strings.ToLower(strings.TrimSpace(comp.DistinguishedName)); dn != "" {
		return "dn:" + dn
	}
	if fqdn := strings.ToLower(strings.TrimSpace(comp.FQDN)); fqdn != "" {
		return "fqdn:" + fqdn
	}
	return ""
}
