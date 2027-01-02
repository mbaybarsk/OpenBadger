package collector

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/observations"
)

const (
	DefaultEmitterKind = "monolith"
	DefaultEmitterID   = "local"
	DefaultEmitterName = "openbadger"
)

type Runner interface {
	Capability() string
	Run(ctx context.Context, request RunRequest) ([]observations.Observation, error)
}

type RunRequest struct {
	Job         jobtypes.Record
	SiteID      string
	EmitterKind string
	EmitterID   string
	EmitterName string
	Version     string
}

func (r RunRequest) normalized() RunRequest {
	out := r
	if strings.TrimSpace(out.SiteID) == "" {
		out.SiteID = strings.TrimSpace(out.Job.SiteID)
	}
	if strings.TrimSpace(out.EmitterKind) == "" {
		out.EmitterKind = DefaultEmitterKind
	}
	if strings.TrimSpace(out.EmitterID) == "" {
		out.EmitterID = DefaultEmitterID
	}
	if strings.TrimSpace(out.EmitterName) == "" {
		out.EmitterName = DefaultEmitterName
	}
	return out
}

type Registry struct {
	byCapability map[string]Runner
}

func NewRegistry(runners ...Runner) Registry {
	registry := Registry{byCapability: make(map[string]Runner, len(runners))}
	for _, runner := range runners {
		if runner == nil {
			continue
		}

		registry.byCapability[strings.ToLower(strings.TrimSpace(runner.Capability()))] = runner
	}

	return registry
}

func NewDefaultRegistry() Registry {
	return NewRegistry(
		newDemoRunner(nil),
		newICMPRunner(nil, nil),
		newARPRunner(nil, nil),
		newFingerprintRunner(nil, nil),
		newAutoRunner(nil),
		newSNMPRunner(nil, nil),
		newSSHRunner(nil, nil),
		newWinRMRunner(nil, nil),
		newSMBRunner(nil, nil),
		newADRunner(nil, nil),
	)
}

func (r Registry) Select(job jobtypes.Record) Runner {
	if strings.EqualFold(strings.TrimSpace(job.Kind), "demo") {
		return r.byCapability["demo"]
	}

	return r.byCapability[strings.ToLower(strings.TrimSpace(job.Capability))]
}

type demoRunner struct {
	now func() time.Time
}

func newDemoRunner(now func() time.Time) Runner {
	if now == nil {
		now = time.Now
	}

	return demoRunner{now: now}
}

func (r demoRunner) Capability() string {
	return "demo"
}

func (r demoRunner) Run(_ context.Context, request RunRequest) ([]observations.Observation, error) {
	request, err := validateRunRequest(request)
	if err != nil {
		return nil, err
	}

	protocol := strings.ToLower(strings.TrimSpace(request.Job.Capability))
	if protocol == "" {
		protocol = "icmp"
	}

	observedAt := r.now().UTC().Truncate(time.Second)
	observation := observations.Observation{
		SchemaVersion: observations.SchemaVersion,
		ObservationID: uuid.NewString(),
		Type:          "icmp.alive",
		Scope:         "sighting",
		SiteID:        request.SiteID,
		JobID:         strings.TrimSpace(request.Job.ID),
		Emitter: &observations.Emitter{
			Kind:       request.EmitterKind,
			ID:         request.EmitterID,
			Name:       request.EmitterName,
			Version:    strings.TrimSpace(request.Version),
			Capability: protocol,
		},
		ObservedAt: observedAt,
		Target: &observations.Target{
			Input:    "demo-host-01",
			IP:       "192.0.2.10",
			Protocol: protocol,
		},
		Addresses: &observations.Addresses{
			IPAddresses: []string{"192.0.2.10"},
		},
		Facts: map[string]any{
			"rtt_ms":    1.25,
			"ttl":       64,
			"synthetic": true,
		},
		Evidence: &observations.Evidence{
			Confidence:     0.9,
			SourceProtocol: protocol,
			FirstSeen:      timeRef(observedAt),
			LastSeen:       timeRef(observedAt),
		},
		Raw: map[string]any{
			"generator": "demo_runner",
		},
	}

	return []observations.Observation{observation}, nil
}

func validateRunRequest(request RunRequest) (RunRequest, error) {
	req := request.normalized()
	if strings.TrimSpace(req.SiteID) == "" {
		return RunRequest{}, fmt.Errorf("runner site id is required")
	}

	return req, nil
}

func timeRef(value time.Time) *time.Time {
	copy := value
	return &copy
}
