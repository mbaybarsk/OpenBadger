package collector

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	protocolad "github.com/mbaybarsk/openbadger/internal/protocols/ad"
)

type stubADCollector struct {
	results map[string]protocolad.Result
	errs    map[string]error
	calls   []string
}

func (s *stubADCollector) Collect(_ context.Context, req protocolad.Request) (protocolad.Result, error) {
	s.calls = append(s.calls, req.Server)
	if err, ok := s.errs[req.Server]; ok {
		return protocolad.Result{}, err
	}
	return s.results[req.Server], nil
}

func (s *stubADCollector) TestConnection(_ context.Context, req protocolad.Request) (protocolad.TestResult, error) {
	return protocolad.TestResult{Server: req.Server, BaseDN: "DC=corp,DC=local", Domain: "corp.local"}, nil
}

func TestDefaultRegistrySelectsADRunner(t *testing.T) {
	t.Parallel()

	registry := NewDefaultRegistry()
	runner := registry.Select(jobtypes.Record{Kind: "scan", Capability: "ad"})
	if runner == nil || runner.Capability() != "ad" {
		t.Fatalf("Select(ad) = %v, want ad runner", runner)
	}
}

func TestADRunnerDeduplicatesAcrossMultipleDCs(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
	stub := &stubADCollector{
		results: map[string]protocolad.Result{
			"10.0.0.10": {
				Server: "10.0.0.10",
				Port:   636,
				Domain: "corp.local",
				Computers: []protocolad.Computer{
					{Hostname: "PC01", FQDN: "pc01.corp.local", ObjectGUID: "11111111-1111-1111-1111-111111111111", Enabled: true, IPAddresses: []string{"10.0.1.20"}},
				},
			},
			"10.0.0.11": {
				Server: "10.0.0.11",
				Port:   636,
				Domain: "corp.local",
				Computers: []protocolad.Computer{
					{Hostname: "PC01", FQDN: "pc01.corp.local", ObjectGUID: "11111111-1111-1111-1111-111111111111", Enabled: true, IPAddresses: []string{"10.0.1.20"}},
					{Hostname: "SRV01", FQDN: "srv01.corp.local", ObjectGUID: "22222222-2222-2222-2222-222222222222", OSName: "Windows Server 2022", Enabled: true},
				},
			},
		},
	}

	runner := newADRunner(stub, func() time.Time { return fixedNow })
	payload, _ := json.Marshal(jobtypes.ADScanPayload{
		Targets: []jobtypes.ADScanTarget{{CIDR: "10.0.0.10-11"}},
		CredentialProfile: &credentials.Profile{
			Name:     "corp-ad",
			Protocol: credentials.ProtocolAD,
			AD:       &credentials.ADProfile{Username: "svc@corp.local", Password: "secret"},
		},
	})

	obs, err := runner.Run(context.Background(), RunRequest{
		Job:    jobtypes.Record{ID: "job-ad-1", SiteID: "default", Kind: "scan", Capability: "ad", Payload: payload},
		SiteID: "default",
	})
	if err != nil {
		t.Fatalf("adRunner.Run() error = %v", err)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %v, want 2 DCs", stub.calls)
	}
	if len(obs) != 2 {
		t.Fatalf("len(obs) = %d, want 2 deduplicated computers", len(obs))
	}
}

func TestADRunnerSingleServerReturnsError(t *testing.T) {
	t.Parallel()

	stub := &stubADCollector{
		errs: map[string]error{"dc01.corp.local": errors.New("bind failed")},
	}
	runner := newADRunner(stub, nil)
	payload, _ := json.Marshal(jobtypes.ADScanPayload{
		Server: "dc01.corp.local",
		CredentialProfile: &credentials.Profile{
			Name:     "corp-ad",
			Protocol: credentials.ProtocolAD,
			AD:       &credentials.ADProfile{Username: "svc@corp.local", Password: "secret"},
		},
	})

	if _, err := runner.Run(context.Background(), RunRequest{
		Job:    jobtypes.Record{ID: "job-ad-err", SiteID: "default", Kind: "scan", Capability: "ad", Payload: payload},
		SiteID: "default",
	}); err == nil {
		t.Fatal("expected error for single AD server failure")
	}
}
