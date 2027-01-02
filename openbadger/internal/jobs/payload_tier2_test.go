package jobs

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseARPScanPayload(t *testing.T) {
	t.Parallel()

	payload, err := ParseARPScanPayload(json.RawMessage(`{"targets":[{"cidr":"192.168.1.0/24","exclusions":["192.168.1.1"]}],"timeout_ms":1200}`))
	if err != nil {
		t.Fatalf("ParseARPScanPayload() error = %v", err)
	}
	if payload.Timeout() != 1200*time.Millisecond {
		t.Fatalf("Timeout() = %v, want 1200ms", payload.Timeout())
	}
	if len(payload.TargetRanges()) != 1 || payload.TargetRanges()[0].CIDR != "192.168.1.0/24" {
		t.Fatalf("unexpected TargetRanges: %+v", payload.TargetRanges())
	}

	if _, err := ParseARPScanPayload(json.RawMessage(`{"targets":[]}`)); err == nil {
		t.Fatalf("expected error for empty targets")
	}
}

func TestParseFingerprintScanPayload(t *testing.T) {
	t.Parallel()

	payload, err := ParseFingerprintScanPayload(json.RawMessage(`{"targets":[{"cidr":"10.0.0.5/32"}],"ports":[22,80,443],"timeout_ms":900}`))
	if err != nil {
		t.Fatalf("ParseFingerprintScanPayload() error = %v", err)
	}
	if payload.Timeout() != 900*time.Millisecond {
		t.Fatalf("Timeout() = %v, want 900ms", payload.Timeout())
	}
	if len(payload.Ports) != 3 {
		t.Fatalf("Ports = %v, want 3 ports", payload.Ports)
	}

	if _, err := ParseFingerprintScanPayload(json.RawMessage(`{"targets":[{"cidr":"10.0.0.5/32"}],"ports":[70000]}`)); err == nil {
		t.Fatalf("expected error for out-of-range port")
	}
}

func TestParseAutoScanPayload(t *testing.T) {
	t.Parallel()

	payload, err := ParseAutoScanPayload(json.RawMessage(`{"targets":[{"cidr":"192.168.10.0/24"}]}`))
	if err != nil {
		t.Fatalf("ParseAutoScanPayload() error = %v", err)
	}
	if payload.Timeout() != defaultAutoTimeout {
		t.Fatalf("Timeout() = %v, want %v", payload.Timeout(), defaultAutoTimeout)
	}

	if _, err := ParseAutoScanPayload(nil); err == nil {
		t.Fatalf("expected error for empty auto payload")
	}
}
