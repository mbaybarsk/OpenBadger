package smb

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"
	"unicode/utf16"
)

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func appendAVPair(buf []byte, id uint16, val string) []byte {
	encoded := encodeUTF16LE(val)
	hdr := make([]byte, 4)
	binary.LittleEndian.PutUint16(hdr[0:2], id)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(encoded)))
	buf = append(buf, hdr...)
	return append(buf, encoded...)
}

func TestParseNTLMChallenge(t *testing.T) {
	// Build a synthetic NTLMSSP Type 2 CHALLENGE_MESSAGE with TargetInfo + Version
	var targetInfo []byte
	targetInfo = appendAVPair(targetInfo, avIDNbComputerName, "DESKTOP-LAB01")
	targetInfo = appendAVPair(targetInfo, avIDNbDomainName, "CORP")
	targetInfo = appendAVPair(targetInfo, avIDDnsComputerName, "desktop-lab01.corp.local")
	targetInfo = appendAVPair(targetInfo, avIDDnsDomainName, "corp.local")
	targetInfo = append(targetInfo, 0, 0, 0, 0) // MsvAvEOL

	msg := make([]byte, 56+len(targetInfo))
	copy(msg[0:8], ntlmsspMagic)
	binary.LittleEndian.PutUint32(msg[8:12], 2) // Type 2
	binary.LittleEndian.PutUint32(msg[20:24], ntlmFlagNegotiateVersion)
	binary.LittleEndian.PutUint16(msg[40:42], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(msg[42:44], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(msg[44:48], 56) // TargetInfo offset
	// Version: Windows 11 Build 22631
	msg[48] = 10
	msg[49] = 0
	binary.LittleEndian.PutUint16(msg[50:52], 22631)
	copy(msg[56:], targetInfo)

	info := parseNTLMChallenge(msg)
	if info.Hostname != "DESKTOP-LAB01" {
		t.Fatalf("Hostname = %q, want DESKTOP-LAB01", info.Hostname)
	}
	if info.Domain != "CORP" || info.DNSDomain != "corp.local" {
		t.Fatalf("Domain/DNSDomain = %q/%q, want CORP/corp.local", info.Domain, info.DNSDomain)
	}
	if info.FQDN != "desktop-lab01.corp.local" {
		t.Fatalf("FQDN = %q, want desktop-lab01.corp.local", info.FQDN)
	}
	if info.OSName != "Windows 11" || info.OSVersion != "10.0.22631" || info.BuildNumber != "22631" {
		t.Fatalf("unexpected OS info: %+v", info)
	}
}

func TestNormalizeObservations(t *testing.T) {
	obsList, err := NormalizeObservations(NormalizeContext{
		SiteID:     "default",
		NodeKind:   "monolith",
		NodeID:     "local",
		TargetIP:   "172.20.1.136",
		ObservedAt: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
	}, Result{
		Hostname:    "WIN-PC01",
		Domain:      "WORKGROUP",
		OSName:      "Windows 11",
		OSVersion:   "10.0.22631",
		BuildNumber: "22631",
		Dialect:     "SMB 3.1.1",
	})
	if err != nil {
		t.Fatalf("NormalizeObservations() error = %v", err)
	}
	if len(obsList) != 1 {
		t.Fatalf("len(obsList) = %d, want 1", len(obsList))
	}
	obs := obsList[0]
	if obs.Type != "smb.host" || obs.Scope != "asset" {
		t.Fatalf("unexpected obs type/scope: %s/%s", obs.Type, obs.Scope)
	}
	if obs.Facts["os_name"] != "Windows 11" || obs.Facts["domain"] != "WORKGROUP" {
		t.Fatalf("unexpected facts: %+v", obs.Facts)
	}
}

func TestLiveSMBProbe(t *testing.T) {
	host := os.Getenv("OPENBADGER_TEST_SMB_HOST")
	if host == "" {
		t.Skip("set OPENBADGER_TEST_SMB_HOST to run live SMB probe")
	}
	res, err := NewCollector().Collect(context.Background(), Request{
		Target:  host,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("Collect(%s) error = %v", host, err)
	}
	t.Logf("Live SMB result for %s: %+v", host, res)
}
