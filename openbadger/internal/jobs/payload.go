package jobs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

const defaultICMPTimeout = time.Second

const defaultSNMPTimeout = 2 * time.Second

const defaultSSHTimeout = 5 * time.Second

const defaultWinRMTimeout = 5 * time.Second

const defaultSMBTimeout = 3 * time.Second

const defaultARPTimeout = 1500 * time.Millisecond

const defaultFingerprintTimeout = 1500 * time.Millisecond

const defaultAutoTimeout = 2 * time.Second

const defaultADTimeout = 10 * time.Second

type ARPScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type ARPScanPayload struct {
	Targets   []ARPScanTarget `json:"targets"`
	TimeoutMS int             `json:"timeout_ms,omitempty"`
}

type FingerprintScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type FingerprintScanPayload struct {
	Targets   []FingerprintScanTarget `json:"targets"`
	Ports     []int                   `json:"ports,omitempty"`
	TimeoutMS int                     `json:"timeout_ms,omitempty"`
}

type AutoScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type AutoScanPayload struct {
	Targets            []AutoScanTarget      `json:"targets"`
	TimeoutMS          int                   `json:"timeout_ms,omitempty"`
	CredentialProfiles []credentials.Profile `json:"credential_profiles,omitempty"`
}

type SMBScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type SMBScanPayload struct {
	Targets             []SMBScanTarget      `json:"targets"`
	Port                int                  `json:"port,omitempty"`
	TimeoutMS           int                  `json:"timeout_ms,omitempty"`
	CredentialProfileID string               `json:"credential_profile_id,omitempty"`
	CredentialProfile   *credentials.Profile `json:"credential_profile,omitempty"`
}

type ADScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type ADScanPayload struct {
	Server              string               `json:"server,omitempty"`
	Targets             []ADScanTarget       `json:"targets,omitempty"`
	BaseDN              string               `json:"base_dn,omitempty"`
	Port                int                  `json:"port,omitempty"`
	Security            string               `json:"security,omitempty"`
	TimeoutMS           int                  `json:"timeout_ms,omitempty"`
	IncludeDisabled     bool                 `json:"include_disabled,omitempty"`
	ResolveDNS          *bool                `json:"resolve_dns,omitempty"`
	CredentialProfileID string               `json:"credential_profile_id,omitempty"`
	CredentialProfile   *credentials.Profile `json:"credential_profile,omitempty"`
}

type ICMPScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type ICMPScanPayload struct {
	Targets   []ICMPScanTarget `json:"targets"`
	TimeoutMS int              `json:"timeout_ms,omitempty"`
}

type SNMPScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type SNMPScanPayload struct {
	Targets             []SNMPScanTarget     `json:"targets"`
	Port                int                  `json:"port,omitempty"`
	TimeoutMS           int                  `json:"timeout_ms,omitempty"`
	RetryCount          int                  `json:"retry_count,omitempty"`
	CredentialProfileID string               `json:"credential_profile_id,omitempty"`
	CredentialProfile   *credentials.Profile `json:"credential_profile,omitempty"`
}

type SSHScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type SSHScanPayload struct {
	Targets             []SSHScanTarget      `json:"targets"`
	Port                int                  `json:"port,omitempty"`
	TimeoutMS           int                  `json:"timeout_ms,omitempty"`
	CredentialProfileID string               `json:"credential_profile_id,omitempty"`
	CredentialProfile   *credentials.Profile `json:"credential_profile,omitempty"`
}

type WinRMScanTarget struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type WinRMScanPayload struct {
	Targets             []WinRMScanTarget    `json:"targets"`
	Port                int                  `json:"port,omitempty"`
	TimeoutMS           int                  `json:"timeout_ms,omitempty"`
	CredentialProfileID string               `json:"credential_profile_id,omitempty"`
	CredentialProfile   *credentials.Profile `json:"credential_profile,omitempty"`
}

func ParseICMPScanPayload(raw json.RawMessage) (ICMPScanPayload, error) {
	var payload ICMPScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return ICMPScanPayload{}, fmt.Errorf("icmp job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return ICMPScanPayload{}, fmt.Errorf("decode icmp job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return ICMPScanPayload{}, fmt.Errorf("icmp job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return ICMPScanPayload{}, fmt.Errorf("icmp job payload targets[%d].cidr is required", i)
		}
	}

	if payload.TimeoutMS < 0 {
		return ICMPScanPayload{}, fmt.Errorf("icmp job payload timeout_ms is invalid")
	}

	return payload, nil
}

func (p ICMPScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultICMPTimeout
	}

	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p ICMPScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}

	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}

	return ranges
}

func ParseSNMPScanPayload(raw json.RawMessage) (SNMPScanPayload, error) {
	var payload SNMPScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return SNMPScanPayload{}, fmt.Errorf("decode snmp job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return SNMPScanPayload{}, fmt.Errorf("snmp job payload targets[%d].cidr is required", i)
		}
	}

	if payload.Port < 0 || payload.Port > 65535 {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload port is invalid")
	}

	if payload.TimeoutMS < 0 {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload timeout_ms is invalid")
	}

	if payload.RetryCount < 0 {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload retry_count is invalid")
	}

	if payload.CredentialProfile == nil || payload.CredentialProfile.SNMP == nil {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload credential profile is required")
	}

	if protocol := strings.TrimSpace(payload.CredentialProfile.Protocol); protocol != "" && credentials.NormalizeProtocol(protocol) != credentials.ProtocolSNMP {
		return SNMPScanPayload{}, fmt.Errorf("snmp job payload credential profile protocol %q is invalid", protocol)
	}

	payload.CredentialProfile.Protocol = credentials.ProtocolSNMP
	if err := credentials.ValidateSNMPProfile(payload.CredentialProfile.SNMP); err != nil {
		return SNMPScanPayload{}, err
	}

	return payload, nil
}

func (p SNMPScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultSNMPTimeout
	}

	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p SNMPScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}

	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}

	return ranges
}

func (p SNMPScanPayload) Credential() credentials.SNMPProfile {
	if p.CredentialProfile == nil || p.CredentialProfile.SNMP == nil {
		return credentials.SNMPProfile{}
	}

	copy := credentials.CloneSNMPProfile(p.CredentialProfile.SNMP)
	if copy == nil {
		return credentials.SNMPProfile{}
	}

	return *copy
}

func (p SNMPScanPayload) CredentialReference() string {
	if p.CredentialProfile == nil {
		return strings.TrimSpace(p.CredentialProfileID)
	}

	if reference := p.CredentialProfile.Reference(); reference != "" {
		return reference
	}

	return strings.TrimSpace(p.CredentialProfileID)
}

func (p SNMPScanPayload) EffectivePort() int {
	if p.Port > 0 {
		return p.Port
	}

	if p.CredentialProfile != nil && p.CredentialProfile.SNMP != nil && p.CredentialProfile.SNMP.Port > 0 {
		return p.CredentialProfile.SNMP.Port
	}

	return credentials.DefaultSNMPPort(0)
}

func ParseSSHScanPayload(raw json.RawMessage) (SSHScanPayload, error) {
	var payload SSHScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return SSHScanPayload{}, fmt.Errorf("decode ssh job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return SSHScanPayload{}, fmt.Errorf("ssh job payload targets[%d].cidr is required", i)
		}
	}

	if payload.Port < 0 || payload.Port > 65535 {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload port is invalid")
	}

	if payload.TimeoutMS < 0 {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload timeout_ms is invalid")
	}

	if payload.CredentialProfile == nil || payload.CredentialProfile.SSH == nil {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload credential profile is required")
	}

	if protocol := strings.TrimSpace(payload.CredentialProfile.Protocol); protocol != "" && credentials.NormalizeProtocol(protocol) != credentials.ProtocolSSH {
		return SSHScanPayload{}, fmt.Errorf("ssh job payload credential profile protocol %q is invalid", protocol)
	}

	payload.CredentialProfile.Protocol = credentials.ProtocolSSH
	if err := credentials.ValidateSSHProfile(payload.CredentialProfile.SSH); err != nil {
		return SSHScanPayload{}, err
	}

	return payload, nil
}

func (p SSHScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultSSHTimeout
	}

	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p SSHScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}

	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}

	return ranges
}

func (p SSHScanPayload) Credential() credentials.SSHProfile {
	if p.CredentialProfile == nil || p.CredentialProfile.SSH == nil {
		return credentials.SSHProfile{}
	}

	copy := credentials.CloneSSHProfile(p.CredentialProfile.SSH)
	if copy == nil {
		return credentials.SSHProfile{}
	}

	return *copy
}

func (p SSHScanPayload) CredentialReference() string {
	if p.CredentialProfile == nil {
		return strings.TrimSpace(p.CredentialProfileID)
	}

	if reference := p.CredentialProfile.Reference(); reference != "" {
		return reference
	}

	return strings.TrimSpace(p.CredentialProfileID)
}

func (p SSHScanPayload) EffectivePort() int {
	if p.Port > 0 {
		return p.Port
	}

	if p.CredentialProfile != nil && p.CredentialProfile.SSH != nil && p.CredentialProfile.SSH.Port > 0 {
		return p.CredentialProfile.SSH.Port
	}

	return credentials.DefaultSSHPort(0)
}

func ParseWinRMScanPayload(raw json.RawMessage) (WinRMScanPayload, error) {
	var payload WinRMScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return WinRMScanPayload{}, fmt.Errorf("decode winrm job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return WinRMScanPayload{}, fmt.Errorf("winrm job payload targets[%d].cidr is required", i)
		}
	}

	if payload.Port < 0 || payload.Port > 65535 {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload port is invalid")
	}

	if payload.TimeoutMS < 0 {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload timeout_ms is invalid")
	}

	if payload.CredentialProfile == nil || payload.CredentialProfile.WinRM == nil {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload credential profile is required")
	}

	if protocol := strings.TrimSpace(payload.CredentialProfile.Protocol); protocol != "" && credentials.NormalizeProtocol(protocol) != credentials.ProtocolWinRM {
		return WinRMScanPayload{}, fmt.Errorf("winrm job payload credential profile protocol %q is invalid", protocol)
	}

	payload.CredentialProfile.Protocol = credentials.ProtocolWinRM
	if err := credentials.ValidateWinRMProfile(payload.CredentialProfile.WinRM); err != nil {
		return WinRMScanPayload{}, err
	}

	return payload, nil
}

func (p WinRMScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultWinRMTimeout
	}

	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p WinRMScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}

	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}

	return ranges
}

func (p WinRMScanPayload) Credential() credentials.WinRMProfile {
	if p.CredentialProfile == nil || p.CredentialProfile.WinRM == nil {
		return credentials.WinRMProfile{}
	}

	copy := credentials.CloneWinRMProfile(p.CredentialProfile.WinRM)
	if copy == nil {
		return credentials.WinRMProfile{}
	}

	return *copy
}

func (p WinRMScanPayload) CredentialReference() string {
	if p.CredentialProfile == nil {
		return strings.TrimSpace(p.CredentialProfileID)
	}

	if reference := p.CredentialProfile.Reference(); reference != "" {
		return reference
	}

	return strings.TrimSpace(p.CredentialProfileID)
}

func (p WinRMScanPayload) UsesHTTPS() bool {
	if p.CredentialProfile == nil {
		return true
	}

	return credentials.WinRMUsesHTTPS(p.CredentialProfile.WinRM)
}

func (p WinRMScanPayload) EffectivePort() int {
	if p.Port > 0 {
		return p.Port
	}

	if p.CredentialProfile != nil && p.CredentialProfile.WinRM != nil && p.CredentialProfile.WinRM.Port > 0 {
		return p.CredentialProfile.WinRM.Port
	}

	return credentials.DefaultWinRMPort(0, p.UsesHTTPS())
}

func ParseSMBScanPayload(raw json.RawMessage) (SMBScanPayload, error) {
	var payload SMBScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return SMBScanPayload{}, fmt.Errorf("smb job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return SMBScanPayload{}, fmt.Errorf("decode smb job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return SMBScanPayload{}, fmt.Errorf("smb job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return SMBScanPayload{}, fmt.Errorf("smb job payload targets[%d].cidr is required", i)
		}
	}

	if payload.TimeoutMS < 0 {
		return SMBScanPayload{}, fmt.Errorf("smb job payload timeout_ms is invalid")
	}

	return payload, nil
}

func (p SMBScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultSMBTimeout
	}

	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p SMBScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}

	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}

	return ranges
}

func (p SMBScanPayload) Credential() *credentials.SMBProfile {
	if p.CredentialProfile == nil || p.CredentialProfile.SMB == nil {
		return nil
	}

	return credentials.CloneSMBProfile(p.CredentialProfile.SMB)
}

func (p SMBScanPayload) CredentialReference() string {
	if p.CredentialProfile == nil {
		return strings.TrimSpace(p.CredentialProfileID)
	}

	if reference := p.CredentialProfile.Reference(); reference != "" {
		return reference
	}

	return strings.TrimSpace(p.CredentialProfileID)
}

func (p SMBScanPayload) EffectivePort() int {
	if p.Port > 0 {
		return p.Port
	}

	if p.CredentialProfile != nil && p.CredentialProfile.SMB != nil && p.CredentialProfile.SMB.Port > 0 {
		return p.CredentialProfile.SMB.Port
	}

	return credentials.DefaultSMBPort(0)
}

func ParseARPScanPayload(raw json.RawMessage) (ARPScanPayload, error) {
	var payload ARPScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return ARPScanPayload{}, fmt.Errorf("arp job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return ARPScanPayload{}, fmt.Errorf("decode arp job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return ARPScanPayload{}, fmt.Errorf("arp job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return ARPScanPayload{}, fmt.Errorf("arp job payload targets[%d].cidr is required", i)
		}
	}

	if payload.TimeoutMS < 0 {
		return ARPScanPayload{}, fmt.Errorf("arp job payload timeout_ms is invalid")
	}

	return payload, nil
}

func (p ARPScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultARPTimeout
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p ARPScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}
	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}
	return ranges
}

func ParseFingerprintScanPayload(raw json.RawMessage) (FingerprintScanPayload, error) {
	var payload FingerprintScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return FingerprintScanPayload{}, fmt.Errorf("fingerprint job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return FingerprintScanPayload{}, fmt.Errorf("decode fingerprint job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return FingerprintScanPayload{}, fmt.Errorf("fingerprint job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return FingerprintScanPayload{}, fmt.Errorf("fingerprint job payload targets[%d].cidr is required", i)
		}
	}

	if payload.TimeoutMS < 0 {
		return FingerprintScanPayload{}, fmt.Errorf("fingerprint job payload timeout_ms is invalid")
	}

	for i, port := range payload.Ports {
		if port <= 0 || port > 65535 {
			return FingerprintScanPayload{}, fmt.Errorf("fingerprint job payload ports[%d] is invalid", i)
		}
	}

	return payload, nil
}

func (p FingerprintScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultFingerprintTimeout
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p FingerprintScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}
	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}
	return ranges
}

func ParseAutoScanPayload(raw json.RawMessage) (AutoScanPayload, error) {
	var payload AutoScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return AutoScanPayload{}, fmt.Errorf("auto job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return AutoScanPayload{}, fmt.Errorf("decode auto job payload: %w", err)
	}

	if len(payload.Targets) == 0 {
		return AutoScanPayload{}, fmt.Errorf("auto job payload targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return AutoScanPayload{}, fmt.Errorf("auto job payload targets[%d].cidr is required", i)
		}
	}

	if payload.TimeoutMS < 0 {
		return AutoScanPayload{}, fmt.Errorf("auto job payload timeout_ms is invalid")
	}

	return payload, nil
}

func (p AutoScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultAutoTimeout
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p AutoScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}
	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}
	return ranges
}

func ParseADScanPayload(raw json.RawMessage) (ADScanPayload, error) {
	var payload ADScanPayload
	if len(bytes.TrimSpace(raw)) == 0 {
		return ADScanPayload{}, fmt.Errorf("ad job payload is required")
	}

	if err := json.Unmarshal(raw, &payload); err != nil {
		return ADScanPayload{}, fmt.Errorf("decode ad job payload: %w", err)
	}

	if payload.CredentialProfile == nil || payload.CredentialProfile.AD == nil {
		return ADScanPayload{}, fmt.Errorf("ad job payload credential profile is required")
	}

	if protocol := strings.TrimSpace(payload.CredentialProfile.Protocol); protocol != "" && credentials.NormalizeProtocol(protocol) != credentials.ProtocolAD {
		return ADScanPayload{}, fmt.Errorf("ad job payload credential profile protocol %q is invalid", protocol)
	}

	payload.CredentialProfile.Protocol = credentials.ProtocolAD
	if err := credentials.ValidateADProfile(payload.CredentialProfile.AD); err != nil {
		return ADScanPayload{}, err
	}

	hasServer := strings.TrimSpace(payload.Server) != ""
	hasCredServer := strings.TrimSpace(payload.CredentialProfile.AD.Server) != ""
	if !hasServer && len(payload.Targets) == 0 && !hasCredServer {
		return ADScanPayload{}, fmt.Errorf("ad job payload server or targets are required")
	}

	for i, target := range payload.Targets {
		if strings.TrimSpace(target.CIDR) == "" {
			return ADScanPayload{}, fmt.Errorf("ad job payload targets[%d].cidr is required", i)
		}
	}

	if payload.Port < 0 || payload.Port > 65535 {
		return ADScanPayload{}, fmt.Errorf("ad job payload port is invalid")
	}

	if payload.TimeoutMS < 0 {
		return ADScanPayload{}, fmt.Errorf("ad job payload timeout_ms is invalid")
	}

	if strings.TrimSpace(payload.Security) != "" {
		switch credentials.NormalizeADSecurity(payload.Security) {
		case credentials.ADSecurityLDAPS, credentials.ADSecurityStartTLS, credentials.ADSecurityNone:
		default:
			return ADScanPayload{}, fmt.Errorf("ad job payload security %q is invalid", payload.Security)
		}
	}

	return payload, nil
}

func (p ADScanPayload) Timeout() time.Duration {
	if p.TimeoutMS <= 0 {
		return defaultADTimeout
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p ADScanPayload) TargetRanges() []targets.Range {
	if len(p.Targets) == 0 {
		return nil
	}
	ranges := make([]targets.Range, 0, len(p.Targets))
	for _, target := range p.Targets {
		ranges = append(ranges, targets.Range{
			CIDR:       target.CIDR,
			Exclusions: append([]string(nil), target.Exclusions...),
		})
	}
	return ranges
}

func (p ADScanPayload) EffectiveServer() string {
	if s := strings.TrimSpace(p.Server); s != "" {
		return s
	}
	if p.CredentialProfile != nil && p.CredentialProfile.AD != nil {
		return strings.TrimSpace(p.CredentialProfile.AD.Server)
	}
	return ""
}

func (p ADScanPayload) EffectiveBaseDN() string {
	if s := strings.TrimSpace(p.BaseDN); s != "" {
		return s
	}
	if p.CredentialProfile != nil && p.CredentialProfile.AD != nil {
		return strings.TrimSpace(p.CredentialProfile.AD.BaseDN)
	}
	return ""
}

func (p ADScanPayload) EffectiveSecurity() string {
	if s := strings.TrimSpace(p.Security); s != "" {
		return credentials.NormalizeADSecurity(s)
	}
	if p.CredentialProfile != nil && p.CredentialProfile.AD != nil {
		return credentials.NormalizeADSecurity(p.CredentialProfile.AD.Security)
	}
	return credentials.ADSecurityLDAPS
}

func (p ADScanPayload) EffectivePort() int {
	sec := p.EffectiveSecurity()
	if p.Port > 0 {
		return p.Port
	}
	if p.CredentialProfile != nil && p.CredentialProfile.AD != nil && p.CredentialProfile.AD.Port > 0 {
		return p.CredentialProfile.AD.Port
	}
	return credentials.DefaultADPort(0, sec)
}

func (p ADScanPayload) ShouldResolveDNS() bool {
	if p.ResolveDNS == nil {
		return true
	}
	return *p.ResolveDNS
}

func (p ADScanPayload) Credential() credentials.ADProfile {
	if p.CredentialProfile == nil || p.CredentialProfile.AD == nil {
		return credentials.ADProfile{}
	}
	copy := credentials.CloneADProfile(p.CredentialProfile.AD)
	if copy == nil {
		return credentials.ADProfile{}
	}
	return *copy
}

func (p ADScanPayload) CredentialReference() string {
	if p.CredentialProfile == nil {
		return strings.TrimSpace(p.CredentialProfileID)
	}
	if reference := p.CredentialProfile.Reference(); reference != "" {
		return reference
	}
	return strings.TrimSpace(p.CredentialProfileID)
}
