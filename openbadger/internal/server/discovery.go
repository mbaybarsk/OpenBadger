package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	jobtypes "github.com/mbaybarsk/openbadger/internal/jobs"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type discoveryRequest struct {
	Target              string
	Capability          string
	Exclusions          []string
	TimeoutMS           int
	CredentialProfileID string
	SNMPCommunity       string
	WinRMUseHTTPS       string
	WinRMInsecureTLS    bool
	ADBaseDN            string
	ADSecurity          string
	ADInsecureTLS       bool
	ADIncludeDisabled   bool
	ADResolveDNS        *bool
}

type preparedDiscovery struct {
	Capability      string
	CIDR            string
	ADServer        string
	Exclusions      []string
	IsNetworkTarget bool
	TargetLabel     string
	Payload         []byte
}

func prepareDiscoveryJob(ctx context.Context, creds *credentialProfileService, req discoveryRequest) (preparedDiscovery, error) {
	rawTarget := strings.TrimSpace(req.Target)
	capability := strings.ToLower(strings.TrimSpace(req.Capability))
	if capability == "" {
		capability = "icmp"
	}

	var out preparedDiscovery
	out.Capability = capability

	if capability == "ad" {
		if rawTarget != "" {
			if normalized, normErr := targets.NormalizeCIDR(rawTarget); normErr == nil {
				exclusions, err := targets.NormalizeExclusions(req.Exclusions)
				if err != nil {
					return preparedDiscovery{}, fmt.Errorf("Invalid exclusions: %w", err)
				}
				if _, err := (targets.Expander{}).Expand([]targets.Range{{CIDR: normalized, Exclusions: exclusions}}); err != nil {
					return preparedDiscovery{}, fmt.Errorf("Target range cannot be scanned: %w", err)
				}
				out.CIDR = normalized
				out.Exclusions = exclusions
				out.IsNetworkTarget = true
			} else if isValidHostnameTarget(rawTarget) {
				out.ADServer = rawTarget
			} else {
				return preparedDiscovery{}, fmt.Errorf("Invalid Active Directory server %q — enter a Domain Controller hostname/FQDN (e.g. dc01.corp.local) or IP/CIDR.", rawTarget)
			}
		}
	} else {
		cidr, normErr := targets.NormalizeCIDR(rawTarget)
		if normErr != nil {
			return preparedDiscovery{}, fmt.Errorf("Invalid target %q — use CIDR (192.168.1.0/24), IP range (192.168.1.10-50), or single IP (192.168.1.50).", rawTarget)
		}
		exclusions, err := targets.NormalizeExclusions(req.Exclusions)
		if err != nil {
			return preparedDiscovery{}, fmt.Errorf("Invalid exclusions: %w", err)
		}
		if _, err := (targets.Expander{}).Expand([]targets.Range{{CIDR: cidr, Exclusions: exclusions}}); err != nil {
			return preparedDiscovery{}, fmt.Errorf("Target range cannot be scanned: %w", err)
		}
		out.CIDR = cidr
		out.Exclusions = exclusions
		out.IsNetworkTarget = true
	}

	payload, err := buildDiscoveryPayload(ctx, creds, out.Capability, out.CIDR, out.ADServer, out.Exclusions, req)
	if err != nil {
		return preparedDiscovery{}, err
	}
	out.Payload = payload

	targetLabel := out.CIDR
	if targetLabel == "" {
		targetLabel = out.ADServer
	}
	if targetLabel == "" {
		targetLabel = "configured domain controller"
	}
	out.TargetLabel = targetLabel

	return out, nil
}

func buildDiscoveryPayload(ctx context.Context, creds *credentialProfileService, capability, cidr, adServer string, exclusions []string, req discoveryRequest) ([]byte, error) {
	timeoutMS := req.TimeoutMS
	credID := strings.TrimSpace(req.CredentialProfileID)

	switch capability {
	case "auto":
		if timeoutMS <= 0 {
			timeoutMS = 2000
		}
		var loadedCreds []credentials.Profile
		if creds != nil {
			if list, err := creds.List(ctx, webListLimit); err == nil {
				for _, item := range list {
					if !item.UseInAuto {
						continue
					}
					if full, getErr := creds.Get(ctx, item.ID); getErr == nil {
						loadedCreds = append(loadedCreds, full)
					}
				}
			}
		}
		if community := strings.TrimSpace(req.SNMPCommunity); community != "" {
			loadedCreds = append(loadedCreds, credentials.Profile{
				Name:     "quick-snmp-v2c",
				Protocol: credentials.ProtocolSNMP,
				SNMP: &credentials.SNMPProfile{
					Version:   credentials.SNMPVersion2c,
					Community: community,
				},
			})
		}
		return json.Marshal(jobtypes.AutoScanPayload{
			Targets:            []jobtypes.AutoScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS:          timeoutMS,
			CredentialProfiles: loadedCreds,
		})
	case "icmp":
		if timeoutMS <= 0 {
			timeoutMS = 1000
		}
		return json.Marshal(jobtypes.ICMPScanPayload{
			Targets:   []jobtypes.ICMPScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS: timeoutMS,
		})
	case "arp":
		if timeoutMS <= 0 {
			timeoutMS = 1500
		}
		return json.Marshal(jobtypes.ARPScanPayload{
			Targets:   []jobtypes.ARPScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS: timeoutMS,
		})
	case "fingerprint":
		if timeoutMS <= 0 {
			timeoutMS = 1500
		}
		return json.Marshal(jobtypes.FingerprintScanPayload{
			Targets:   []jobtypes.FingerprintScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS: timeoutMS,
		})
	case "snmp":
		if timeoutMS <= 0 {
			timeoutMS = 2000
		}
		var credProfile *credentials.Profile
		if credID != "" {
			loaded, err := loadCredentialForProtocol(ctx, creds, credID, credentials.ProtocolSNMP)
			if err != nil {
				return nil, err
			}
			credProfile = &loaded
		} else {
			community := strings.TrimSpace(req.SNMPCommunity)
			if community == "" {
				return nil, fmt.Errorf("Select a saved SNMP credential profile or enter an SNMP v2c community string.")
			}
			credProfile = &credentials.Profile{
				Name:     "quick-snmp-v2c",
				Protocol: credentials.ProtocolSNMP,
				SNMP: &credentials.SNMPProfile{
					Version:   credentials.SNMPVersion2c,
					Community: community,
				},
			}
		}
		return json.Marshal(jobtypes.SNMPScanPayload{
			Targets:             []jobtypes.SNMPScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS:           timeoutMS,
			CredentialProfileID: credID,
			CredentialProfile:   credProfile,
		})
	case "ssh":
		if timeoutMS <= 0 {
			timeoutMS = 15000
		}
		if credID == "" {
			return nil, fmt.Errorf("Select an SSH credential profile (configure one in Settings first).")
		}
		loaded, err := loadCredentialForProtocol(ctx, creds, credID, credentials.ProtocolSSH)
		if err != nil {
			return nil, err
		}
		return json.Marshal(jobtypes.SSHScanPayload{
			Targets:             []jobtypes.SSHScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS:           timeoutMS,
			CredentialProfileID: credID,
			CredentialProfile:   &loaded,
		})
	case "winrm":
		if timeoutMS <= 0 {
			timeoutMS = 45000
		}
		if credID == "" {
			return nil, fmt.Errorf("Select a Windows (WinRM or SMB) credential profile (configure one in Settings first).")
		}
		loaded, err := loadWindowsCredentialForWinRM(ctx, creds, credID)
		if err != nil {
			return nil, err
		}
		if loaded.WinRM != nil {
			if rawHTTPS := strings.TrimSpace(req.WinRMUseHTTPS); rawHTTPS != "" {
				useHTTPS := rawHTTPS != "false"
				loaded.WinRM.UseHTTPS = &useHTTPS
				loaded.WinRM.AllowHTTP = !useHTTPS
			}
			if req.WinRMInsecureTLS {
				loaded.WinRM.InsecureTLS = true
			}
		}
		return json.Marshal(jobtypes.WinRMScanPayload{
			Targets:             []jobtypes.WinRMScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS:           timeoutMS,
			CredentialProfileID: credID,
			CredentialProfile:   &loaded,
		})
	case "smb":
		if timeoutMS <= 0 {
			timeoutMS = 3000
		}
		var credProfile *credentials.Profile
		if credID != "" {
			loaded, err := loadWindowsCredentialForSMB(ctx, creds, credID)
			if err != nil {
				return nil, err
			}
			credProfile = &loaded
		}
		return json.Marshal(jobtypes.SMBScanPayload{
			Targets:             []jobtypes.SMBScanTarget{{CIDR: cidr, Exclusions: exclusions}},
			TimeoutMS:           timeoutMS,
			CredentialProfileID: credID,
			CredentialProfile:   credProfile,
		})
	case "ad":
		if timeoutMS <= 0 {
			timeoutMS = 10000
		}
		if credID == "" {
			return nil, fmt.Errorf("Select an Active Directory (or SMB/WinRM) credential profile (configure one in Settings first).")
		}
		loaded, err := loadCredentialForAD(ctx, creds, credID)
		if err != nil {
			return nil, err
		}
		if loaded.AD == nil {
			return nil, fmt.Errorf("Selected Active Directory credential payload is missing.")
		}
		if rawSec := strings.TrimSpace(req.ADSecurity); rawSec != "" {
			loaded.AD.Security = credentials.NormalizeADSecurity(rawSec)
		}
		if req.ADInsecureTLS {
			loaded.AD.InsecureTLS = true
		}
		baseDN := strings.TrimSpace(req.ADBaseDN)
		if baseDN == "" {
			baseDN = strings.TrimSpace(loaded.AD.BaseDN)
		}
		resolveDNS := true
		if req.ADResolveDNS != nil {
			resolveDNS = *req.ADResolveDNS
		}
		adPayload := jobtypes.ADScanPayload{
			Server:              adServer,
			BaseDN:              baseDN,
			Security:            strings.TrimSpace(req.ADSecurity),
			TimeoutMS:           timeoutMS,
			IncludeDisabled:     req.ADIncludeDisabled,
			ResolveDNS:          &resolveDNS,
			CredentialProfileID: credID,
			CredentialProfile:   &loaded,
		}
		if cidr != "" {
			adPayload.Targets = []jobtypes.ADScanTarget{{CIDR: cidr, Exclusions: exclusions}}
		}
		if adPayload.Server == "" && len(adPayload.Targets) == 0 && strings.TrimSpace(loaded.AD.Server) == "" {
			return nil, fmt.Errorf("Enter a Domain Controller hostname/IP or configure a Default Domain Controller on the AD credential profile.")
		}
		return json.Marshal(adPayload)
	default:
		return nil, fmt.Errorf("Unsupported scan protocol %q.", capability)
	}
}

func loadCredentialForProtocol(ctx context.Context, creds *credentialProfileService, id string, expectedProtocol string) (credentials.Profile, error) {
	if creds == nil {
		return credentials.Profile{}, fmt.Errorf("Credential service is unavailable.")
	}
	profile, err := creds.Get(ctx, id)
	if err != nil {
		return credentials.Profile{}, fmt.Errorf("Selected credential profile could not be found.")
	}
	if credentials.NormalizeProtocol(profile.Protocol) != expectedProtocol {
		return credentials.Profile{}, fmt.Errorf("Selected credential profile is for %s, not %s.", strings.ToUpper(profile.Protocol), strings.ToUpper(expectedProtocol))
	}
	return profile, nil
}

func loadWindowsCredentialForSMB(ctx context.Context, creds *credentialProfileService, id string) (credentials.Profile, error) {
	if creds == nil {
		return credentials.Profile{}, fmt.Errorf("Credential service is unavailable.")
	}
	profile, err := creds.Get(ctx, id)
	if err != nil {
		return credentials.Profile{}, fmt.Errorf("Selected credential profile could not be found.")
	}
	switch credentials.NormalizeProtocol(profile.Protocol) {
	case credentials.ProtocolSMB:
		return profile, nil
	case credentials.ProtocolWinRM:
		if profile.WinRM == nil {
			return credentials.Profile{}, fmt.Errorf("Selected Windows credential payload is missing.")
		}
		converted := profile
		converted.Protocol = credentials.ProtocolSMB
		converted.SMB = &credentials.SMBProfile{
			Username: profile.WinRM.Username,
			Password: profile.WinRM.Password,
		}
		return converted, nil
	default:
		return credentials.Profile{}, fmt.Errorf("Selected credential profile is for %s; SMB requires an SMB or WinRM Windows credential.", strings.ToUpper(profile.Protocol))
	}
}

func loadWindowsCredentialForWinRM(ctx context.Context, creds *credentialProfileService, id string) (credentials.Profile, error) {
	if creds == nil {
		return credentials.Profile{}, fmt.Errorf("Credential service is unavailable.")
	}
	profile, err := creds.Get(ctx, id)
	if err != nil {
		return credentials.Profile{}, fmt.Errorf("Selected credential profile could not be found.")
	}
	switch credentials.NormalizeProtocol(profile.Protocol) {
	case credentials.ProtocolWinRM:
		return profile, nil
	case credentials.ProtocolSMB:
		if profile.SMB == nil {
			return credentials.Profile{}, fmt.Errorf("Selected Windows credential payload is missing.")
		}
		username := strings.TrimSpace(profile.SMB.Username)
		if d := strings.TrimSpace(profile.SMB.Domain); d != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
			username = d + `\` + username
		}
		useHTTPS := false
		converted := profile
		converted.Protocol = credentials.ProtocolWinRM
		converted.WinRM = &credentials.WinRMProfile{
			Username:  username,
			Password:  profile.SMB.Password,
			UseHTTPS:  &useHTTPS,
			AllowHTTP: true,
		}
		return converted, nil
	default:
		return credentials.Profile{}, fmt.Errorf("Selected credential profile is for %s; WinRM requires a WinRM or SMB Windows credential.", strings.ToUpper(profile.Protocol))
	}
}

func loadCredentialForAD(ctx context.Context, creds *credentialProfileService, id string) (credentials.Profile, error) {
	if creds == nil {
		return credentials.Profile{}, fmt.Errorf("Credential service is unavailable.")
	}
	profile, err := creds.Get(ctx, id)
	if err != nil {
		return credentials.Profile{}, fmt.Errorf("Selected credential profile could not be found.")
	}
	switch credentials.NormalizeProtocol(profile.Protocol) {
	case credentials.ProtocolAD:
		return profile, nil
	case credentials.ProtocolSMB:
		if profile.SMB == nil {
			return credentials.Profile{}, fmt.Errorf("Selected Windows credential payload is missing.")
		}
		username := strings.TrimSpace(profile.SMB.Username)
		if d := strings.TrimSpace(profile.SMB.Domain); d != "" && !strings.Contains(username, `\`) && !strings.Contains(username, "@") {
			username = d + `\` + username
		}
		converted := profile
		converted.Protocol = credentials.ProtocolAD
		converted.AD = &credentials.ADProfile{
			Username: username,
			Password: profile.SMB.Password,
			Security: credentials.ADSecurityLDAPS,
		}
		return converted, nil
	case credentials.ProtocolWinRM:
		if profile.WinRM == nil {
			return credentials.Profile{}, fmt.Errorf("Selected Windows credential payload is missing.")
		}
		converted := profile
		converted.Protocol = credentials.ProtocolAD
		converted.AD = &credentials.ADProfile{
			Username: profile.WinRM.Username,
			Password: profile.WinRM.Password,
			Security: credentials.ADSecurityLDAPS,
		}
		return converted, nil
	default:
		return credentials.Profile{}, fmt.Errorf("Selected credential profile is for %s; Active Directory requires an AD, SMB, or WinRM credential.", strings.ToUpper(profile.Protocol))
	}
}
