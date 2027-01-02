package winrm

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	gowinrm "github.com/masterzen/winrm"
	"github.com/mbaybarsk/openbadger/internal/credentials"
)

var ErrNoResponse = errors.New("winrm no response")

var ErrAuthentication = errors.New("winrm authentication failed")

const (
	defaultCollectTimeout = 45 * time.Second
	tcpProbeTimeout       = 1500 * time.Millisecond
)

var (
	compressedScriptOnce sync.Once
	compressedScriptCmd  string
)

func buildWinRMCommand() string {
	compressedScriptOnce.Do(func() {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(inventoryScript))
		_ = gz.Close()
		b64 := base64.StdEncoding.EncodeToString(buf.Bytes())
		compressedScriptCmd = fmt.Sprintf(
			`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue';$b=[Convert]::FromBase64String('%s');$ms=New-Object IO.MemoryStream(,$b);$gz=New-Object IO.Compression.GZipStream($ms,[IO.Compression.CompressionMode]::Decompress);$sr=New-Object IO.StreamReader($gz);Invoke-Expression $sr.ReadToEnd()"`,
			b64,
		)
	})
	return compressedScriptCmd
}

const inventoryScript = `$computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
$product = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
$enclosure = Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1
$processors = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue)
$memModules = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
$memArrays = @(Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue)

$networkAddresses = @()
Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = True" -ErrorAction SilentlyContinue | ForEach-Object {
  foreach ($ip in $_.IPAddress) {
    if ($ip) { $networkAddresses += $ip }
  }
}

$chassisType = ""
if ($enclosure -and $enclosure.ChassisTypes -and $enclosure.ChassisTypes.Count -gt 0) {
  $chassisType = [string]$enclosure.ChassisTypes[0]
}

$cpuModel = ""
$cpuSockets = $processors.Count
$cpuCores = 0
$cpuThreads = 0
foreach ($p in $processors) {
  if (-not $cpuModel -and $p.Name) { $cpuModel = $p.Name.Trim() }
  if ($p.NumberOfCores) { $cpuCores += [int]$p.NumberOfCores }
  if ($p.NumberOfLogicalProcessors) { $cpuThreads += [int]$p.NumberOfLogicalProcessors }
}

$ramTotalGB = 0.0
if ($computerSystem -and $computerSystem.TotalPhysicalMemory) {
  $ramTotalGB = [math]::Round(($computerSystem.TotalPhysicalMemory / 1GB), 1)
}
$ramSlotsUsed = $memModules.Count
$ramSlotsTotal = 0
foreach ($ma in $memArrays) {
  if ($ma.MemoryDevices) { $ramSlotsTotal += [int]$ma.MemoryDevices }
}

$biosVersion = if ($bios -and $bios.SMBIOSBIOSVersion) { $bios.SMBIOSBIOSVersion.Trim() } elseif ($bios -and $bios.Version) { $bios.Version.Trim() } else { "" }
$biosDate = ""
if ($bios -and $bios.ReleaseDate) {
  try { $biosDate = ([datetime]$bios.ReleaseDate).ToString("yyyy-MM-dd") } catch {}
}

$lastBootAt = ""
if ($operatingSystem -and $operatingSystem.LastBootUpTime) {
  try { $lastBootAt = ([datetime]$operatingSystem.LastBootUpTime).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } catch {}
}
$lastUser = if ($computerSystem -and $computerSystem.UserName) { $computerSystem.UserName.Trim() } else { "" }

$physicalDisks = @()
try {
  $pdList = @(Get-PhysicalDisk -ErrorAction Stop)
  foreach ($d in $pdList) {
    $media = [string]$d.MediaType
    $bus = [string]$d.BusType
    if ($bus -eq "NVMe") { $media = "NVMe" }
    elseif ($media -ne "SSD" -and $media -ne "HDD") { $media = "Unknown" }
    $health = switch ([string]$d.HealthStatus) {
      "Healthy" { "Healthy" }
      "Warning" { "Warning" }
      "Unhealthy" { "Failing" }
      default { "Unknown" }
    }
    $physicalDisks += [ordered]@{
      model = if ($d.FriendlyName) { $d.FriendlyName.Trim() } else { "" }
      size_gb = if ($d.Size) { [math]::Round(($d.Size / 1GB), 1) } else { 0.0 }
      media_type = $media
      health_status = $health
      bus_type = $bus
    }
  }
} catch {
  Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
    $physicalDisks += [ordered]@{
      model = if ($_.Model) { $_.Model.Trim() } else { "" }
      size_gb = if ($_.Size) { [math]::Round(($_.Size / 1GB), 1) } else { 0.0 }
      media_type = "Unknown"
      health_status = if ($_.Status -eq "OK") { "Healthy" } else { "Unknown" }
      bus_type = if ($_.InterfaceType) { $_.InterfaceType.Trim() } else { "" }
    }
  }
}

$volumes = @()
Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType = 3" -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Size -and $_.Size -gt 0) {
    $tot = [math]::Round(($_.Size / 1GB), 1)
    $free = [math]::Round(($_.FreeSpace / 1GB), 1)
    $usedPct = [math]::Round(((($_.Size - $_.FreeSpace) / $_.Size) * 100), 1)
    $volumes += [ordered]@{
      mount_point = $_.DeviceID
      filesystem = if ($_.FileSystem) { $_.FileSystem } else { "" }
      total_gb = $tot
      free_gb = $free
      used_pct = $usedPct
    }
  }
}

$encryptionStatus = ""
try {
  $blVols = @(Get-BitLockerVolume -ErrorAction Stop)
  if ($blVols.Count -gt 0) {
    $encCount = @($blVols | Where-Object { $_.ProtectionStatus -eq "On" -or $_.VolumeStatus -eq "FullyEncrypted" -or $_.EncryptionPercentage -gt 0 }).Count
    if ($encCount -eq $blVols.Count) { $encryptionStatus = "enabled" }
    elseif ($encCount -gt 0) { $encryptionStatus = "partial" }
    else { $encryptionStatus = "disabled" }
  }
} catch {}

$tpmVersion = ""
try {
  $tpm = Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction Stop | Select-Object -First 1
  if ($tpm -and $tpm.SpecVersion) {
    $tpmVersion = ($tpm.SpecVersion -split ",")[0].Trim()
  } else {
    $tpmVersion = "none"
  }
} catch {}

$bootMode = ""
$secureBoot = ""
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  $bootMode = "UEFI"
  $secureBoot = if ($sb) { "enabled" } else { "disabled" }
} catch {
  if ($_.Exception.Message -match "not supported") {
    $bootMode = "Legacy BIOS"
    $secureBoot = "disabled"
  }
}

$adapters = @()
try {
  Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    $isPhys = -not [bool]$_.Virtual
    $ifDesc = [string]$_.InterfaceDescription
    $aType = if (-not $isPhys) { "virtual" } elseif ($_.PhysicalMediaType -match "802\.11|Wireless" -or $ifDesc -match "Wi-Fi|Wireless|WLAN") { "wifi" } else { "ethernet" }
    $speedMbps = 0
    if ($_.LinkSpeed -match "([\d\.]+)\s*(Gbps|Mbps)") {
      $val = [double]$matches[1]
      if ($matches[2] -eq "Gbps") { $speedMbps = [int64]($val * 1000) } else { $speedMbps = [int64]$val }
    }
    $adapters += [ordered]@{
      name = $_.Name
      mac = if ($_.MacAddress) { ($_.MacAddress -replace "-", ":").ToLower() } else { "" }
      type = $aType
      is_physical = $isPhys
      speed_mbps = $speedMbps
      status = [string]$_.Status
    }
  }
} catch {}

$gpus = @()
Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Name) { $gpus += $_.Name.Trim() }
}

$battery = $null
$batList = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
if ($batList.Count -gt 0) {
  $healthPct = 0
  try {
    $static = Get-CimInstance -Namespace "root\wmi" -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1
    $full = Get-CimInstance -Namespace "root\wmi" -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1
    if ($static -and $full -and $static.DesignedCapacity -gt 0 -and $full.FullChargedCapacity -gt 0) {
      $healthPct = [int][math]::Min(100, [math]::Round(($full.FullChargedCapacity / $static.DesignedCapacity) * 100))
    }
  } catch {}
  $battery = [ordered]@{ present = $true; health_pct = $healthPct }
}

$result = [ordered]@{
  hostname = if ($computerSystem -and $computerSystem.DNSHostName) { $computerSystem.DNSHostName } else { $env:COMPUTERNAME }
  domain = if ($computerSystem) { $computerSystem.Domain } else { $null }
  part_of_domain = if ($computerSystem) { [bool]$computerSystem.PartOfDomain } else { $null }
  os_name = if ($operatingSystem) { $operatingSystem.Caption } else { $null }
  os_version = if ($operatingSystem) { $operatingSystem.Version } else { $null }
  build_number = if ($operatingSystem) { $operatingSystem.BuildNumber } else { $null }
  manufacturer = if ($computerSystem) { $computerSystem.Manufacturer } else { $null }
  model = if ($computerSystem) { $computerSystem.Model } else { $null }
  serial_number = if ($bios) { $bios.SerialNumber } else { $null }
  system_uuid = if ($product) { $product.UUID } else { $null }
  network_addresses = @($networkAddresses | Where-Object { $_ } | Sort-Object -Unique)
  chassis_type = $chassisType
  cpu_model = $cpuModel
  cpu_sockets = $cpuSockets
  cpu_cores = $cpuCores
  cpu_threads = $cpuThreads
  ram_total_gb = $ramTotalGB
  ram_slots_used = $ramSlotsUsed
  ram_slots_total = $ramSlotsTotal
  bios_version = $biosVersion
  bios_release_date = $biosDate
  encryption_status = $encryptionStatus
  tpm_version = $tpmVersion
  secure_boot = $secureBoot
  boot_mode = $bootMode
  last_boot_at = $lastBootAt
  last_logged_on_user = $lastUser
  physical_disks = @($physicalDisks)
  volumes = @($volumes)
  network_adapters = @($adapters)
  gpus = @($gpus | Select-Object -Unique)
  battery = $battery
}
$result | ConvertTo-Json -Compress -Depth 5`

type Collector interface {
	Collect(ctx context.Context, request Request) (Result, error)
}

type Request struct {
	Target     string
	Port       int
	Timeout    time.Duration
	Credential credentials.WinRMProfile
}

type PhysicalDisk struct {
	Model        string  `json:"model,omitempty"`
	SizeGB       float64 `json:"size_gb,omitempty"`
	MediaType    string  `json:"media_type,omitempty"`
	HealthStatus string  `json:"health_status,omitempty"`
	BusType      string  `json:"bus_type,omitempty"`
}

type DiskVolume struct {
	MountPoint string  `json:"mount_point"`
	Filesystem string  `json:"filesystem,omitempty"`
	TotalGB    float64 `json:"total_gb,omitempty"`
	FreeGB     float64 `json:"free_gb,omitempty"`
	UsedPct    float64 `json:"used_pct,omitempty"`
}

type NetworkAdapter struct {
	Name       string `json:"name"`
	MAC        string `json:"mac,omitempty"`
	Type       string `json:"type,omitempty"`
	IsPhysical bool   `json:"is_physical"`
	SpeedMbps  int64  `json:"speed_mbps,omitempty"`
	Status     string `json:"status,omitempty"`
}

type BatteryInfo struct {
	Present   bool `json:"present"`
	HealthPct int  `json:"health_pct,omitempty"`
}

type Result struct {
	Port             int
	Hostname         string
	Domain           string
	PartOfDomain     bool
	OSName           string
	OSVersion        string
	BuildNumber      string
	Manufacturer     string
	Model            string
	SerialNumber     string
	SystemUUID       string
	NetworkAddresses []string
	ChassisType      string
	CPUModel         string
	CPUSockets       int
	CPUCores         int
	CPUThreads       int
	RAMTotalGB       float64
	RAMSlotsUsed     int
	RAMSlotsTotal    int
	BIOSVersion      string
	BIOSReleaseDate  string
	EncryptionStatus string
	TPMVersion       string
	SecureBoot       string
	BootMode         string
	LastBootAt       string
	LastLoggedOnUser string
	PhysicalDisks    []PhysicalDisk
	Volumes          []DiskVolume
	NetworkAdapters  []NetworkAdapter
	GPUs             []string
	Battery          *BatteryInfo
}

type inventoryPayload struct {
	Hostname         string           `json:"hostname"`
	Domain           string           `json:"domain"`
	PartOfDomain     bool             `json:"part_of_domain"`
	OSName           string           `json:"os_name"`
	OSVersion        string           `json:"os_version"`
	BuildNumber      string           `json:"build_number"`
	Manufacturer     string           `json:"manufacturer"`
	Model            string           `json:"model"`
	SerialNumber     string           `json:"serial_number"`
	SystemUUID       string           `json:"system_uuid"`
	NetworkAddresses []string         `json:"network_addresses"`
	ChassisType      string           `json:"chassis_type"`
	CPUModel         string           `json:"cpu_model"`
	CPUSockets       int              `json:"cpu_sockets"`
	CPUCores         int              `json:"cpu_cores"`
	CPUThreads       int              `json:"cpu_threads"`
	RAMTotalGB       float64          `json:"ram_total_gb"`
	RAMSlotsUsed     int              `json:"ram_slots_used"`
	RAMSlotsTotal    int              `json:"ram_slots_total"`
	BIOSVersion      string           `json:"bios_version"`
	BIOSReleaseDate  string           `json:"bios_release_date"`
	EncryptionStatus string           `json:"encryption_status"`
	TPMVersion       string           `json:"tpm_version"`
	SecureBoot       string           `json:"secure_boot"`
	BootMode         string           `json:"boot_mode"`
	LastBootAt       string           `json:"last_boot_at"`
	LastLoggedOnUser string           `json:"last_logged_on_user"`
	PhysicalDisks    []PhysicalDisk   `json:"physical_disks"`
	Volumes          []DiskVolume     `json:"volumes"`
	NetworkAdapters  []NetworkAdapter `json:"network_adapters"`
	GPUs             []string         `json:"gpus"`
	Battery          *BatteryInfo     `json:"battery"`
}

type collector struct{}

func NewCollector() Collector {
	return collector{}
}

type candidateEndpoint struct {
	port     int
	useHTTPS bool
}

func buildCandidateEndpoints(request Request) []candidateEndpoint {
	useHTTPS := credentials.WinRMUsesHTTPS(&request.Credential)
	primaryPort := request.Port
	if primaryPort <= 0 {
		primaryPort = credentials.DefaultWinRMPort(request.Credential.Port, useHTTPS)
	}

	candidates := []candidateEndpoint{{port: primaryPort, useHTTPS: useHTTPS}}
	addUnique := func(port int, https bool) {
		for _, c := range candidates {
			if c.port == port && c.useHTTPS == https {
				return
			}
		}
		candidates = append(candidates, candidateEndpoint{port: port, useHTTPS: https})
	}

	// Automatically probe both standard WinRM ports (HTTPS 5986 and HTTP 5985)
	// so users don't have to guess which listener is active on each host.
	addUnique(5986, true)
	addUnique(5985, false)

	return candidates
}

func isTCPPortReachable(ctx context.Context, target string, port int, timeout time.Duration) bool {
	dialTimeout := tcpProbeTimeout
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (collector) Collect(ctx context.Context, request Request) (Result, error) {
	target := strings.TrimSpace(request.Target)
	if target == "" {
		return Result{}, fmt.Errorf("winrm target is required")
	}

	if err := credentials.ValidateWinRMProfile(&request.Credential); err != nil {
		return Result{}, err
	}

	timeout := request.Timeout
	if timeout <= 0 {
		timeout = defaultCollectTimeout
	}

	candidates := buildCandidateEndpoints(request)
	var lastErr error
	anyReachable := false

	for _, cand := range candidates {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}

		if !isTCPPortReachable(ctx, target, cand.port, timeout) {
			continue
		}
		anyReachable = true

		// Try NTLM first (default on Windows WinRM over HTTP 5985 & HTTPS 5986),
		// then fall back to Basic auth if NTLM fails.
		result, err := collectViaEndpoint(ctx, target, cand, timeout, request.Credential, true)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			basicResult, basicErr := collectViaEndpoint(ctx, target, cand, timeout, request.Credential, false)
			if basicErr == nil {
				basicResult.Port = cand.port
				return basicResult, nil
			}
			lastErr = err
			continue
		}

		result.Port = cand.port
		return result, nil
	}

	if !anyReachable {
		return Result{}, fmt.Errorf("%w: no reachable WinRM port (tried 5986/5985) on %s", ErrNoResponse, target)
	}

	return Result{}, lastErr
}

func collectViaEndpoint(ctx context.Context, target string, cand candidateEndpoint, timeout time.Duration, cred credentials.WinRMProfile, useNTLM bool) (Result, error) {
	endpoint := gowinrm.NewEndpoint(target, cand.port, cand.useHTTPS, cred.InsecureTLS, nil, nil, nil, timeout)
	endpoint.TLSServerName = strings.TrimSpace(cred.TLSServerName)

	params := gowinrm.NewParameters(operationTimeout(timeout), "en-US", 153600)
	if useNTLM {
		params.TransportDecorator = func() gowinrm.Transporter {
			return &gowinrm.ClientNTLM{}
		}
	}

	client, err := gowinrm.NewClientWithParameters(endpoint, strings.TrimSpace(cred.Username), cred.Password, params)
	if err != nil {
		return Result{}, classifyError(err)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	exitCode, err := client.RunWithContext(ctx, buildWinRMCommand(), &stdoutBuf, &stderrBuf)
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()
	if err != nil {
		if trimmed := strings.TrimSpace(stderr); trimmed != "" {
			return Result{}, classifyError(fmt.Errorf("%w: %s", err, trimmed))
		}

		return Result{}, classifyError(err)
	}

	if exitCode != 0 {
		runErr := fmt.Errorf("winrm inventory command exited with code %d", exitCode)
		if trimmed := strings.TrimSpace(stderr); trimmed != "" {
			runErr = fmt.Errorf("%w: %s", runErr, trimmed)
		}

		return Result{}, classifyError(runErr)
	}

	result, err := parseInventoryResult(stdout)
	if err != nil {
		if trimmed := strings.TrimSpace(stderr); trimmed != "" {
			return Result{}, fmt.Errorf("%w (stderr: %s)", err, trimmed)
		}
		return Result{}, err
	}

	return result, nil
}

func parseInventoryResult(raw string) (Result, error) {
	trimmed := strings.TrimSpace(raw)
	if start := strings.IndexByte(trimmed, '{'); start >= 0 {
		if end := strings.LastIndexByte(trimmed, '}'); end > start {
			trimmed = trimmed[start : end+1]
		}
	}
	var payload inventoryPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return Result{}, fmt.Errorf("decode winrm inventory result: %w", err)
	}

	return Result{
		Hostname:         strings.TrimSpace(payload.Hostname),
		Domain:           strings.TrimSpace(payload.Domain),
		PartOfDomain:     payload.PartOfDomain,
		OSName:           strings.TrimSpace(payload.OSName),
		OSVersion:        strings.TrimSpace(payload.OSVersion),
		BuildNumber:      strings.TrimSpace(payload.BuildNumber),
		Manufacturer:     strings.TrimSpace(payload.Manufacturer),
		Model:            strings.TrimSpace(payload.Model),
		SerialNumber:     strings.TrimSpace(payload.SerialNumber),
		SystemUUID:       strings.TrimSpace(payload.SystemUUID),
		NetworkAddresses: append([]string(nil), payload.NetworkAddresses...),
		ChassisType:      strings.TrimSpace(payload.ChassisType),
		CPUModel:         strings.TrimSpace(payload.CPUModel),
		CPUSockets:       payload.CPUSockets,
		CPUCores:         payload.CPUCores,
		CPUThreads:       payload.CPUThreads,
		RAMTotalGB:       payload.RAMTotalGB,
		RAMSlotsUsed:     payload.RAMSlotsUsed,
		RAMSlotsTotal:    payload.RAMSlotsTotal,
		BIOSVersion:      strings.TrimSpace(payload.BIOSVersion),
		BIOSReleaseDate:  strings.TrimSpace(payload.BIOSReleaseDate),
		EncryptionStatus: strings.TrimSpace(payload.EncryptionStatus),
		TPMVersion:       strings.TrimSpace(payload.TPMVersion),
		SecureBoot:       strings.TrimSpace(payload.SecureBoot),
		BootMode:         strings.TrimSpace(payload.BootMode),
		LastBootAt:       strings.TrimSpace(payload.LastBootAt),
		LastLoggedOnUser: strings.TrimSpace(payload.LastLoggedOnUser),
		PhysicalDisks:    payload.PhysicalDisks,
		Volumes:          payload.Volumes,
		NetworkAdapters:  payload.NetworkAdapters,
		GPUs:             payload.GPUs,
		Battery:          payload.Battery,
	}, nil
}

func operationTimeout(timeout time.Duration) string {
	seconds := int(math.Ceil(timeout.Seconds()))
	if seconds <= 0 {
		seconds = 1
	}

	return fmt.Sprintf("PT%dS", seconds)
}

func classifyError(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "401"), strings.Contains(lower, "unauthorized"), strings.Contains(lower, "access is denied"), strings.Contains(lower, "credentials were rejected"):
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	case strings.Contains(lower, "connection refused"), strings.Contains(lower, "connection reset"), strings.Contains(lower, "connection timed out"), strings.Contains(lower, "network is unreachable"), strings.Contains(lower, "no route to host"), strings.Contains(lower, "i/o timeout"), strings.Contains(lower, "eof"), strings.Contains(lower, "connectex"), strings.Contains(lower, "did not properly respond"):
		return fmt.Errorf("%w: %v", ErrNoResponse, err)
	default:
		return err
	}
}
