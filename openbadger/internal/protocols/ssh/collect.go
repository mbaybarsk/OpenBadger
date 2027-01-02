package ssh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/credentials"
	cryptossh "golang.org/x/crypto/ssh"
)

var ErrNoResponse = errors.New("ssh no response")

var ErrAuthentication = errors.New("ssh authentication failed")

const (
	defaultCollectTimeout = 15 * time.Second
	sshDialProbeTimeout   = 1500 * time.Millisecond
)

const inventoryCommand = `sh -c '
printf "__OPENBADGER_HOSTNAME__\n"
hostname 2>/dev/null || true
printf "__OPENBADGER_FQDN__\n"
hostname -f 2>/dev/null || true
printf "__OPENBADGER_OS_RELEASE__\n"
(cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null || true)
printf "__OPENBADGER_KERNEL_VERSION__\n"
uname -r 2>/dev/null || true
printf "__OPENBADGER_ARCHITECTURE__\n"
uname -m 2>/dev/null || true
printf "__OPENBADGER_MACHINE_ID__\n"
(cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true)
printf "__OPENBADGER_DMI__\n"
for f in sys_vendor product_name product_serial product_uuid chassis_type bios_version bios_date; do
  if [ -r "/sys/class/dmi/id/$f" ]; then
    printf "%s=%s\n" "$f" "$(cat "/sys/class/dmi/id/$f" 2>/dev/null | tr -d "\r\n")"
  fi
done
printf "__OPENBADGER_VIRT__\n"
(systemd-detect-virt 2>/dev/null || true)
printf "__OPENBADGER_CPU__\n"
(lscpu 2>/dev/null || grep -E "^(model name|processor|cpu cores|physical id)" /proc/cpuinfo 2>/dev/null || true)
printf "__OPENBADGER_MEM__\n"
(grep -i "^MemTotal:" /proc/meminfo 2>/dev/null || true)
printf "__OPENBADGER_DISKS__\n"
(lsblk -bdn -o NAME,SIZE,ROTA,TRAN,TYPE,MODEL 2>/dev/null || true)
printf "__OPENBADGER_VOLUMES__\n"
(df -PT -B1 2>/dev/null | awk "NR>1 && \$1 ~ /^\// {print \$7\"\t\"\$2\"\t\"\$3\"\t\"\$5\"\t\"\$6}" || true)
printf "__OPENBADGER_SECURITY__\n"
if lsblk -no FSTYPE,TYPE 2>/dev/null | grep -qiE "crypto_LUKS|crypt"; then
  printf "encryption=enabled\n"
fi
if [ -r /sys/class/tpm/tpm0/tpm_version_major ]; then
  printf "tpm=%s.0\n" "$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null | tr -d "\r\n")"
elif [ -d /sys/class/tpm/tpm0 ]; then
  printf "tpm=present\n"
fi
if [ -d /sys/firmware/efi ]; then
  printf "boot_mode=UEFI\n"
  if command -v mokutil >/dev/null 2>&1; then
    sb="$(mokutil --sb-state 2>/dev/null | head -n 1)"
    case "$sb" in
      *enabled*) printf "secure_boot=enabled\n" ;;
      *disabled*) printf "secure_boot=disabled\n" ;;
    esac
  fi
else
  printf "boot_mode=Legacy BIOS\n"
fi
printf "__OPENBADGER_UPTIME__\n"
(uptime -s 2>/dev/null || awk "{print \"UPTIME_SEC=\"\$1}" /proc/uptime 2>/dev/null || true)
printf "__OPENBADGER_USER__\n"
(who 2>/dev/null | awk "NR==1{print \$1}" || true)
printf "__OPENBADGER_NICS__\n"
for d in /sys/class/net/*; do
  [ -e "$d" ] || continue
  n="$(basename "$d")"
  [ "$n" = "lo" ] && continue
  mac="$(cat "$d/address" 2>/dev/null | tr -d "\r\n")"
  spd="$(cat "$d/speed" 2>/dev/null | tr -d "\r\n")"
  st="$(cat "$d/operstate" 2>/dev/null | tr -d "\r\n")"
  phys="0"; [ -e "$d/device" ] && phys="1"
  wifi="0"; [ -d "$d/wireless" ] && wifi="1"
  printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$n" "$mac" "$spd" "$phys" "$wifi" "$st"
done
printf "__OPENBADGER_GPUS__\n"
(lspci 2>/dev/null | grep -iE "vga|3d|display" | sed "s/^[^:]*:[^:]*: //" || true)
printf "__OPENBADGER_BATTERY__\n"
for b in /sys/class/power_supply/BAT*; do
  [ -d "$b" ] || continue
  des="$(cat "$b/energy_full_design" 2>/dev/null || cat "$b/charge_full_design" 2>/dev/null || true)"
  full="$(cat "$b/energy_full" 2>/dev/null || cat "$b/charge_full" 2>/dev/null || true)"
  printf "present=1\ndesign=%s\nfull=%s\n" "$des" "$full"
  break
done
'`

const (
	sectionHostname      = "__OPENBADGER_HOSTNAME__"
	sectionFQDN          = "__OPENBADGER_FQDN__"
	sectionOSRelease     = "__OPENBADGER_OS_RELEASE__"
	sectionKernelVersion = "__OPENBADGER_KERNEL_VERSION__"
	sectionArchitecture  = "__OPENBADGER_ARCHITECTURE__"
	sectionMachineID     = "__OPENBADGER_MACHINE_ID__"
	sectionDMI           = "__OPENBADGER_DMI__"
	sectionVirt          = "__OPENBADGER_VIRT__"
	sectionCPU           = "__OPENBADGER_CPU__"
	sectionMem           = "__OPENBADGER_MEM__"
	sectionDisks         = "__OPENBADGER_DISKS__"
	sectionVolumes       = "__OPENBADGER_VOLUMES__"
	sectionSecurity      = "__OPENBADGER_SECURITY__"
	sectionUptime        = "__OPENBADGER_UPTIME__"
	sectionUser          = "__OPENBADGER_USER__"
	sectionNICs          = "__OPENBADGER_NICS__"
	sectionGPUs          = "__OPENBADGER_GPUS__"
	sectionBattery       = "__OPENBADGER_BATTERY__"
)

type Collector interface {
	Collect(ctx context.Context, request Request) (Result, error)
}

type Request struct {
	Target     string
	Port       int
	Timeout    time.Duration
	Credential credentials.SSHProfile
}

type OSRelease struct {
	Name       string
	PrettyName string
	ID         string
	IDLike     string
	Version    string
	VersionID  string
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
	Hostname           string
	FQDN               string
	OSRelease          OSRelease
	KernelVersion      string
	Architecture       string
	HostKeyFingerprint string
	MachineID          string
	Vendor             string
	Model              string
	SerialNumber       string
	SystemUUID         string
	ChassisType        string
	Virtualization     string
	BIOSVersion        string
	BIOSReleaseDate    string
	CPUModel           string
	CPUSockets         int
	CPUCores           int
	CPUThreads         int
	RAMTotalGB         float64
	EncryptionStatus   string
	TPMVersion         string
	SecureBoot         string
	BootMode           string
	LastBootAt         string
	LastLoggedOnUser   string
	PhysicalDisks      []PhysicalDisk
	Volumes            []DiskVolume
	NetworkAdapters    []NetworkAdapter
	GPUs               []string
	Battery            *BatteryInfo
}

type collector struct{}

func NewCollector() Collector {
	return collector{}
}

func (collector) Collect(ctx context.Context, request Request) (Result, error) {
	target := strings.TrimSpace(request.Target)
	if target == "" {
		return Result{}, fmt.Errorf("ssh target is required")
	}

	if err := credentials.ValidateSSHProfile(&request.Credential); err != nil {
		return Result{}, err
	}

	timeout := request.Timeout
	if timeout <= 0 {
		timeout = defaultCollectTimeout
	}

	port := request.Port
	if port <= 0 {
		port = credentials.DefaultSSHPort(request.Credential.Port)
	}

	authMethod, err := buildAuthMethod(request.Credential)
	if err != nil {
		return Result{}, err
	}

	portsToTry := []int{port}
	for _, fallback := range []int{22, 2222} {
		if fallback != port {
			portsToTry = append(portsToTry, fallback)
		}
	}

	dialTimeout := sshDialProbeTimeout
	if timeout < dialTimeout {
		dialTimeout = timeout
	}

	var conn net.Conn
	var address string
	var dialErr error
	for _, candidatePort := range portsToTry {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		candidateAddr := net.JoinHostPort(target, strconv.Itoa(candidatePort))
		dialer := net.Dialer{Timeout: dialTimeout}
		c, err := dialer.DialContext(ctx, "tcp", candidateAddr)
		if err == nil {
			conn = c
			address = candidateAddr
			break
		}
		dialErr = err
	}
	if conn == nil {
		return Result{}, classifyError(dialErr)
	}
	defer conn.Close()

	var hostKeyFingerprint string
	config := &cryptossh.ClientConfig{
		User: strings.TrimSpace(request.Credential.Username),
		Auth: []cryptossh.AuthMethod{authMethod},
		HostKeyCallback: func(_ string, _ net.Addr, key cryptossh.PublicKey) error {
			hostKeyFingerprint = cryptossh.FingerprintSHA256(key)
			return nil
		},
		Timeout: timeout,
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Result{}, fmt.Errorf("set ssh connection deadline: %w", err)
	}

	clientConn, chans, reqs, err := cryptossh.NewClientConn(conn, address, config)
	if err != nil {
		return Result{}, classifyError(err)
	}

	client := cryptossh.NewClient(clientConn, chans, reqs)
	defer client.Close()

	output, err := runInventoryCommand(ctx, client)
	if err != nil {
		return Result{}, classifyError(err)
	}

	sections := parseInventoryOutput(output)
	dmi := parseKeyValueLines(sections[sectionDMI])
	sec := parseKeyValueLines(sections[sectionSecurity])
	cpuModel, cpuSockets, cpuCores, cpuThreads := parseCPUInfo(sections[sectionCPU])
	result := Result{
		Hostname:           strings.TrimSpace(sections[sectionHostname]),
		FQDN:               strings.TrimSpace(sections[sectionFQDN]),
		OSRelease:          ParseOSRelease(sections[sectionOSRelease]),
		KernelVersion:      strings.TrimSpace(sections[sectionKernelVersion]),
		Architecture:       strings.TrimSpace(sections[sectionArchitecture]),
		HostKeyFingerprint: strings.TrimSpace(hostKeyFingerprint),
		MachineID:          strings.TrimSpace(sections[sectionMachineID]),
		Vendor:             strings.TrimSpace(dmi["sys_vendor"]),
		Model:              strings.TrimSpace(dmi["product_name"]),
		SerialNumber:       cleanDMIPlaceholder(dmi["product_serial"]),
		SystemUUID:         cleanDMIPlaceholder(dmi["product_uuid"]),
		ChassisType:        strings.TrimSpace(dmi["chassis_type"]),
		Virtualization:     strings.TrimSpace(sections[sectionVirt]),
		BIOSVersion:        strings.TrimSpace(dmi["bios_version"]),
		BIOSReleaseDate:    normalizeBIOSDate(dmi["bios_date"]),
		CPUModel:           cpuModel,
		CPUSockets:         cpuSockets,
		CPUCores:           cpuCores,
		CPUThreads:         cpuThreads,
		RAMTotalGB:         parseMemTotalGB(sections[sectionMem]),
		EncryptionStatus:   strings.TrimSpace(sec["encryption"]),
		TPMVersion:         strings.TrimSpace(sec["tpm"]),
		SecureBoot:         strings.TrimSpace(sec["secure_boot"]),
		BootMode:           strings.TrimSpace(sec["boot_mode"]),
		LastBootAt:         parseLastBootAt(sections[sectionUptime], time.Now().UTC()),
		LastLoggedOnUser:   strings.TrimSpace(sections[sectionUser]),
		PhysicalDisks:      parsePhysicalDisks(sections[sectionDisks]),
		Volumes:            parseDiskVolumes(sections[sectionVolumes]),
		NetworkAdapters:    parseNetworkAdapters(sections[sectionNICs]),
		GPUs:               parseGPUs(sections[sectionGPUs]),
		Battery:            parseBattery(sections[sectionBattery]),
	}

	if result.Hostname == "" && result.FQDN != "" {
		result.Hostname = hostnameFromFQDN(result.FQDN)
	}

	return result, nil
}

func buildAuthMethod(profile credentials.SSHProfile) (cryptossh.AuthMethod, error) {
	if strings.TrimSpace(profile.Password) != "" {
		return cryptossh.Password(profile.Password), nil
	}

	signer, err := credentials.ParseSSHPrivateKey(profile.PrivateKey, profile.Passphrase)
	if err != nil {
		return nil, err
	}

	return cryptossh.PublicKeys(signer), nil
}

func runInventoryCommand(ctx context.Context, client *cryptossh.Client) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("create ssh session: %w", err)
	}
	defer session.Close()

	type commandResult struct {
		output []byte
		err    error
	}

	done := make(chan commandResult, 1)
	go func() {
		output, err := session.CombinedOutput(inventoryCommand)
		done <- commandResult{output: output, err: err}
	}()

	select {
	case <-ctx.Done():
		_ = client.Close()
		result := <-done
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return strings.TrimSpace(string(result.output)), result.err
	case result := <-done:
		if result.err != nil {
			return strings.TrimSpace(string(result.output)), fmt.Errorf("run ssh inventory command: %w", result.err)
		}

		return strings.TrimSpace(string(result.output)), nil
	}
}

func parseInventoryOutput(output string) map[string]string {
	sections := map[string][]string{}
	current := ""
	scanner := bufio.NewScanner(strings.NewReader(strings.ReplaceAll(output, "\r\n", "\n")))
	for scanner.Scan() {
		line := scanner.Text()
		switch line {
		case sectionHostname, sectionFQDN, sectionOSRelease, sectionKernelVersion, sectionArchitecture, sectionMachineID,
			sectionDMI, sectionVirt, sectionCPU, sectionMem, sectionDisks, sectionVolumes,
			sectionSecurity, sectionUptime, sectionUser, sectionNICs, sectionGPUs, sectionBattery:
			current = line
		default:
			if current != "" {
				sections[current] = append(sections[current], line)
			}
		}
	}

	multilineSections := map[string]bool{
		sectionOSRelease: true,
		sectionDMI:       true,
		sectionCPU:       true,
		sectionDisks:     true,
		sectionVolumes:   true,
		sectionSecurity:  true,
		sectionNICs:      true,
		sectionGPUs:      true,
		sectionBattery:   true,
	}

	flattened := make(map[string]string, len(sections))
	for section, lines := range sections {
		if multilineSections[section] {
			flattened[section] = strings.TrimSpace(strings.Join(lines, "\n"))
			continue
		}

		flattened[section] = firstNonEmpty(lines)
	}

	return flattened
}

func ParseOSRelease(raw string) OSRelease {
	var release OSRelease
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		key = strings.TrimSpace(key)
		value = parseOSReleaseValue(strings.TrimSpace(value))
		switch key {
		case "NAME":
			release.Name = value
		case "PRETTY_NAME":
			release.PrettyName = value
		case "ID":
			release.ID = value
		case "ID_LIKE":
			release.IDLike = value
		case "VERSION":
			release.Version = value
		case "VERSION_ID":
			release.VersionID = value
		}
	}

	return release
}

func parseOSReleaseValue(value string) string {
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
	}

	if len(value) >= 2 && strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") {
		return value[1 : len(value)-1]
	}

	return value
}

func classifyError(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: %v", ErrNoResponse, err)
	}

	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "unable to authenticate"), strings.Contains(lower, "no supported methods remain"), strings.Contains(lower, "permission denied"):
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	case strings.Contains(lower, "connection refused"), strings.Contains(lower, "connection reset"), strings.Contains(lower, "connection closed"), strings.Contains(lower, "connection timed out"), strings.Contains(lower, "network is unreachable"), strings.Contains(lower, "no route to host"), strings.Contains(lower, "i/o timeout"), strings.Contains(lower, "eof"), strings.Contains(lower, "connectex"), strings.Contains(lower, "did not properly respond"):
		return fmt.Errorf("%w: %v", ErrNoResponse, err)
	default:
		return err
	}
}

func firstNonEmpty(lines []string) string {
	for _, line := range lines {
		if value := strings.TrimSpace(line); value != "" {
			return value
		}
	}

	return ""
}

func hostnameFromFQDN(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}

	if head, _, ok := strings.Cut(value, "."); ok {
		return head
	}

	return value
}
