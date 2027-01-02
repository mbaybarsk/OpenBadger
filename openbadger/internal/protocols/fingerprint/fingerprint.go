package fingerprint

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	protocolarp "github.com/mbaybarsk/openbadger/internal/protocols/arp"
)

// DefaultPorts is a curated set of high-signal TCP ports for fast, agentless LAN device fingerprinting.
var DefaultPorts = []int{
	22,   // SSH
	80,   // HTTP
	443,  // HTTPS
	445,  // SMB / Windows
	548,  // AFP / macOS
	554,  // RTSP / IP Camera
	631,  // IPP / Printer
	3389, // RDP / Windows
	5000, // Synology DSM HTTP / UPnP
	5001, // Synology DSM HTTPS
	5985, // WinRM HTTP
	5986, // WinRM HTTPS
	8006, // Proxmox VE
	8080, // Alt HTTP / Management UI
	8443, // Alt HTTPS / UniFi / Management UI
	9100, // HP JetDirect / Raw Printer
}

var titleRegexp = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type ServiceInfo struct {
	Port          int      `json:"port"`
	Protocol      string   `json:"protocol"`
	Service       string   `json:"service"`
	Banner        string   `json:"banner,omitempty"`
	HTTPServer    string   `json:"http_server,omitempty"`
	HTTPTitle     string   `json:"http_title,omitempty"`
	TLSCommonName string   `json:"tls_cn,omitempty"`
	TLSSANs       []string `json:"tls_sans,omitempty"`
	TLSOrg        string   `json:"tls_org,omitempty"`
}

type SSDPInfo struct {
	IP       string
	Server   string
	Location string
	ST       string
}

type Result struct {
	IP           string
	OpenPorts    []int
	Services     []ServiceInfo
	Hostname     string
	FQDN         string
	SSDPServer   string
	SSDPLocation string
	Vendor       string
	Model        string
	OSName       string
	DeviceType   string
	Summary      string
	ObservedAt   time.Time
}

type Prober interface {
	Probe(ctx context.Context, ip string, ports []int, timeout time.Duration) (Result, error)
}

type DefaultProber struct {
	Now        func() time.Time
	DisablePTR bool
}

func NewProber() *DefaultProber {
	return &DefaultProber{Now: time.Now}
}

func (p *DefaultProber) Probe(ctx context.Context, ip string, ports []int, timeout time.Duration) (Result, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.IsValid() {
		return Result{}, fmt.Errorf("invalid fingerprint target ip %q", ip)
	}
	ipStr := addr.Unmap().String()

	if len(ports) == 0 {
		ports = DefaultPorts
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}

	nowFn := p.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	type portResult struct {
		open bool
		info ServiceInfo
	}

	results := make([]portResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(idx int, portNum int) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			info, open := probeTCPPort(ctx, ipStr, portNum, timeout)
			if open {
				results[idx] = portResult{open: true, info: info}
			}
		}(i, port)
	}
	wg.Wait()

	res := Result{
		IP:         ipStr,
		ObservedAt: nowFn().UTC(),
	}
	for _, r := range results {
		if r.open {
			res.OpenPorts = append(res.OpenPorts, r.info.Port)
			res.Services = append(res.Services, r.info)
		}
	}
	sort.Ints(res.OpenPorts)
	sort.Slice(res.Services, func(i, j int) bool {
		return res.Services[i].Port < res.Services[j].Port
	})

	if len(res.OpenPorts) == 0 {
		return res, nil
	}

	if !p.DisablePTR {
		if host, fqdn := protocolarp.ResolvePTR(ctx, ipStr, 350*time.Millisecond); host != "" {
			res.Hostname = host
			res.FQDN = fqdn
		}
	}

	InferFacts(&res)
	return res, nil
}

func probeTCPPort(ctx context.Context, ip string, port int, timeout time.Duration) (ServiceInfo, bool) {
	dialer := net.Dialer{Timeout: timeout}
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return ServiceInfo{}, false
	}

	info := ServiceInfo{
		Port:     port,
		Protocol: "tcp",
		Service:  knownServiceName(port),
	}

	switch port {
	case 22:
		_ = conn.SetReadDeadline(time.Now().Add(minDuration(timeout, 600*time.Millisecond)))
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		_ = conn.Close()
		if n > 0 {
			line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
			info.Banner = sanitizeText(line, 160)
		}
		return info, true

	case 80, 631, 5000, 8080:
		_ = conn.Close()
		server, title := probeHTTP(ctx, "http://"+address+"/", minDuration(timeout, 1200*time.Millisecond), false)
		info.HTTPServer = server
		info.HTTPTitle = title
		return info, true

	case 443, 5001, 8006, 8443:
		_ = conn.Close()
		cn, sans, org, server, title := probeHTTPS(ctx, ip, port, minDuration(timeout, 1500*time.Millisecond))
		info.TLSCommonName = cn
		info.TLSSANs = sans
		info.TLSOrg = org
		info.HTTPServer = server
		info.HTTPTitle = title
		return info, true

	default:
		_ = conn.Close()
		return info, true
	}
}

func probeHTTP(ctx context.Context, rawURL string, timeout time.Duration, useTLS bool) (serverHeader string, title string) {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	if useTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // passive LAN device fingerprinting
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", "OpenBadger-Fingerprint/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()

	serverHeader = sanitizeText(resp.Header.Get("Server"), 120)
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if m := titleRegexp.FindSubmatch(bodyBytes); len(m) == 2 {
		title = sanitizeText(decodeBasicHTML(string(m[1])), 120)
	}
	return serverHeader, title
}

func probeHTTPS(ctx context.Context, ip string, port int, timeout time.Duration) (cn string, sans []string, org string, server string, title string) {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}
	tlsConn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // passive LAN certificate inspection
	})
	if err == nil {
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			cn = sanitizeText(cert.Subject.CommonName, 120)
			if len(cert.Subject.Organization) > 0 {
				org = sanitizeText(cert.Subject.Organization[0], 120)
			}
			for _, dnsName := range cert.DNSNames {
				cleaned := sanitizeText(dnsName, 120)
				if cleaned != "" && len(sans) < 5 {
					sans = append(sans, cleaned)
				}
			}
		}
		_ = tlsConn.Close()
	}

	server, title = probeHTTP(ctx, "https://"+address+"/", timeout, true)
	return cn, sans, org, server, title
}

// DiscoverSSDP sends a single best-effort SSDP M-SEARCH multicast probe on the local LAN
// and returns responding device metadata keyed by IP address.
func DiscoverSSDP(ctx context.Context, timeout time.Duration) map[string]SSDPInfo {
	result := make(map[string]SSDPInfo)
	if timeout <= 0 || timeout > 900*time.Millisecond {
		timeout = 700 * time.Millisecond
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return result
	}
	defer conn.Close()

	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n\r\n"

	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	if _, err := conn.WriteToUDP([]byte(msearch), dst); err != nil {
		return result
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			break
		}
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if remote == nil {
			continue
		}
		ipStr := remote.IP.String()
		if _, exists := result[ipStr]; exists {
			continue
		}
		info := parseSSDPResponse(ipStr, string(buf[:n]))
		if info.Server != "" || info.Location != "" {
			result[ipStr] = info
		}
	}

	return result
}

func parseSSDPResponse(ip string, raw string) SSDPInfo {
	info := SSDPInfo{IP: ip}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := sanitizeText(line[colon+1:], 160)
		switch key {
		case "server":
			if info.Server == "" {
				info.Server = val
			}
		case "location":
			if info.Location == "" {
				info.Location = val
			}
		case "st":
			if info.ST == "" {
				info.ST = val
			}
		}
	}
	return info
}

// InferFacts analyzes open ports, HTTP titles/servers, TLS cert CN/Org, SSH banners,
// and SSDP responses to populate Vendor, Model, OSName, DeviceType, Hostname, and Summary.
func InferFacts(res *Result) {
	if res == nil {
		return
	}

	portSet := make(map[int]bool, len(res.OpenPorts))
	for _, p := range res.OpenPorts {
		portSet[p] = true
	}

	var signals []string
	var summaryParts []string

	for _, svc := range res.Services {
		summaryParts = append(summaryParts, fmt.Sprintf("%d/%s", svc.Port, svc.Service))
		if svc.Banner != "" {
			signals = append(signals, svc.Banner)
		}
		if svc.HTTPServer != "" {
			signals = append(signals, svc.HTTPServer)
		}
		if svc.HTTPTitle != "" {
			signals = append(signals, svc.HTTPTitle)
		}
		if svc.TLSCommonName != "" {
			signals = append(signals, svc.TLSCommonName)
			if res.Hostname == "" && isPlausibleHostname(svc.TLSCommonName) {
				host, fqdn := protocolarp.ParsePTRHostnames([]string{svc.TLSCommonName})
				if host != "" {
					res.Hostname = host
					if res.FQDN == "" {
						res.FQDN = fqdn
					}
				}
			}
		}
		if svc.TLSOrg != "" {
			signals = append(signals, svc.TLSOrg)
		}
	}
	if res.SSDPServer != "" {
		signals = append(signals, res.SSDPServer)
	}

	combined := strings.ToLower(strings.Join(signals, " | "))

	// Vendor / Model / OS / DeviceType inference from rich service strings.
	switch {
	case strings.Contains(combined, "synology") || strings.Contains(combined, "diskstation") || (portSet[5000] || portSet[5001]) && strings.Contains(combined, "dsm"):
		res.Vendor = firstNonEmpty(res.Vendor, "Synology")
		res.OSName = firstNonEmpty(res.OSName, "Synology DSM")
		res.DeviceType = firstNonEmpty(res.DeviceType, "storage")
	case strings.Contains(combined, "qnap") || strings.Contains(combined, "qts"):
		res.Vendor = firstNonEmpty(res.Vendor, "QNAP")
		res.OSName = firstNonEmpty(res.OSName, "QNAP QTS")
		res.DeviceType = firstNonEmpty(res.DeviceType, "storage")
	case strings.Contains(combined, "truenas") || strings.Contains(combined, "freenas"):
		res.Vendor = firstNonEmpty(res.Vendor, "iXsystems")
		res.OSName = firstNonEmpty(res.OSName, "TrueNAS")
		res.DeviceType = firstNonEmpty(res.DeviceType, "storage")
	case strings.Contains(combined, "proxmox") || portSet[8006]:
		res.Vendor = firstNonEmpty(res.Vendor, "Proxmox")
		res.OSName = firstNonEmpty(res.OSName, "Proxmox VE")
		res.DeviceType = firstNonEmpty(res.DeviceType, "server")
	case strings.Contains(combined, "esxi") || strings.Contains(combined, "vmware"):
		res.Vendor = firstNonEmpty(res.Vendor, "VMware")
		res.OSName = firstNonEmpty(res.OSName, "VMware ESXi")
		res.DeviceType = firstNonEmpty(res.DeviceType, "server")
	case strings.Contains(combined, "unifi") || strings.Contains(combined, "ubiquiti") || strings.Contains(combined, "ubnt"):
		res.Vendor = firstNonEmpty(res.Vendor, "Ubiquiti")
		res.DeviceType = firstNonEmpty(res.DeviceType, "network")
	case strings.Contains(combined, "mikrotik") || strings.Contains(combined, "routeros"):
		res.Vendor = firstNonEmpty(res.Vendor, "MikroTik")
		res.OSName = firstNonEmpty(res.OSName, "RouterOS")
		res.DeviceType = firstNonEmpty(res.DeviceType, "network")
	case strings.Contains(combined, "pfsense") || strings.Contains(combined, "opnsense"):
		res.DeviceType = firstNonEmpty(res.DeviceType, "network")
		if strings.Contains(combined, "opnsense") {
			res.OSName = firstNonEmpty(res.OSName, "OPNsense")
		} else {
			res.OSName = firstNonEmpty(res.OSName, "pfSense")
		}
	case strings.Contains(combined, "fortigate") || strings.Contains(combined, "fortinet"):
		res.Vendor = firstNonEmpty(res.Vendor, "Fortinet")
		res.DeviceType = firstNonEmpty(res.DeviceType, "network")
	case strings.Contains(combined, "cisco"):
		res.Vendor = firstNonEmpty(res.Vendor, "Cisco")
		res.DeviceType = firstNonEmpty(res.DeviceType, "network")
	case strings.Contains(combined, "laserjet") || strings.Contains(combined, "officejet") || strings.Contains(combined, "hp ") && (portSet[9100] || portSet[631]):
		res.Vendor = firstNonEmpty(res.Vendor, "HP")
		res.DeviceType = firstNonEmpty(res.DeviceType, "printer")
	case strings.Contains(combined, "brother") || strings.Contains(combined, "epson") || strings.Contains(combined, "canon") || strings.Contains(combined, "xerox") || strings.Contains(combined, "lexmark") || strings.Contains(combined, "cups"):
		res.DeviceType = firstNonEmpty(res.DeviceType, "printer")
	case strings.Contains(combined, "hikvision"):
		res.Vendor = firstNonEmpty(res.Vendor, "Hikvision")
		res.DeviceType = firstNonEmpty(res.DeviceType, "camera")
	case strings.Contains(combined, "axis"):
		res.Vendor = firstNonEmpty(res.Vendor, "Axis Communications")
		res.DeviceType = firstNonEmpty(res.DeviceType, "camera")
	case strings.Contains(combined, "dahua"):
		res.Vendor = firstNonEmpty(res.Vendor, "Dahua")
		res.DeviceType = firstNonEmpty(res.DeviceType, "camera")
	}

	// OS hints from SSH banners and HTTP servers.
	if res.OSName == "" {
		switch {
		case strings.Contains(combined, "ubuntu"):
			res.OSName = "Ubuntu Linux"
		case strings.Contains(combined, "debian"):
			res.OSName = "Debian Linux"
		case strings.Contains(combined, "freebsd"):
			res.OSName = "FreeBSD"
		case strings.Contains(combined, "microsoft-iis") || strings.Contains(combined, "microsoft-httpapi"):
			res.OSName = "Windows"
		case strings.Contains(combined, "dropbear"):
			res.OSName = "Embedded Linux"
		}
	}

	// Port-based fallback device_type inference.
	if res.DeviceType == "" {
		switch {
		case portSet[9100] || portSet[631]:
			res.DeviceType = "printer"
		case portSet[554] && !portSet[22] && !portSet[445] && !portSet[3389]:
			res.DeviceType = "camera"
		case portSet[548] && !portSet[3389]:
			res.Vendor = firstNonEmpty(res.Vendor, "Apple")
			res.OSName = firstNonEmpty(res.OSName, "macOS")
			res.DeviceType = "workstation"
		case portSet[3389] || portSet[5985] || portSet[5986] || portSet[445]:
			res.OSName = firstNonEmpty(res.OSName, "Windows")
			res.DeviceType = "workstation"
		case portSet[22]:
			res.DeviceType = "server"
		}
	}

	// Build concise human-readable summary for SysDescr.
	if len(summaryParts) > 0 {
		summary := "Open ports: " + strings.Join(summaryParts, ", ")
		for _, svc := range res.Services {
			if svc.HTTPTitle != "" {
				summary += " · " + svc.HTTPTitle
				break
			}
		}
		res.Summary = sanitizeText(summary, 240)
	}
}

func knownServiceName(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 80:
		return "http"
	case 443:
		return "https"
	case 445:
		return "smb"
	case 548:
		return "afp"
	case 554:
		return "rtsp"
	case 631:
		return "ipp"
	case 3389:
		return "rdp"
	case 5000:
		return "http-dsm"
	case 5001:
		return "https-dsm"
	case 5985:
		return "winrm-http"
	case 5986:
		return "winrm-https"
	case 8006:
		return "proxmox"
	case 8080:
		return "http-alt"
	case 8443:
		return "https-alt"
	case 9100:
		return "jetdirect"
	default:
		return "tcp"
	}
}

func isPlausibleHostname(cn string) bool {
	cn = strings.TrimSpace(cn)
	if cn == "" || strings.Contains(cn, " ") || strings.HasPrefix(cn, "*") {
		return false
	}
	if strings.EqualFold(cn, "localhost") || strings.EqualFold(cn, "localhost.localdomain") {
		return false
	}
	if _, err := netip.ParseAddr(cn); err == nil {
		return false
	}
	return true
}

func sanitizeText(raw string, maxLen int) string {
	cleaned := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if maxLen > 0 && len(cleaned) > maxLen {
		return cleaned[:maxLen]
	}
	return cleaned
}

func decodeBasicHTML(s string) string {
	replacer := strings.NewReplacer(
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", `"`,
		"&#39;", "'",
		"&nbsp;", " ",
	)
	return replacer.Replace(s)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func minDuration(a, b time.Duration) time.Duration {
	if a > 0 && a < b {
		return a
	}
	return b
}
