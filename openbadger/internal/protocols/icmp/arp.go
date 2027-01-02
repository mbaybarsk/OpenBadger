package icmp

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// LookupNeighborMACs returns a map of canonical IP string -> lowercase colon-separated MAC
// address using the local host's OS ARP/neighbor cache plus local interface addresses.
// Proxy-ARP / VPN gateway MACs (MACs mapped to multiple distinct IPv4 addresses or
// non-local IPs) are automatically filtered out so remote routed/VPN subnets are never
// collapsed into a single asset.
// It is best-effort and never returns an error if the neighbor table cannot be read.
func LookupNeighborMACs(ctx context.Context) map[string]string {
	localHostMACs := make(map[string]string)
	var localSubnets []netip.Prefix

	// Collect local host interface IP -> MAC mappings and directly-connected subnets.
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			mac := normalizeNeighborMAC(iface.HardwareAddr.String())
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				switch v := a.(type) {
				case *net.IPNet:
					if parsed, ok := netip.AddrFromSlice(v.IP); ok {
						unmapped := parsed.Unmap()
						if mac != "" {
							localHostMACs[unmapped.String()] = mac
						}
						if ones, bits := v.Mask.Size(); bits > 0 && ones > 0 && ones < bits {
							if pfx, err := unmapped.Prefix(ones); err == nil {
								localSubnets = append(localSubnets, pfx)
							}
						}
					}
				case *net.IPAddr:
					if parsed, ok := netip.AddrFromSlice(v.IP); ok && mac != "" {
						localHostMACs[parsed.Unmap().String()] = mac
					}
				}
			}
		}
	}

	arpEntries := make(map[string]string)
	switch runtime.GOOS {
	case "linux":
		if data, err := os.ReadFile("/proc/net/arp"); err == nil {
			arpEntries = parseProcNetARP(string(data))
		}
	case "windows":
		cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(cmdCtx, "arp", "-a").Output(); err == nil {
			arpEntries = parseWindowsARP(string(out))
		}
	default:
		cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(cmdCtx, "arp", "-an").Output(); err == nil {
			arpEntries = parseUnixARP(string(out))
		}
	}

	result := FilterProxyARPMACs(arpEntries, localSubnets)
	for ip, mac := range localHostMACs {
		result[ip] = mac
	}

	return result
}

// FilterProxyARPMACs removes ARP entries that belong to a Proxy-ARP / VPN virtual gateway
// MAC (any MAC mapped to 2+ distinct IPv4 addresses in the OS ARP cache) as well as any
// ARP entry whose IP is outside all directly-connected local subnets.
func FilterProxyARPMACs(entries map[string]string, localSubnets []netip.Prefix) map[string]string {
	if len(entries) == 0 {
		return make(map[string]string)
	}

	macCount := make(map[string]int, len(entries))
	for _, mac := range entries {
		if mac != "" {
			macCount[mac]++
		}
	}

	filtered := make(map[string]string, len(entries))
	for ipStr, mac := range entries {
		if mac == "" || macCount[mac] > 1 {
			continue
		}
		if len(localSubnets) > 0 {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil || !addr.IsValid() || !ipInAnyPrefix(addr.Unmap(), localSubnets) {
				continue
			}
		}
		filtered[ipStr] = mac
	}

	return filtered
}

func ipInAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseProcNetARP(raw string) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || !addr.IsValid() {
			continue
		}
		if mac := normalizeNeighborMAC(fields[3]); mac != "" {
			out[addr.Unmap().String()] = mac
		}
	}
	return out
}

func parseWindowsARP(raw string) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader([]byte(raw)))
	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || !addr.IsValid() {
			continue
		}
		if mac := normalizeNeighborMAC(fields[1]); mac != "" {
			out[addr.Unmap().String()] = mac
		}
	}
	return out
}

func parseUnixARP(raw string) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		openIdx := strings.IndexByte(line, '(')
		closeIdx := strings.IndexByte(line, ')')
		if openIdx < 0 || closeIdx <= openIdx+1 {
			continue
		}
		addr, err := netip.ParseAddr(line[openIdx+1 : closeIdx])
		if err != nil || !addr.IsValid() {
			continue
		}
		rest := strings.Fields(line[closeIdx+1:])
		for i := 0; i < len(rest)-1; i++ {
			if rest[i] == "at" {
				if mac := normalizeNeighborMAC(rest[i+1]); mac != "" {
					out[addr.Unmap().String()] = mac
				}
				break
			}
		}
	}
	return out
}

func normalizeNeighborMAC(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "(incomplete)") {
		return ""
	}
	parsed, err := net.ParseMAC(raw)
	if err != nil || len(parsed) != 6 {
		return ""
	}
	// Ignore all-zero, broadcast, and multicast MACs.
	if bytes.Equal(parsed, []byte{0, 0, 0, 0, 0, 0}) ||
		bytes.Equal(parsed, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) ||
		parsed[0]&0x01 != 0 {
		return ""
	}
	return strings.ToLower(parsed.String())
}
