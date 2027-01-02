package targets

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

// LocalSubnet represents an active local IPv4 subnet detected on the host.
type LocalSubnet struct {
	InterfaceName string `json:"interface_name"`
	LocalIP       string `json:"local_ip"`
	CIDR          string `json:"cidr"`
	HostCount     int    `json:"host_count"`
}

// DetectLocalSubnets inspects active, non-loopback network interfaces on the
// host and returns unique IPv4 subnets suitable for local network discovery.
func DetectLocalSubnets() []LocalSubnet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	subnets := make([]LocalSubnet, 0, len(ifaces))

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, rawAddr := range addrs {
			ipNet, ok := rawAddr.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}

			ipv4 := ipNet.IP.To4()
			if ipv4 == nil {
				continue
			}

			addr, ok := netip.AddrFromSlice(ipv4)
			if !ok || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}

			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones <= 0 || ones > 32 {
				continue
			}

			// Avoid proposing massive subnets (e.g. /8) that exceed scan limits;
			// suggest the local /24 neighborhood instead when a mask is broader than /16.
			suggestedBits := ones
			if suggestedBits < 16 {
				suggestedBits = 24
			}

			prefix := netip.PrefixFrom(addr, suggestedBits).Masked()
			cidr := prefix.String()
			if _, exists := seen[cidr]; exists {
				continue
			}

			hostCount, err := usableAddressCount(prefix, DefaultMaxExpandedTargets)
			if err != nil || hostCount <= 0 {
				continue
			}

			seen[cidr] = struct{}{}
			subnets = append(subnets, LocalSubnet{
				InterfaceName: strings.TrimSpace(iface.Name),
				LocalIP:       addr.String(),
				CIDR:          cidr,
				HostCount:     hostCount,
			})
		}
	}

	sort.Slice(subnets, func(i, j int) bool {
		return subnets[i].CIDR < subnets[j].CIDR
	})

	return subnets
}
