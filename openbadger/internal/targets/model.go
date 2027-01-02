package targets

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Record struct {
	ID         string    `json:"id"`
	SiteID     string    `json:"site_id"`
	Name       string    `json:"name"`
	CIDR       string    `json:"cidr"`
	Exclusions []string  `json:"exclusions,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type CreateRequest struct {
	SiteID     string   `json:"site_id"`
	Name       string   `json:"name"`
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type DebugCreateResponse struct {
	TargetRange Record `json:"target_range"`
}

// NormalizeCIDR validates and normalizes a target specification.
// It accepts CIDR blocks (192.168.1.0/24), single IP addresses (192.168.1.50 -> 192.168.1.50/32),
// full IP ranges (192.168.1.10-192.168.1.50), and shorthand IPv4 ranges (192.168.1.10-50).
func NormalizeCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("cidr is required")
	}

	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("cidr %q is invalid: %w", value, err)
		}
		return prefix.Masked().String(), nil
	}

	if strings.Contains(value, "-") {
		start, end, err := parseIPRange(value)
		if err != nil {
			return "", fmt.Errorf("target range %q is invalid: %w", value, err)
		}
		if start == end {
			return netip.PrefixFrom(start, start.BitLen()).String(), nil
		}
		return start.String() + "-" + end.String(), nil
	}

	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.IsValid() {
		return "", fmt.Errorf("target %q is invalid: use CIDR (192.168.1.0/24), range (192.168.1.10-50), or single IP (192.168.1.10)", value)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

func parseIPRange(value string) (netip.Addr, netip.Addr, error) {
	parts := strings.SplitN(strings.TrimSpace(value), "-", 2)
	if len(parts) != 2 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("expected start-end range")
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])
	start, err := netip.ParseAddr(startStr)
	if err != nil || !start.IsValid() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid range start %q", startStr)
	}
	start = start.Unmap()

	var end netip.Addr
	if start.Is4() && !strings.Contains(endStr, ".") && !strings.Contains(endStr, ":") {
		// Shorthand last-octet form, e.g. 192.168.1.10-50
		lastOctet, err := strconv.Atoi(endStr)
		if err != nil || lastOctet < 0 || lastOctet > 255 {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid range end octet %q", endStr)
		}
		octets := start.As4()
		octets[3] = byte(lastOctet)
		end = netip.AddrFrom4(octets)
	} else {
		parsedEnd, err := netip.ParseAddr(endStr)
		if err != nil || !parsedEnd.IsValid() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid range end %q", endStr)
		}
		end = parsedEnd.Unmap()
	}

	if start.Is4() != end.Is4() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("range start and end must use the same IP version")
	}
	if start.Compare(end) > 0 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("range start %s is after end %s", start, end)
	}

	return start, end, nil
}

func NormalizeExclusions(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}

	seen := make(map[string]struct{}, len(values))
	normalized := make([]string, 0, len(values))
	for i, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}

		var normalizedValue string
		if strings.Contains(value, "/") {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("exclusions[%d] %q is invalid: %w", i, value, err)
			}

			normalizedValue = prefix.Masked().String()
		} else if strings.Contains(value, "-") {
			start, end, err := parseIPRange(value)
			if err != nil {
				return nil, fmt.Errorf("exclusions[%d] %q is invalid: %w", i, value, err)
			}
			normalizedValue = start.String() + "-" + end.String()
		} else {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, fmt.Errorf("exclusions[%d] %q is invalid: %w", i, value, err)
			}

			normalizedValue = addr.Unmap().String()
		}

		if _, exists := seen[normalizedValue]; exists {
			continue
		}

		seen[normalizedValue] = struct{}{}
		normalized = append(normalized, normalizedValue)
	}

	return normalized, nil
}
