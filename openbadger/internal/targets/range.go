package targets

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

const DefaultMaxExpandedTargets = 65536

type Range struct {
	CIDR       string   `json:"cidr"`
	Exclusions []string `json:"exclusions,omitempty"`
}

type ExpandedTarget struct {
	Input string
	IP    string
}

type Expander struct {
	MaxTargets int
}

func (e Expander) Expand(ranges []Range) ([]ExpandedTarget, error) {
	if len(ranges) == 0 {
		return nil, nil
	}

	maxTargets := e.MaxTargets
	if maxTargets <= 0 {
		maxTargets = DefaultMaxExpandedTargets
	}

	seen := make(map[string]struct{})
	expanded := make([]ExpandedTarget, 0)
	for i, targetRange := range ranges {
		exclusions, err := parseExclusions(targetRange.Exclusions)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}

		rawTarget := strings.TrimSpace(targetRange.CIDR)
		if rawTarget == "" {
			return nil, fmt.Errorf("targets[%d]: cidr is required", i)
		}

		// Handle inclusive IP ranges (e.g. 192.168.1.10-192.168.1.50 or 192.168.1.10-50).
		if strings.Contains(rawTarget, "-") && !strings.Contains(rawTarget, "/") {
			start, end, err := parseIPRange(rawTarget)
			if err != nil {
				return nil, fmt.Errorf("targets[%d]: %w", i, err)
			}
			if err := checkRangeCount(start, end, maxTargets); err != nil {
				return nil, fmt.Errorf("targets[%d]: %w", i, err)
			}

			current := start
			for {
				if !exclusions.Contains(current) {
					ip := current.String()
					if _, exists := seen[ip]; !exists {
						if len(expanded) >= maxTargets {
							return nil, fmt.Errorf("expanded target count exceeds limit %d", maxTargets)
						}
						seen[ip] = struct{}{}
						expanded = append(expanded, ExpandedTarget{Input: ip, IP: ip})
					}
				}
				if current == end {
					break
				}
				current = current.Next()
			}
			continue
		}

		// Handle single IP (without /prefix) or CIDR prefix.
		prefix, err := parseTargetPrefix(rawTarget)
		if err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}

		if _, err := usableAddressCount(prefix, maxTargets); err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}

		current := prefix.Addr()
		last := lastAddr(prefix)
		for prefix.Contains(current) {
			if shouldSkipHost(prefix, current, last) || exclusions.Contains(current) {
				if current == last {
					break
				}
				current = current.Next()
				continue
			}

			ip := current.String()
			if _, exists := seen[ip]; !exists {
				if len(expanded) >= maxTargets {
					return nil, fmt.Errorf("expanded target count exceeds limit %d", maxTargets)
				}

				seen[ip] = struct{}{}
				expanded = append(expanded, ExpandedTarget{Input: ip, IP: ip})
			}

			if current == last {
				break
			}

			current = current.Next()
		}

	}

	return expanded, nil
}

func parseTargetPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("cidr is required")
	}
	if !strings.Contains(value, "/") {
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.IsValid() {
			return netip.Prefix{}, fmt.Errorf("parse target %q: %w", value, err)
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return parseCIDR(value)
}

func checkRangeCount(start, end netip.Addr, maxTargets int) error {
	if start.Is4() && end.Is4() {
		s := binary.BigEndian.Uint32(start.AsSlice())
		e := binary.BigEndian.Uint32(end.AsSlice())
		if uint64(e-s)+1 > uint64(maxTargets) {
			return fmt.Errorf("range %s-%s expands beyond limit %d", start, end, maxTargets)
		}
		return nil
	}
	// For IPv6 ranges, step-check safely up to maxTargets+1
	cur := start
	for count := 1; count <= maxTargets; count++ {
		if cur == end {
			return nil
		}
		cur = cur.Next()
	}
	return fmt.Errorf("range %s-%s expands beyond limit %d", start, end, maxTargets)
}

func parseCIDR(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("cidr is required")
	}

	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse cidr %q: %w", value, err)
	}

	return prefix.Masked(), nil
}

func usableAddressCount(prefix netip.Prefix, maxTargets int) (int, error) {
	bitLength := 128
	if prefix.Addr().Is4() {
		bitLength = 32
	}

	hostBits := bitLength - prefix.Bits()
	if hostBits < 0 {
		return 0, fmt.Errorf("cidr %q is invalid", prefix.String())
	}

	if hostBits > 16 {
		return 0, fmt.Errorf("cidr %q expands beyond limit %d", prefix.String(), maxTargets)
	}

	count := 1 << hostBits
	if prefix.Addr().Is4() && prefix.Bits() <= 30 {
		count -= 2
	}

	if count < 0 {
		count = 0
	}

	if count > maxTargets {
		return 0, fmt.Errorf("cidr %q expands beyond limit %d", prefix.String(), maxTargets)
	}

	return count, nil
}

func shouldSkipHost(prefix netip.Prefix, current netip.Addr, last netip.Addr) bool {
	return prefix.Addr().Is4() && prefix.Bits() <= 30 && (current == prefix.Addr() || current == last)
}

type ipRange struct {
	start netip.Addr
	end   netip.Addr
}

type exclusionSet struct {
	exact    map[string]struct{}
	prefixes []netip.Prefix
	ranges   []ipRange
}

type ExclusionMatcher struct {
	set exclusionSet
}

func ParseExclusionMatcher(values []string) (ExclusionMatcher, error) {
	set, err := parseExclusions(values)
	if err != nil {
		return ExclusionMatcher{}, err
	}
	return ExclusionMatcher{set: set}, nil
}

func (m ExclusionMatcher) Contains(addr netip.Addr) bool {
	return m.set.Contains(addr)
}

func parseExclusions(values []string) (exclusionSet, error) {
	set := exclusionSet{exact: make(map[string]struct{})}
	for i, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}

		if strings.Contains(value, "/") {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return exclusionSet{}, fmt.Errorf("parse exclusion %d %q: %w", i, value, err)
			}

			set.prefixes = append(set.prefixes, prefix.Masked())
			continue
		}

		if strings.Contains(value, "-") {
			start, end, err := parseIPRange(value)
			if err != nil {
				return exclusionSet{}, fmt.Errorf("parse exclusion %d %q: %w", i, value, err)
			}
			set.ranges = append(set.ranges, ipRange{start: start, end: end})
			continue
		}

		addr, err := netip.ParseAddr(value)
		if err != nil {
			return exclusionSet{}, fmt.Errorf("parse exclusion %d %q: %w", i, value, err)
		}

		set.exact[addr.Unmap().String()] = struct{}{}
	}

	return set, nil
}

func (s exclusionSet) Contains(addr netip.Addr) bool {
	if _, ok := s.exact[addr.String()]; ok {
		return true
	}

	for _, prefix := range s.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}

	for _, r := range s.ranges {
		if addr.Is4() == r.start.Is4() && addr.Compare(r.start) >= 0 && addr.Compare(r.end) <= 0 {
			return true
		}
	}

	return false
}

func lastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	if addr.Is4() {
		bytes := addr.As4()
		value := binary.BigEndian.Uint32(bytes[:])
		hostBits := uint(32 - prefix.Bits())
		if hostBits == 0 {
			return addr
		}

		value |= (uint32(1) << hostBits) - 1
		var last [4]byte
		binary.BigEndian.PutUint32(last[:], value)
		return netip.AddrFrom4(last)
	}

	bytes := addr.As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		byteIndex := bit / 8
		bitIndex := 7 - (bit % 8)
		bytes[byteIndex] |= 1 << bitIndex
	}

	return netip.AddrFrom16(bytes)
}
