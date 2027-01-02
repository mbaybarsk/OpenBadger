package arp

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	protocolicmp "github.com/mbaybarsk/openbadger/internal/protocols/icmp"
)

const (
	defaultNudgeTimeout = 150 * time.Millisecond
	defaultPTRTimeout   = 500 * time.Millisecond
	defaultConcurrency  = 64
)

// Neighbor represents a host discovered via the local L2 ARP/neighbor table
// and optionally enriched with reverse DNS (PTR) records.
type Neighbor struct {
	IP         string
	MAC        string
	Hostname   string
	FQDN       string
	ObservedAt time.Time
}

// Discoverer resolves local L2 neighbors and reverse DNS names for a set of target IPs.
type Discoverer interface {
	Discover(ctx context.Context, ips []string, timeout time.Duration) ([]Neighbor, error)
}

// DefaultDiscoverer nudges local targets to populate the OS ARP cache, reads the
// OS neighbor table, and performs concurrent reverse DNS (PTR) lookups.
type DefaultDiscoverer struct {
	LookupNeighbors func(ctx context.Context) map[string]string
	LookupPTR       func(ctx context.Context, ip string) ([]string, error)
	Nudge           func(ctx context.Context, ip string, timeout time.Duration)
	Concurrency     int
	Now             func() time.Time
}

func NewDiscoverer() *DefaultDiscoverer {
	return &DefaultDiscoverer{
		LookupNeighbors: protocolicmp.LookupNeighborMACs,
		LookupPTR:       defaultLookupPTR,
		Nudge:           defaultNudgeIP,
		Concurrency:     defaultConcurrency,
		Now:             time.Now,
	}
}

func (d *DefaultDiscoverer) Discover(ctx context.Context, ips []string, timeout time.Duration) ([]Neighbor, error) {
	if len(ips) == 0 {
		return nil, nil
	}

	lookupNeighbors := d.LookupNeighbors
	if lookupNeighbors == nil {
		lookupNeighbors = protocolicmp.LookupNeighborMACs
	}
	lookupPTR := d.LookupPTR
	if lookupPTR == nil {
		lookupPTR = defaultLookupPTR
	}
	nudge := d.Nudge
	if nudge == nil {
		nudge = defaultNudgeIP
	}
	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	workers := d.Concurrency
	if workers <= 0 {
		workers = defaultConcurrency
	}

	// Normalize and deduplicate target IPs.
	targetSet := make(map[string]struct{}, len(ips))
	targetOrder := make([]string, 0, len(ips))
	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.IsValid() {
			continue
		}
		canonical := addr.Unmap().String()
		if _, exists := targetSet[canonical]; !exists {
			targetSet[canonical] = struct{}{}
			targetOrder = append(targetOrder, canonical)
		}
	}
	if len(targetOrder) == 0 {
		return nil, nil
	}

	// Step 1: Nudge target IPs to trigger OS kernel ARP resolution on local L2 subnets.
	nudgeTimeout := defaultNudgeTimeout
	if timeout > 0 && timeout < nudgeTimeout {
		nudgeTimeout = timeout
	}
	nudgeWorkers := workers
	if nudgeWorkers > len(targetOrder) {
		nudgeWorkers = len(targetOrder)
	}
	nudgeCh := make(chan string)
	var nudgeWG sync.WaitGroup
	for i := 0; i < nudgeWorkers; i++ {
		nudgeWG.Add(1)
		go func() {
			defer nudgeWG.Done()
			for ip := range nudgeCh {
				if ctx.Err() != nil {
					return
				}
				nudge(ctx, ip, nudgeTimeout)
			}
		}()
	}
	for _, ip := range targetOrder {
		select {
		case <-ctx.Done():
		case nudgeCh <- ip:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(nudgeCh)
	nudgeWG.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Step 2: Read OS ARP/neighbor cache, drop any Proxy-ARP / shared gateway MACs,
	// and match against target IPs.
	neighborMACs := protocolicmp.FilterProxyARPMACs(lookupNeighbors(ctx), nil)
	observedAt := nowFn().UTC()

	matched := make([]Neighbor, 0)
	for _, ip := range targetOrder {
		if mac, ok := neighborMACs[ip]; ok && strings.TrimSpace(mac) != "" {
			matched = append(matched, Neighbor{
				IP:         ip,
				MAC:        strings.ToLower(strings.TrimSpace(mac)),
				ObservedAt: observedAt,
			})
		}
	}
	if len(matched) == 0 {
		return nil, nil
	}

	// Step 3: Enrich discovered neighbors with reverse DNS (PTR) hostnames concurrently.
	ptrTimeout := defaultPTRTimeout
	if timeout > 0 && timeout < ptrTimeout {
		ptrTimeout = timeout
	}
	ptrWorkers := workers
	if ptrWorkers > len(matched) {
		ptrWorkers = len(matched)
	}
	idxCh := make(chan int)
	var ptrWG sync.WaitGroup
	for i := 0; i < ptrWorkers; i++ {
		ptrWG.Add(1)
		go func() {
			defer ptrWG.Done()
			for idx := range idxCh {
				if ctx.Err() != nil {
					return
				}
				ptrCtx, cancel := context.WithTimeout(ctx, ptrTimeout)
				names, err := lookupPTR(ptrCtx, matched[idx].IP)
				cancel()
				if err == nil && len(names) > 0 {
					host, fqdn := ParsePTRHostnames(names)
					matched[idx].Hostname = host
					matched[idx].FQDN = fqdn
				}
			}
		}()
	}
	for i := range matched {
		select {
		case <-ctx.Done():
		case idxCh <- i:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(idxCh)
	ptrWG.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return matched, nil
}

// ResolvePTR performs a best-effort reverse DNS lookup for a single IP with a bounded timeout.
func ResolvePTR(ctx context.Context, ip string, timeout time.Duration) (hostname string, fqdn string) {
	if timeout <= 0 {
		timeout = defaultPTRTimeout
	}
	ptrCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := defaultLookupPTR(ptrCtx, ip)
	if err != nil || len(names) == 0 {
		return "", ""
	}
	return ParsePTRHostnames(names)
}

// ParsePTRHostnames extracts a clean short hostname and optional FQDN from reverse DNS PTR answers.
func ParsePTRHostnames(names []string) (hostname string, fqdn string) {
	for _, raw := range names {
		cleaned := strings.TrimSuffix(strings.TrimSpace(raw), ".")
		if cleaned == "" {
			continue
		}
		// Skip IP-literal or arpa artifacts.
		lower := strings.ToLower(cleaned)
		if strings.HasSuffix(lower, ".in-addr.arpa") || strings.HasSuffix(lower, ".ip6.arpa") {
			continue
		}
		if _, err := netip.ParseAddr(cleaned); err == nil {
			continue
		}

		if strings.Contains(cleaned, ".") {
			fqdn = cleaned
			hostname = strings.SplitN(cleaned, ".", 2)[0]
		} else {
			hostname = cleaned
		}
		return hostname, fqdn
	}
	return "", ""
}

func defaultLookupPTR(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

// defaultNudgeIP triggers an OS-level ARP request for local subnet IPs by sending
// a single zero-byte UDP datagram to port 9 (discard). Even when the host drops
// all packets (ping-silent firewall), the OS resolves its L2 MAC address via ARP.
func defaultNudgeIP(ctx context.Context, ip string, timeout time.Duration) {
	addr := net.JoinHostPort(ip, "9")
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, _ = conn.Write([]byte{0})
	_ = conn.Close()
}
