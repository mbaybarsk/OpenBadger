package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/observations"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

type topologyStore interface {
	ListTopologyObservations(ctx context.Context, siteID string, limit int) ([]sqlite.Observation, error)
}

type TopologyNode struct {
	ID          string `json:"id"`
	AssetID     string `json:"asset_id,omitempty"`
	Label       string `json:"label"`
	IP          string `json:"ip,omitempty"`
	MAC         string `json:"mac,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	Model       string `json:"model,omitempty"`
	OSName      string `json:"os_name,omitempty"`
	DeviceType  string `json:"device_type,omitempty"`
	Role        string `json:"role"`
	Online      bool   `json:"online"`
	Provisional bool   `json:"provisional"`
	PortCount   int    `json:"port_count,omitempty"`
	SwitchPort  string `json:"switch_port,omitempty"`
	SwitchName  string `json:"switch_name,omitempty"`
	VLAN        int    `json:"vlan,omitempty"`
	Tier        int    `json:"tier"`
}

type TopologyEdge struct {
	ID         string     `json:"id"`
	Source     string     `json:"source"`
	Target     string     `json:"target"`
	Protocol   string     `json:"protocol"`
	Kind       string     `json:"kind"`
	SourcePort string     `json:"source_port,omitempty"`
	TargetPort string     `json:"target_port,omitempty"`
	VLAN       int        `json:"vlan,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

type SwitchPortBinding struct {
	SwitchAssetID  string    `json:"switch_asset_id,omitempty"`
	SwitchName     string    `json:"switch_name"`
	SwitchIP       string    `json:"switch_ip,omitempty"`
	PortName       string    `json:"port_name"`
	InterfaceIndex int       `json:"interface_index,omitempty"`
	VLAN           int       `json:"vlan,omitempty"`
	DeviceAssetID  string    `json:"device_asset_id,omitempty"`
	DeviceName     string    `json:"device_name"`
	DeviceIP       string    `json:"device_ip,omitempty"`
	DeviceMAC      string    `json:"device_mac,omitempty"`
	DeviceVendor   string    `json:"device_vendor,omitempty"`
	Protocol       string    `json:"protocol"`
	ObservedAt     time.Time `json:"observed_at"`
}

type TopologyStats struct {
	NodeCount       int `json:"node_count"`
	EdgeCount       int `json:"edge_count"`
	SwitchCount     int `json:"switch_count"`
	MappedPortCount int `json:"mapped_port_count"`
	LLDPCount       int `json:"lldp_count"`
	CDPCount        int `json:"cdp_count"`
	FDBCount        int `json:"fdb_count"`
	ARPCount        int `json:"arp_count"`
}

type TopologyGraph struct {
	GeneratedAt time.Time           `json:"generated_at"`
	SiteID      string              `json:"site_id,omitempty"`
	Nodes       []TopologyNode      `json:"nodes"`
	Edges       []TopologyEdge      `json:"edges"`
	SwitchPorts []SwitchPortBinding `json:"switch_ports"`
	Stats       TopologyStats       `json:"stats"`
}

type topologyService struct {
	assets *assetService
	store  topologyStore
}

func newTopologyService(assets *assetService, store topologyStore) *topologyService {
	return &topologyService{
		assets: assets,
		store:  store,
	}
}

func (s *topologyService) Build(ctx context.Context, siteID string, includeSubnetFallback bool) (TopologyGraph, error) {
	now := time.Now().UTC()
	siteID = strings.TrimSpace(siteID)
	graph := TopologyGraph{
		GeneratedAt: now,
		SiteID:      siteID,
		Nodes:       make([]TopologyNode, 0),
		Edges:       make([]TopologyEdge, 0),
		SwitchPorts: make([]SwitchPortBinding, 0),
	}

	if s == nil || s.assets == nil {
		return graph, errServiceUnavailable("topology")
	}

	assets, err := s.assets.ListWithOptions(ctx, sqlite.ListAssetsParams{
		SiteID:          siteID,
		IncludeArchived: false,
		Limit:           5000,
	})
	if err != nil {
		return graph, err
	}

	onlineCutoff := now.Add(-24 * time.Hour)

	byID := make(map[string]sqlite.AssetListItem, len(assets))
	byIP := make(map[string]string, len(assets))
	byMAC := make(map[string]string, len(assets))
	byHost := make(map[string]string, len(assets))
	nodeMap := make(map[string]*TopologyNode, len(assets)+8)

	for _, item := range assets {
		id := item.Asset.ID
		byID[id] = item
		for _, ip := range item.IPAddresses {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				if _, exists := byIP[ip]; !exists {
					byIP[ip] = id
				}
			}
		}
		for _, mac := range item.MACAddresses {
			norm := normalizeTopoMAC(mac)
			if norm != "" {
				if _, exists := byMAC[norm]; !exists {
					byMAC[norm] = id
				}
			}
		}
		for _, hn := range item.Hostnames {
			key := strings.ToLower(strings.TrimSpace(hn))
			if key != "" {
				byHost[key] = id
				if short, _, ok := strings.Cut(key, "."); ok && short != "" {
					byHost[short] = id
				}
			}
		}
		if item.FQDN != "" {
			key := strings.ToLower(strings.TrimSpace(item.FQDN))
			byHost[key] = id
			if short, _, ok := strings.Cut(key, "."); ok && short != "" {
				byHost[short] = id
			}
		}

		primaryIP := ""
		if len(item.IPAddresses) > 0 {
			primaryIP = item.IPAddresses[0]
		}
		primaryMAC := ""
		if len(item.MACAddresses) > 0 {
			primaryMAC = item.MACAddresses[0]
		}
		role, tier := inferTopoRoleAndTier(item.Asset.DeviceType, item.Asset.Vendor, item.Asset.Model, assetItemDisplayName(item))

		nodeMap[id] = &TopologyNode{
			ID:          id,
			AssetID:     id,
			Label:       assetItemDisplayName(item),
			IP:          primaryIP,
			MAC:         primaryMAC,
			Vendor:      item.Asset.Vendor,
			Model:       item.Asset.Model,
			OSName:      item.Asset.OSName,
			DeviceType:  item.Asset.DeviceType,
			Role:        role,
			Online:      !item.Asset.LastSeen.Before(onlineCutoff),
			Provisional: item.Asset.Provisional,
			Tier:        tier,
		}
	}

	var topoObs []sqlite.Observation
	if s.store != nil {
		topoObs, err = s.store.ListTopologyObservations(ctx, siteID, 4000)
		if err != nil {
			return graph, err
		}
	}

	// Pass 1: parse payloads & build switch interface name tables.
	type parsedObs struct {
		raw sqlite.Observation
		obs observations.Observation
	}
	parsed := make([]parsedObs, 0, len(topoObs))
	switchIfNames := make(map[string]map[int]string) // switchKey -> ifIndex -> name

	resolveSwitchNode := func(obs observations.Observation) (nodeID string, displayName string, switchIP string) {
		if obs.Target != nil {
			switchIP = strings.TrimSpace(obs.Target.IP)
		}
		if switchIP != "" {
			if id, ok := byIP[switchIP]; ok {
				return id, nodeMap[id].Label, switchIP
			}
		}
		if obs.Identifiers != nil {
			for _, hn := range obs.Identifiers.Hostnames {
				key := strings.ToLower(strings.TrimSpace(hn))
				if id, ok := byHost[key]; ok {
					return id, nodeMap[id].Label, switchIP
				}
			}
		}
		if switchIP != "" {
			id := "ext:ip:" + switchIP
			if _, exists := nodeMap[id]; !exists {
				label := switchIP
				if obs.Identifiers != nil && len(obs.Identifiers.Hostnames) > 0 && obs.Identifiers.Hostnames[0] != "" {
					label = obs.Identifiers.Hostnames[0]
				}
				nodeMap[id] = &TopologyNode{
					ID:    id,
					Label: label,
					IP:    switchIP,
					Role:  "switch",
					Tier:  0,
				}
			}
			return id, nodeMap[id].Label, switchIP
		}
		return "", "", ""
	}

	for _, raw := range topoObs {
		var obs observations.Observation
		if err := json.Unmarshal(raw.Payload, &obs); err != nil {
			continue
		}
		parsed = append(parsed, parsedObs{raw: raw, obs: obs})

		if obs.Type == "snmp.interface" {
			swID, _, _ := resolveSwitchNode(obs)
			if swID == "" {
				continue
			}
			ifIdx := 0
			if obs.Addresses != nil && obs.Addresses.InterfaceIndex > 0 {
				ifIdx = obs.Addresses.InterfaceIndex
			}
			ifName := factString(obs.Facts, "name")
			if ifName == "" {
				ifName = factString(obs.Facts, "description")
			}
			if ifIdx > 0 && ifName != "" {
				if switchIfNames[swID] == nil {
					switchIfNames[swID] = make(map[int]string)
				}
				if _, exists := switchIfNames[swID][ifIdx]; !exists {
					switchIfNames[swID][ifIdx] = ifName
				}
			}
		}
	}

	edgeSeen := make(map[string]struct{})
	addEdge := func(e TopologyEdge) bool {
		if e.Source == "" || e.Target == "" || e.Source == e.Target {
			return false
		}
		a, b := e.Source, e.Target
		if a > b {
			a, b = b, a
		}
		key := fmt.Sprintf("%s|%s|%s|%s", a, b, e.Kind, e.SourcePort)
		if _, exists := edgeSeen[key]; exists {
			return false
		}
		edgeSeen[key] = struct{}{}
		if e.ID == "" {
			e.ID = fmt.Sprintf("e-%d", len(graph.Edges)+1)
		}
		graph.Edges = append(graph.Edges, e)
		return true
	}

	hasL2Edge := make(map[string]bool)
	hasAnyEdge := make(map[string]bool)
	uplinkPorts := make(map[string]bool) // switchID|portKey -> true

	portKey := func(ifIdx, bridgePort int, portName string) string {
		if portName != "" {
			return strings.ToLower(portName)
		}
		if ifIdx > 0 {
			return fmt.Sprintf("if:%d", ifIdx)
		}
		return fmt.Sprintf("bp:%d", bridgePort)
	}

	// Pass 2: LLDP / CDP neighbor uplinks.
	for _, p := range parsed {
		obs := p.obs
		if obs.Type != "snmp.lldp_neighbor" && obs.Type != "snmp.cdp_neighbor" {
			continue
		}
		swID, swName, swIP := resolveSwitchNode(obs)
		if swID == "" {
			continue
		}
		if n := nodeMap[swID]; n != nil && n.Role == "endpoint" {
			n.Role = "switch"
			n.Tier = 0
		}

		proto := "lldp"
		if obs.Type == "snmp.cdp_neighbor" {
			proto = "cdp"
		}

		localIfIdx := factInt(obs.Facts, "local_interface_index")
		localPort := factString(obs.Facts, "local_port")
		if localPort == "" && localIfIdx > 0 {
			localPort = switchIfNames[swID][localIfIdx]
		}
		if localPort == "" && localIfIdx > 0 {
			localPort = fmt.Sprintf("ifIndex %d", localIfIdx)
		}
		uplinkPorts[swID+"|"+portKey(localIfIdx, 0, localPort)] = true

		remoteIP := factString(obs.Facts, "remote_ip")
		remoteName := factString(obs.Facts, "remote_sys_name")
		remoteChassis := factString(obs.Facts, "remote_chassis_id")
		remotePort := factString(obs.Facts, "remote_port_id")
		if remotePort == "" {
			remotePort = factString(obs.Facts, "remote_port_desc")
		}

		targetID := ""
		if remoteIP != "" {
			targetID = byIP[remoteIP]
		}
		if targetID == "" && remoteChassis != "" {
			targetID = byMAC[normalizeTopoMAC(remoteChassis)]
		}
		if targetID == "" && remoteName != "" {
			key := strings.ToLower(remoteName)
			targetID = byHost[key]
			if targetID == "" {
				if short, _, ok := strings.Cut(key, "."); ok {
					targetID = byHost[short]
				}
			}
		}

		if targetID == "" {
			synthLabel := remoteName
			if synthLabel == "" {
				synthLabel = remoteIP
			}
			if synthLabel == "" {
				synthLabel = remoteChassis
			}
			targetID = "ext:nbr:" + strings.ToLower(synthLabel)
			if _, exists := nodeMap[targetID]; !exists {
				nodeMap[targetID] = &TopologyNode{
					ID:    targetID,
					Label: synthLabel,
					IP:    remoteIP,
					Model: factString(obs.Facts, "remote_platform"),
					Role:  "switch",
					Tier:  1,
				}
			}
		}

		if targetID == swID {
			continue
		}

		obsAt := p.raw.ObservedAt.UTC()
		if addEdge(TopologyEdge{
			Source:     swID,
			Target:     targetID,
			Protocol:   proto,
			Kind:       "uplink",
			SourcePort: localPort,
			TargetPort: remotePort,
			ObservedAt: &obsAt,
		}) {
			if proto == "lldp" {
				graph.Stats.LLDPCount++
			} else {
				graph.Stats.CDPCount++
			}
			hasL2Edge[swID] = true
			hasL2Edge[targetID] = true
			hasAnyEdge[swID] = true
			hasAnyEdge[targetID] = true
			if n := nodeMap[swID]; n != nil {
				n.PortCount++
			}

			targetNode := nodeMap[targetID]
			graph.SwitchPorts = append(graph.SwitchPorts, SwitchPortBinding{
				SwitchAssetID:  nodeAssetID(nodeMap[swID]),
				SwitchName:     swName,
				SwitchIP:       swIP,
				PortName:       localPort,
				InterfaceIndex: localIfIdx,
				DeviceAssetID:  nodeAssetID(targetNode),
				DeviceName:     targetNode.Label,
				DeviceIP:       targetNode.IP,
				DeviceMAC:      targetNode.MAC,
				DeviceVendor:   targetNode.Vendor,
				Protocol:       proto,
				ObservedAt:     obsAt,
			})
		}
	}

	// Pass 3: FDB entries — count distinct MACs per (switch, port) to identify trunk/uplink ports.
	type fdbCandidate struct {
		swID       string
		swName     string
		swIP       string
		targetID   string
		mac        string
		ifIdx      int
		bridgePort int
		portName   string
		vlan       int
		observedAt time.Time
		pKey       string
		isUplink   bool
	}
	portMACSets := make(map[string]map[string]struct{})
	fdbCandidates := make([]fdbCandidate, 0)

	for _, p := range parsed {
		if p.obs.Type != "snmp.fdb_entry" {
			continue
		}
		swID, swName, swIP := resolveSwitchNode(p.obs)
		if swID == "" {
			continue
		}
		mac := normalizeTopoMAC(factString(p.obs.Facts, "observed_mac"))
		if mac == "" {
			continue
		}
		ifIdx := factInt(p.obs.Facts, "interface_index")
		bridgePort := factInt(p.obs.Facts, "bridge_port")
		vlan := factInt(p.obs.Facts, "vlan_id")
		portName := ""
		if ifIdx > 0 {
			portName = switchIfNames[swID][ifIdx]
		}
		if portName == "" && bridgePort > 0 {
			portName = fmt.Sprintf("Port %d", bridgePort)
		} else if portName == "" && ifIdx > 0 {
			portName = fmt.Sprintf("ifIndex %d", ifIdx)
		}
		pk := swID + "|" + portKey(ifIdx, bridgePort, portName)
		if portMACSets[pk] == nil {
			portMACSets[pk] = make(map[string]struct{})
		}
		portMACSets[pk][mac] = struct{}{}

		targetID := byMAC[mac]
		if targetID == "" || targetID == swID {
			continue
		}

		fdbCandidates = append(fdbCandidates, fdbCandidate{
			swID:       swID,
			swName:     swName,
			swIP:       swIP,
			targetID:   targetID,
			mac:        mac,
			ifIdx:      ifIdx,
			bridgePort: bridgePort,
			portName:   portName,
			vlan:       vlan,
			observedAt: p.raw.ObservedAt.UTC(),
			pKey:       pk,
			isUplink:   uplinkPorts[pk],
		})
	}

	// Choose the best (most direct) switch port for each endpoint MAC:
	// prefer non-uplink ports and ports with the fewest learned MACs.
	bestFDB := make(map[string]fdbCandidate) // targetID -> best candidate
	for _, cand := range fdbCandidates {
		candCount := len(portMACSets[cand.pKey])
		existing, exists := bestFDB[cand.targetID]
		if !exists {
			bestFDB[cand.targetID] = cand
			continue
		}
		existingCount := len(portMACSets[existing.pKey])
		candIsTrunk := cand.isUplink || candCount > 5
		existingIsTrunk := existing.isUplink || existingCount > 5
		if existingIsTrunk && !candIsTrunk {
			bestFDB[cand.targetID] = cand
		} else if existingIsTrunk == candIsTrunk && candCount < existingCount {
			bestFDB[cand.targetID] = cand
		}
	}

	for _, cand := range bestFDB {
		if n := nodeMap[cand.swID]; n != nil && n.Role == "endpoint" {
			n.Role = "switch"
			n.Tier = 0
		}
		obsAt := cand.observedAt
		if addEdge(TopologyEdge{
			Source:     cand.swID,
			Target:     cand.targetID,
			Protocol:   "fdb",
			Kind:       "access",
			SourcePort: cand.portName,
			VLAN:       cand.vlan,
			ObservedAt: &obsAt,
		}) {
			graph.Stats.FDBCount++
			hasL2Edge[cand.targetID] = true
			hasAnyEdge[cand.swID] = true
			hasAnyEdge[cand.targetID] = true
			if swNode := nodeMap[cand.swID]; swNode != nil {
				swNode.PortCount++
			}
			if devNode := nodeMap[cand.targetID]; devNode != nil {
				devNode.SwitchPort = cand.portName
				devNode.SwitchName = cand.swName
				devNode.VLAN = cand.vlan
				graph.SwitchPorts = append(graph.SwitchPorts, SwitchPortBinding{
					SwitchAssetID:  nodeAssetID(nodeMap[cand.swID]),
					SwitchName:     cand.swName,
					SwitchIP:       cand.swIP,
					PortName:       cand.portName,
					InterfaceIndex: cand.ifIdx,
					VLAN:           cand.vlan,
					DeviceAssetID:  nodeAssetID(devNode),
					DeviceName:     devNode.Label,
					DeviceIP:       devNode.IP,
					DeviceMAC:      cand.mac,
					DeviceVendor:   devNode.Vendor,
					Protocol:       "fdb",
					ObservedAt:     obsAt,
				})
			}
		}
	}

	// Pass 4: ARP entries — attach L3 neighbors that don't already have an L2 link.
	for _, p := range parsed {
		if p.obs.Type != "snmp.arp_entry" {
			continue
		}
		swID, _, _ := resolveSwitchNode(p.obs)
		if swID == "" {
			continue
		}
		obsIP := factString(p.obs.Facts, "observed_ip")
		obsMAC := normalizeTopoMAC(factString(p.obs.Facts, "observed_mac"))
		targetID := byIP[obsIP]
		if targetID == "" && obsMAC != "" {
			targetID = byMAC[obsMAC]
		}
		if targetID == "" || targetID == swID || hasL2Edge[targetID] {
			continue
		}
		obsAt := p.raw.ObservedAt.UTC()
		if addEdge(TopologyEdge{
			Source:     swID,
			Target:     targetID,
			Protocol:   "arp",
			Kind:       "l3_neighbor",
			ObservedAt: &obsAt,
		}) {
			graph.Stats.ARPCount++
			hasAnyEdge[swID] = true
			hasAnyEdge[targetID] = true
		}
	}

	// Pass 5: Subnet grouping fallback for devices without SNMP L2/L3 edges.
	if includeSubnetFallback {
		subnetHubs := make(map[string]string) // cidr -> hub node ID
		for _, item := range assets {
			id := item.Asset.ID
			if hasAnyEdge[id] {
				continue
			}
			primaryIP := ""
			for _, ip := range item.IPAddresses {
				if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && addr.Unmap().Is4() {
					primaryIP = addr.Unmap().String()
					break
				}
			}
			if primaryIP == "" {
				continue
			}
			addr, _ := netip.ParseAddr(primaryIP)
			prefix24 := netip.PrefixFrom(addr, 24).Masked()
			cidr := prefix24.String()

			hubID, exists := subnetHubs[cidr]
			if !exists {
				// Prefer an existing .1 or .254 asset as the subnet gateway hub.
				b := prefix24.Addr().As4()
				gw1 := fmt.Sprintf("%d.%d.%d.1", b[0], b[1], b[2])
				gw254 := fmt.Sprintf("%d.%d.%d.254", b[0], b[1], b[2])
				if gID, ok := byIP[gw1]; ok {
					hubID = gID
				} else if gID, ok := byIP[gw254]; ok {
					hubID = gID
				} else {
					hubID = "subnet:" + cidr
					nodeMap[hubID] = &TopologyNode{
						ID:    hubID,
						Label: cidr,
						IP:    cidr,
						Role:  "subnet",
						Tier:  0,
					}
				}
				subnetHubs[cidr] = hubID
			}

			if hubID != id {
				addEdge(TopologyEdge{
					Source:   hubID,
					Target:   id,
					Protocol: "subnet",
					Kind:     "subnet",
				})
				hasAnyEdge[hubID] = true
				hasAnyEdge[id] = true
			}
		}
	}

	nodes := make([]TopologyNode, 0, len(nodeMap))
	switchCount := 0
	for _, n := range nodeMap {
		if n.Role == "switch" || n.Role == "router" || n.DeviceType == "network" {
			switchCount++
		}
		nodes = append(nodes, *n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Tier != nodes[j].Tier {
			return nodes[i].Tier < nodes[j].Tier
		}
		return strings.ToLower(nodes[i].Label) < strings.ToLower(nodes[j].Label)
	})

	sort.Slice(graph.SwitchPorts, func(i, j int) bool {
		if graph.SwitchPorts[i].SwitchName != graph.SwitchPorts[j].SwitchName {
			return graph.SwitchPorts[i].SwitchName < graph.SwitchPorts[j].SwitchName
		}
		if graph.SwitchPorts[i].PortName != graph.SwitchPorts[j].PortName {
			return graph.SwitchPorts[i].PortName < graph.SwitchPorts[j].PortName
		}
		return graph.SwitchPorts[i].DeviceName < graph.SwitchPorts[j].DeviceName
	})

	graph.Nodes = nodes
	graph.Stats.NodeCount = len(nodes)
	graph.Stats.EdgeCount = len(graph.Edges)
	graph.Stats.SwitchCount = switchCount
	graph.Stats.MappedPortCount = len(graph.SwitchPorts)
	return graph, nil
}

func (s *topologyService) SwitchPortsForAsset(ctx context.Context, assetID, siteID string) []SwitchPortBinding {
	graph, err := s.Build(ctx, siteID, false)
	if err != nil {
		return nil
	}
	out := make([]SwitchPortBinding, 0)
	for _, b := range graph.SwitchPorts {
		if b.DeviceAssetID == assetID || b.SwitchAssetID == assetID {
			out = append(out, b)
		}
	}
	return out
}

func topologyAPIHandler(svc *topologyService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if svc == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "topology service unavailable")
			return
		}

		siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
		includeFallback := r.URL.Query().Get("fallback") != "0"
		graph, err := svc.Build(r.Context(), siteID, includeFallback)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("build topology: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, graph)
	}
}

func inferTopoRoleAndTier(deviceType, vendor, model, label string) (string, int) {
	dt := strings.ToLower(strings.TrimSpace(deviceType))
	combined := strings.ToLower(vendor + " " + model + " " + label)
	switch dt {
	case "network":
		if strings.Contains(combined, "router") || strings.Contains(combined, "gateway") || strings.Contains(combined, "firewall") || strings.Contains(combined, "isr") || strings.Contains(combined, "udm") {
			return "router", 0
		}
		return "switch", 0
	case "server":
		return "server", 2
	case "workstation":
		return "workstation", 2
	case "printer":
		return "printer", 2
	case "storage":
		return "storage", 2
	case "camera":
		return "camera", 2
	case "vm":
		return "server", 2
	default:
		if strings.Contains(combined, "switch") || strings.Contains(combined, "catalyst") {
			return "switch", 0
		}
		if strings.Contains(combined, "router") || strings.Contains(combined, "firewall") {
			return "router", 0
		}
		return "endpoint", 2
	}
}

func nodeAssetID(n *TopologyNode) string {
	if n == nil {
		return ""
	}
	return n.AssetID
}

func normalizeTopoMAC(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "00:00:00:00:00:00" {
		return ""
	}
	return strings.ReplaceAll(value, "-", ":")
}

func factString(facts map[string]any, key string) string {
	if facts == nil {
		return ""
	}
	v, ok := facts[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func factInt(facts map[string]any, key string) int {
	if facts == nil {
		return 0
	}
	v, ok := facts[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		parsed, _ := n.Int64()
		return int(parsed)
	default:
		return 0
	}
}
