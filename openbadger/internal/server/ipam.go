package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
	"github.com/mbaybarsk/openbadger/internal/targets"
)

type IPAMCell struct {
	IP               string     `json:"ip"`
	HostOctet        int        `json:"host_octet"`
	Status           string     `json:"status"`
	Reason           string     `json:"reason,omitempty"`
	AssetID          string     `json:"asset_id,omitempty"`
	DisplayName      string     `json:"display_name,omitempty"`
	Vendor           string     `json:"vendor,omitempty"`
	Model            string     `json:"model,omitempty"`
	OSName           string     `json:"os_name,omitempty"`
	DeviceType       string     `json:"device_type,omitempty"`
	MAC              string     `json:"mac,omitempty"`
	LifecycleStatus  string     `json:"lifecycle_status,omitempty"`
	LastSeen         *time.Time `json:"last_seen,omitempty"`
	LastSeenRelative string     `json:"last_seen_relative,omitempty"`
}

type IPAMBlock struct {
	CIDR          string     `json:"cidr"`
	Label         string     `json:"label"`
	ActiveCount   int        `json:"active_count"`
	OfflineCount  int        `json:"offline_count"`
	ReservedCount int        `json:"reserved_count"`
	FreeCount     int        `json:"free_count"`
	Cells         []IPAMCell `json:"cells"`
}

type IPAMResponse struct {
	CIDR             string      `json:"cidr"`
	RangeName        string      `json:"range_name,omitempty"`
	SiteID           string      `json:"site_id,omitempty"`
	Exclusions       []string    `json:"exclusions,omitempty"`
	OnlineHours      int         `json:"online_hours"`
	TotalAddresses   int         `json:"total_addresses"`
	UsableAddresses  int         `json:"usable_addresses"`
	ActiveCount      int         `json:"active_count"`
	OfflineCount     int         `json:"offline_count"`
	ReservedCount    int         `json:"reserved_count"`
	FreeCount        int         `json:"free_count"`
	UtilizationPct   int         `json:"utilization_pct"`
	SelectedBlock    int         `json:"selected_block"`
	Blocks           []IPAMBlock `json:"blocks"`
	GeneratedAt      time.Time   `json:"generated_at"`
}

type ipamQuery struct {
	RangeID       string
	CIDR          string
	SiteID        string
	Exclusions    []string
	OnlineHours   int
	SelectedBlock int
}

func buildIPAMView(ctx context.Context, assetSvc *assetService, rangeSvc *targetRangeService, query ipamQuery, now time.Time) (IPAMResponse, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if query.OnlineHours <= 0 {
		query.OnlineHours = 24
	}
	if query.OnlineHours > 24*365 {
		query.OnlineHours = 24 * 365
	}

	var savedRanges []targets.Record
	if rangeSvc != nil {
		if items, err := rangeSvc.List(ctx, 200); err == nil {
			savedRanges = items
		}
	}

	selectedCIDR := strings.TrimSpace(query.CIDR)
	rangeName := ""
	siteID := strings.TrimSpace(query.SiteID)
	exclusions := append([]string(nil), query.Exclusions...)

	if query.RangeID != "" {
		for _, tr := range savedRanges {
			if tr.ID == query.RangeID {
				selectedCIDR = tr.CIDR
				rangeName = tr.Name
				if siteID == "" {
					siteID = tr.SiteID
				}
				if len(exclusions) == 0 {
					exclusions = append([]string(nil), tr.Exclusions...)
				}
				break
			}
		}
	}

	var assets []sqlite.AssetListItem
	if assetSvc != nil {
		var err error
		assets, err = assetSvc.ListWithOptions(ctx, sqlite.ListAssetsParams{
			SiteID:          siteID,
			IncludeArchived: false,
			Limit:           5000,
		})
		if err != nil {
			return IPAMResponse{}, err
		}
	}

	if selectedCIDR == "" {
		if len(savedRanges) > 0 {
			selectedCIDR = savedRanges[0].CIDR
			rangeName = savedRanges[0].Name
			exclusions = append([]string(nil), savedRanges[0].Exclusions...)
			if siteID == "" {
				siteID = savedRanges[0].SiteID
			}
		} else if detected := targets.DetectLocalSubnets(); len(detected) > 0 {
			selectedCIDR = detected[0].CIDR
			rangeName = "Detected " + detected[0].InterfaceName
		} else if guessed := inferFirstIPv4Slash24(assets); guessed != "" {
			selectedCIDR = guessed
		} else {
			selectedCIDR = "192.168.1.0/24"
		}
	}

	prefix, err := normalizeIPAMPrefix(selectedCIDR)
	if err != nil {
		return IPAMResponse{}, err
	}

	matcher, err := targets.ParseExclusionMatcher(exclusions)
	if err != nil {
		return IPAMResponse{}, fmt.Errorf("invalid exclusions: %w", err)
	}

	// Index active assets by IPv4 address, preferring the most recently seen asset.
	byIP := make(map[string]sqlite.AssetListItem, len(assets))
	for _, item := range assets {
		for _, ip := range item.IPAddresses {
			addr, parseErr := netip.ParseAddr(strings.TrimSpace(ip))
			if parseErr != nil || !addr.Unmap().Is4() {
				continue
			}
			key := addr.Unmap().String()
			existing, exists := byIP[key]
			if !exists || item.Asset.LastSeen.After(existing.Asset.LastSeen) {
				byIP[key] = item
			}
		}
	}

	onlineCutoff := now.UTC().Add(-time.Duration(query.OnlineHours) * time.Hour)
	baseBytes := prefix.Addr().As4()
	baseUint := binary.BigEndian.Uint32(baseBytes[:])
	hostBits := 32 - prefix.Bits()
	totalCount := 1 << hostBits
	lastUint := baseUint + uint32(totalCount-1)

	usableCount := totalCount
	if prefix.Bits() <= 30 {
		usableCount -= 2
	}
	if usableCount < 0 {
		usableCount = 0
	}

	blockSize := 256
	if totalCount < blockSize {
		blockSize = totalCount
	}
	blockCount := totalCount / blockSize
	if blockCount < 1 {
		blockCount = 1
	}

	selectedBlock := query.SelectedBlock
	if selectedBlock < 0 || selectedBlock >= blockCount {
		selectedBlock = 0
	}

	resp := IPAMResponse{
		CIDR:            prefix.String(),
		RangeName:       rangeName,
		SiteID:          siteID,
		Exclusions:      exclusions,
		OnlineHours:     query.OnlineHours,
		TotalAddresses:  totalCount,
		UsableAddresses: usableCount,
		SelectedBlock:   selectedBlock,
		Blocks:          make([]IPAMBlock, 0, blockCount),
		GeneratedAt:     now.UTC(),
	}

	excludedUsable := 0
	for bi := 0; bi < blockCount; bi++ {
		blockStart := baseUint + uint32(bi*blockSize)
		var startBytes [4]byte
		binary.BigEndian.PutUint32(startBytes[:], blockStart)
		blockBits := 24
		if prefix.Bits() > 24 {
			blockBits = prefix.Bits()
		}
		blockCIDR := netip.PrefixFrom(netip.AddrFrom4(startBytes), blockBits).String()
		block := IPAMBlock{
			CIDR:  blockCIDR,
			Label: fmt.Sprintf("%d.%d.%d.x", startBytes[0], startBytes[1], startBytes[2]),
		}
		if bi == selectedBlock {
			block.Cells = make([]IPAMCell, 0, blockSize)
		}

		for offset := 0; offset < blockSize; offset++ {
			curUint := blockStart + uint32(offset)
			var curBytes [4]byte
			binary.BigEndian.PutUint32(curBytes[:], curUint)
			addr := netip.AddrFrom4(curBytes)
			ipStr := addr.String()

			cell := IPAMCell{
				IP:        ipStr,
				HostOctet: int(curBytes[3]),
			}

			isNetOrBcast := prefix.Bits() <= 30 && (curUint == baseUint || curUint == lastUint)
			if isNetOrBcast {
				cell.Status = "reserved"
				if curUint == baseUint {
					cell.Reason = "network"
				} else {
					cell.Reason = "broadcast"
				}
				block.ReservedCount++
				resp.ReservedCount++
			} else if matcher.Contains(addr) {
				cell.Status = "reserved"
				cell.Reason = "excluded"
				excludedUsable++
				block.ReservedCount++
				resp.ReservedCount++
			} else if item, ok := byIP[ipStr]; ok {
				lastSeen := item.Asset.LastSeen.UTC()
				cell.AssetID = item.Asset.ID
				cell.DisplayName = assetItemDisplayName(item)
				cell.Vendor = item.Asset.Vendor
				cell.Model = item.Asset.Model
				cell.OSName = item.Asset.OSName
				cell.DeviceType = item.Asset.DeviceType
				cell.LifecycleStatus = item.Asset.LifecycleStatus
				cell.LastSeen = &lastSeen
				cell.LastSeenRelative = formatRelativeTime(lastSeen)
				if len(item.MACAddresses) > 0 {
					cell.MAC = item.MACAddresses[0]
				}
				if !lastSeen.Before(onlineCutoff) {
					cell.Status = "active"
					block.ActiveCount++
					resp.ActiveCount++
				} else {
					cell.Status = "offline"
					block.OfflineCount++
					resp.OfflineCount++
				}
			} else {
				cell.Status = "free"
				block.FreeCount++
				resp.FreeCount++
			}

			if bi == selectedBlock {
				block.Cells = append(block.Cells, cell)
			}
		}

		resp.Blocks = append(resp.Blocks, block)
	}

	denom := resp.UsableAddresses - excludedUsable
	if denom <= 0 {
		denom = 1
	}
	resp.UtilizationPct = int(math.Round(float64(resp.ActiveCount+resp.OfflineCount) * 100.0 / float64(denom)))
	if resp.UtilizationPct > 100 {
		resp.UtilizationPct = 100
	}

	return resp, nil
}

func normalizeIPAMPrefix(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("cidr is required")
	}
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Unmap().Is4() {
			return netip.Prefix{}, fmt.Errorf("cidr %q is invalid (IPv4 subnet /20 to /32 required)", raw)
		}
		return netip.PrefixFrom(addr.Unmap(), 24).Masked(), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse cidr %q: %w", raw, err)
	}
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("only IPv4 subnets are currently supported in the IPAM grid")
	}
	if prefix.Bits() < 20 {
		return netip.Prefix{}, fmt.Errorf("subnet %s is too large for the grid view; please select a /20 or smaller subnet", prefix.String())
	}
	return prefix, nil
}

func inferFirstIPv4Slash24(assets []sqlite.AssetListItem) string {
	for _, item := range assets {
		for _, ip := range item.IPAddresses {
			addr, err := netip.ParseAddr(strings.TrimSpace(ip))
			if err != nil || !addr.Unmap().Is4() {
				continue
			}
			a := addr.Unmap()
			if a.IsLoopback() || a.IsLinkLocalUnicast() {
				continue
			}
			return netip.PrefixFrom(a, 24).Masked().String()
		}
	}
	return ""
}

func parseIPAMQuery(r *http.Request) ipamQuery {
	q := r.URL.Query()
	hours, _ := strconv.Atoi(strings.TrimSpace(q.Get("online_hours")))
	if hours <= 0 {
		hours = 24
	}
	blockIdx, _ := strconv.Atoi(strings.TrimSpace(q.Get("block")))
	var exclusions []string
	if rawExcl := strings.TrimSpace(q.Get("exclusions")); rawExcl != "" {
		exclusions = parseCommaOrLineList(rawExcl)
	}
	return ipamQuery{
		RangeID:       strings.TrimSpace(q.Get("range_id")),
		CIDR:          strings.TrimSpace(q.Get("cidr")),
		SiteID:        strings.TrimSpace(q.Get("site_id")),
		Exclusions:    exclusions,
		OnlineHours:   hours,
		SelectedBlock: blockIdx,
	}
}

func ipamAPIHandler(assetSvc *assetService, rangeSvc *targetRangeService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if assetSvc == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		resp, err := buildIPAMView(r.Context(), assetSvc, rangeSvc, parseIPAMQuery(r), time.Now().UTC())
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}
