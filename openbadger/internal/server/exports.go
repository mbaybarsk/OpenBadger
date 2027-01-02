package server

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mbaybarsk/openbadger/internal/correlation"
	"github.com/mbaybarsk/openbadger/internal/storage/sqlite"
)

var ansibleSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

func ansibleInventoryHandler(service *assetService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
		assets, err := service.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
			SiteID:          siteID,
			IncludeArchived: false,
			Limit:           5000,
		})
		if err != nil {
			writeAssetError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, buildAnsibleInventory(assets))
	}
}

func buildAnsibleInventory(assets []sqlite.AssetListItem) map[string]any {
	hostvars := make(map[string]map[string]any, len(assets))
	groups := make(map[string][]string)
	usedNames := make(map[string]int, len(assets))

	addToGroup := func(groupName, hostName string) {
		groupName = sanitizeAnsibleGroup(groupName)
		if groupName == "" || hostName == "" {
			return
		}
		groups[groupName] = append(groups[groupName], hostName)
	}

	for _, item := range assets {
		a := item.Asset
		primaryIP := ""
		if len(item.IPAddresses) > 0 {
			primaryIP = item.IPAddresses[0]
		}

		baseName := ""
		if item.FQDN != "" {
			baseName = item.FQDN
		} else if len(item.Hostnames) > 0 {
			baseName = item.Hostnames[0]
		} else if primaryIP != "" {
			baseName = primaryIP
		} else {
			baseName = a.ID
		}

		hostName := strings.TrimSpace(baseName)
		usedNames[hostName]++
		if usedNames[hostName] > 1 {
			short := a.ID
			if len(short) > 6 {
				short = short[:6]
			}
			hostName = fmt.Sprintf("%s-%s", hostName, short)
		}

		vars := map[string]any{
			"openbadger_asset_id":          a.ID,
			"openbadger_site_id":           a.SiteID,
			"openbadger_device_type":       a.DeviceType,
			"openbadger_form_factor":       a.FormFactor,
			"openbadger_is_virtual":        a.IsVirtual,
			"openbadger_hypervisor":        a.Hypervisor,
			"openbadger_vendor":            a.Vendor,
			"openbadger_model":             a.Model,
			"openbadger_cpu_cores":         a.CPUCores,
			"openbadger_ram_total_gb":      a.RAMTotalGB,
			"openbadger_disk_total_gb":     a.DiskTotalGB,
			"openbadger_encryption_status": a.EncryptionStatus,
			"openbadger_tpm_version":       a.TPMVersion,
			"openbadger_os_name":           a.OSName,
			"openbadger_os_version":        a.OSVersion,
			"openbadger_lifecycle_status":  a.LifecycleStatus,
			"openbadger_criticality":       a.Criticality,
			"openbadger_owner":             a.Owner,
			"openbadger_department":        a.Department,
			"openbadger_location":          a.Location,
			"openbadger_mac_addresses":     item.MACAddresses,
			"openbadger_tags":              a.Tags,
		}
		if primaryIP != "" {
			vars["ansible_host"] = primaryIP
		}
		hostvars[hostName] = vars

		if a.SiteID != "" {
			addToGroup("site_"+a.SiteID, hostName)
		}
		if a.DeviceType != "" {
			addToGroup("type_"+a.DeviceType, hostName)
		}
		if a.OSName != "" {
			addToGroup("os_"+a.OSName, hostName)
		}
		status := a.LifecycleStatus
		if status == "" {
			status = correlation.LifecycleStatusUnreviewed
		}
		addToGroup("status_"+status, hostName)
		for _, tag := range a.Tags {
			if strings.TrimSpace(tag) != "" {
				addToGroup("tag_"+tag, hostName)
			}
		}
	}

	groupNames := make([]string, 0, len(groups))
	for name := range groups {
		groupNames = append(groupNames, name)
	}
	sort.Strings(groupNames)

	inventory := map[string]any{
		"_meta": map[string]any{
			"hostvars": hostvars,
		},
		"all": map[string]any{
			"children": groupNames,
		},
	}
	for _, name := range groupNames {
		hosts := groups[name]
		sort.Strings(hosts)
		inventory[name] = map[string]any{
			"hosts": hosts,
		}
	}

	return inventory
}

func sanitizeAnsibleGroup(raw string) string {
	slug := strings.ToLower(strings.TrimSpace(raw))
	slug = ansibleSlugRe.ReplaceAllString(slug, "_")
	slug = strings.Trim(slug, "_")
	return slug
}

func netboxCSVHandler(service *assetService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if service == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "asset service unavailable")
			return
		}

		siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
		assets, err := service.ListWithOptions(r.Context(), sqlite.ListAssetsParams{
			SiteID:          siteID,
			IncludeArchived: false,
			Limit:           5000,
		})
		if err != nil {
			writeAssetError(w, err)
			return
		}

		body, err := renderNetBoxCSV(assets)
		if err != nil {
			writeAssetError(w, err)
			return
		}

		filename := fmt.Sprintf("openbadger-netbox-%s.csv", time.Now().UTC().Format("2006-01-02"))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

func renderNetBoxCSV(assets []sqlite.AssetListItem) ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	rows := [][]string{{
		"name",
		"device_role",
		"manufacturer",
		"device_type",
		"site",
		"status",
		"serial",
		"primary_ip4",
		"mac_address",
		"platform",
		"location",
		"tags",
		"comments",
	}}

	for _, item := range assets {
		a := item.Asset
		name := assetItemDisplayName(item)

		status := "staged"
		switch strings.ToLower(strings.TrimSpace(a.LifecycleStatus)) {
		case correlation.LifecycleStatusAuthorized, correlation.LifecycleStatusManaged:
			status = "active"
		case correlation.LifecycleStatusRetired:
			status = "decommissioning"
		}

		model := strings.TrimSpace(a.Model)
		if model == "" {
			model = "Unknown"
		}

		primaryIP4 := ""
		for _, ip := range item.IPAddresses {
			if !strings.Contains(ip, ":") {
				primaryIP4 = ip + "/32"
				break
			}
		}

		mac := ""
		if len(item.MACAddresses) > 0 {
			mac = item.MACAddresses[0]
		}

		platform := strings.TrimSpace(a.OSName + " " + a.OSVersion)
		role := strings.TrimSpace(a.DeviceType)
		if role == "" {
			role = "unknown"
		}

		rows = append(rows, []string{
			name,
			role,
			a.Vendor,
			model,
			a.SiteID,
			status,
			item.SerialNumber,
			primaryIP4,
			mac,
			platform,
			a.Location,
			strings.Join(a.Tags, ","),
			a.Notes,
		})
	}

	if err := writer.WriteAll(rows); err != nil {
		return nil, fmt.Errorf("write netbox csv: %w", err)
	}
	return buf.Bytes(), nil
}
