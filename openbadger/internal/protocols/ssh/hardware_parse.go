package ssh

import (
	"math"
	"strconv"
	"strings"
	"time"
)

func parseKeyValueLines(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func cleanDMIPlaceholder(value string) string {
	v := strings.TrimSpace(value)
	lower := strings.ToLower(v)
	switch lower {
	case "", "none", "not specified", "to be filled by o.e.m.", "default string", "system serial number", "00000000-0000-0000-0000-000000000000":
		return ""
	}
	return v
}

func normalizeBIOSDate(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	for _, layout := range []string{"01/02/2006", "2006-01-02", "01/02/06"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return v
}

func parseCPUInfo(raw string) (model string, sockets int, cores int, threads int) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var coresPerSocket int
	procCount := 0
	physIDs := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		keyLower := strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch keyLower {
		case "model name":
			if model == "" {
				model = val
			}
		case "socket(s)":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				sockets = n
			}
		case "core(s) per socket":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				coresPerSocket = n
			}
		case "cpu(s)":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				threads = n
			}
		case "processor":
			procCount++
		case "physical id":
			physIDs[val] = true
		case "cpu cores":
			if n, err := strconv.Atoi(val); err == nil && n > 0 && coresPerSocket == 0 {
				coresPerSocket = n
			}
		}
	}
	if sockets == 0 && len(physIDs) > 0 {
		sockets = len(physIDs)
	}
	if threads == 0 && procCount > 0 {
		threads = procCount
	}
	if coresPerSocket > 0 {
		if sockets > 0 {
			cores = coresPerSocket * sockets
		} else {
			cores = coresPerSocket
		}
	}
	if sockets == 0 && (cores > 0 || threads > 0) {
		sockets = 1
	}
	if cores == 0 && threads > 0 {
		cores = threads
	}
	return model, sockets, cores, threads
}

func parseMemTotalGB(raw string) float64 {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(line), "memtotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || kb <= 0 {
			continue
		}
		gb := kb / (1024 * 1024)
		return math.Round(gb*10) / 10
	}
	return 0
}

func parsePhysicalDisks(raw string) []PhysicalDisk {
	var disks []PhysicalDisk
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// lsblk -bdn -o NAME,SIZE,ROTA,TRAN,TYPE,MODEL
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		sizeBytes, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || sizeBytes <= 0 {
			continue
		}
		rota := fields[2]
		tran := ""
		typ := ""
		model := ""

		// TRAN may be empty for some virtual devices; check where "disk" token is.
		if fields[3] == "disk" {
			typ = fields[3]
			if len(fields) > 4 {
				model = strings.Join(fields[4:], " ")
			}
		} else {
			tran = fields[3]
			typ = fields[4]
			if len(fields) > 5 {
				model = strings.Join(fields[5:], " ")
			}
		}

		if typ != "disk" {
			continue
		}
		sizeGB := math.Round((sizeBytes/(1024*1024*1024))*10) / 10
		if sizeGB < 1 {
			continue
		}

		media := "Unknown"
		tranLower := strings.ToLower(tran)
		if tranLower == "nvme" || strings.HasPrefix(strings.ToLower(fields[0]), "nvme") {
			media = "NVMe"
		} else if rota == "0" {
			media = "SSD"
		} else if rota == "1" {
			media = "HDD"
		}

		disks = append(disks, PhysicalDisk{
			Model:        strings.TrimSpace(model),
			SizeGB:       sizeGB,
			MediaType:    media,
			HealthStatus: "Unknown",
			BusType:      strings.ToUpper(tran),
		})
	}
	return disks
}

func parseDiskVolumes(raw string) []DiskVolume {
	var volumes []DiskVolume
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		mount := strings.TrimSpace(parts[0])
		fsType := strings.TrimSpace(parts[1])
		if mount == "" || seen[mount] || fsType == "squashfs" || fsType == "tmpfs" || fsType == "devtmpfs" {
			continue
		}
		totalBytes, err1 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		freeBytes, err2 := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
		if err1 != nil || err2 != nil || totalBytes <= 0 {
			continue
		}
		totalGB := math.Round((totalBytes/(1024*1024*1024))*10) / 10
		freeGB := math.Round((freeBytes/(1024*1024*1024))*10) / 10
		usedPctStr := strings.TrimSuffix(strings.TrimSpace(parts[4]), "%")
		usedPct, err := strconv.ParseFloat(usedPctStr, 64)
		if err != nil {
			usedPct = math.Round(((totalBytes-freeBytes)/totalBytes*100)*10) / 10
		}
		seen[mount] = true
		volumes = append(volumes, DiskVolume{
			MountPoint: mount,
			Filesystem: fsType,
			TotalGB:    totalGB,
			FreeGB:     freeGB,
			UsedPct:    usedPct,
		})
	}
	return volumes
}

func parseLastBootAt(raw string, now time.Time) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "UPTIME_SEC=") {
		secStr := strings.TrimPrefix(v, "UPTIME_SEC=")
		if sec, err := strconv.ParseFloat(strings.TrimSpace(secStr), 64); err == nil && sec > 0 {
			return now.UTC().Add(-time.Duration(sec) * time.Second).Truncate(time.Second).Format(time.RFC3339)
		}
		return ""
	}
	if t, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return ""
}

func parseNetworkAdapters(raw string) []NetworkAdapter {
	var adapters []NetworkAdapter
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 6 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		mac := strings.ToLower(strings.TrimSpace(parts[1]))
		if mac == "00:00:00:00:00:00" {
			mac = ""
		}
		speed, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		if speed < 0 {
			speed = 0
		}
		isPhys := strings.TrimSpace(parts[3]) == "1"
		isWifi := strings.TrimSpace(parts[4]) == "1"
		status := strings.TrimSpace(parts[5])

		aType := "ethernet"
		if !isPhys {
			aType = "virtual"
		} else if isWifi {
			aType = "wifi"
		}

		adapters = append(adapters, NetworkAdapter{
			Name:       name,
			MAC:        mac,
			Type:       aType,
			IsPhysical: isPhys,
			SpeedMbps:  speed,
			Status:     status,
		})
	}
	return adapters
}

func parseGPUs(raw string) []string {
	var gpus []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		v := strings.TrimSpace(line)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		gpus = append(gpus, v)
	}
	return gpus
}

func parseBattery(raw string) *BatteryInfo {
	kv := parseKeyValueLines(raw)
	if kv["present"] != "1" {
		return nil
	}
	healthPct := 0
	design, err1 := strconv.ParseFloat(kv["design"], 64)
	full, err2 := strconv.ParseFloat(kv["full"], 64)
	if err1 == nil && err2 == nil && design > 0 && full > 0 {
		pct := int(math.Round((full / design) * 100))
		if pct > 100 {
			pct = 100
		}
		if pct > 0 {
			healthPct = pct
		}
	}
	return &BatteryInfo{Present: true, HealthPct: healthPct}
}
