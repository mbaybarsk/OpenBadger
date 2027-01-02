package oui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidMAC = errors.New("invalid MAC address")
	ErrNotFound   = errors.New("MAC vendor not found")
)

type OnlineResult struct {
	MAC      string `json:"mac"`
	Vendor   string `json:"vendor"`
	Provider string `json:"provider"`
}

var onlineCache sync.Map // map[string]OnlineResult

// LookupOnline queries public MAC vendor lookup providers (macvendors.com with
// maclookup.app fallback) for a validated 6-byte MAC address, caching positive
// results in memory to stay friendly to public rate limits.
func LookupOnline(ctx context.Context, rawMAC string) (OnlineResult, error) {
	parsed, err := net.ParseMAC(strings.TrimSpace(rawMAC))
	if err != nil || len(parsed) != 6 {
		return OnlineResult{}, ErrInvalidMAC
	}
	canonical := strings.ToLower(parsed.String())

	if cached, ok := onlineCache.Load(canonical); ok {
		return cached.(OnlineResult), nil
	}

	client := &http.Client{Timeout: 4 * time.Second}

	// Provider 1: api.macvendors.com (plain-text vendor name).
	if vendor, err := queryMacVendorsCom(ctx, client, canonical); err == nil && vendor != "" {
		res := OnlineResult{MAC: canonical, Vendor: vendor, Provider: "macvendors.com"}
		onlineCache.Store(canonical, res)
		return res, nil
	}

	// Provider 2: api.maclookup.app (JSON response).
	if vendor, err := queryMacLookupApp(ctx, client, canonical); err == nil && vendor != "" {
		res := OnlineResult{MAC: canonical, Vendor: vendor, Provider: "maclookup.app"}
		onlineCache.Store(canonical, res)
		return res, nil
	}

	// Offline fallback if public providers are unreachable or don't have the OUI.
	if local := Lookup(canonical); local != "" {
		return OnlineResult{MAC: canonical, Vendor: local, Provider: "local-oui"}, nil
	}

	return OnlineResult{MAC: canonical}, ErrNotFound
}

func queryMacVendorsCom(ctx context.Context, client *http.Client, mac string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.macvendors.com/"+url.PathEscape(mac), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "OpenBadger/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("macvendors.com status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", err
	}
	vendor := strings.TrimSpace(string(body))
	if vendor == "" || strings.HasPrefix(vendor, "{") {
		return "", ErrNotFound
	}
	return vendor, nil
}

func queryMacLookupApp(ctx context.Context, client *http.Client, mac string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.maclookup.app/v2/macs/"+url.PathEscape(mac), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "OpenBadger/0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("maclookup.app status %d", resp.StatusCode)
	}

	var payload struct {
		Success bool   `json:"success"`
		Found   bool   `json:"found"`
		Company string `json:"company"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return "", err
	}
	vendor := strings.TrimSpace(payload.Company)
	if !payload.Found || vendor == "" {
		return "", ErrNotFound
	}
	return vendor, nil
}
