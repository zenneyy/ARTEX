package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	defaultKEVFeedURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevFeedPathSuffix   = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	maxKEVResponseBytes = 32 << 20
)

// KevEntry is one record of the CISA Known Exploited Vulnerabilities catalog.
type KevEntry struct {
	CVEID        string
	Vendor       string
	Product      string
	DateAdded    time.Time
	Description  string
	RansomwareUse string
}

// KevCatalog is the parsed feed (also carries catalogVersion for the watermark).
type KevCatalog struct {
	Version        string
	DateReleased   time.Time
	Count          int
	Vulnerabilities []KevEntry
}

func (c *NvdClient) resolveKEVURL() string {
	if u := strings.TrimSpace(c.KEVURL); u != "" {
		return u
	}
	snap := config.Snapshot().Config.VulnIntel
	cfgNVD := strings.TrimRight(strings.TrimSpace(snap.NVDURL), "/")
	base := strings.TrimRight(strings.TrimSpace(c.Base), "/")
	// Preserve explicit httptest / custom Base overrides when c.Base differs
	// from both the default NVD host and any configured NVD mirror.
	if base != "" && base != defaultNVDURL && (cfgNVD == "" || base != cfgNVD) {
		return base + kevFeedPathSuffix
	}
	if u := strings.TrimSpace(snap.KEVURL); u != "" {
		return u
	}
	return defaultKEVFeedURL
}

// FetchKEV downloads and parses the KEV JSON feed. Full-catalog semantics: the
// file is small (~2k entries) and replaced wholesale daily, so there is no
// incremental cursor — every sync overwrites the kev flags it can match.
func (c *NvdClient) FetchKEV(ctx context.Context) (*KevCatalog, error) {
	feedURL := c.resolveKEVURL()
	if _, err := url.Parse(feedURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("kev feed status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var raw struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Count           int    `json:"count"`
		Vulnerabilities []struct {
			CVEID               string `json:"cveID"`
			VendorProject       string `json:"vendorProject"`
			Product             string `json:"product"`
			DateAdded           string `json:"dateAdded"`
			ShortDescription    string `json:"shortDescription"`
			KnownRansomwareUse  string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKEVResponseBytes)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("kev feed decode: %w", err)
	}
	cat := &KevCatalog{Version: raw.CatalogVersion, Count: raw.Count}
	if t, e := time.Parse("2006-01-02", strings.TrimSpace(raw.DateReleased)); e == nil {
		cat.DateReleased = t
	}
	for _, v := range raw.Vulnerabilities {
		if v.CVEID == "" {
			continue
		}
		e := KevEntry{
			CVEID:         strings.TrimSpace(v.CVEID),
			Vendor:        strings.TrimSpace(v.VendorProject),
			Product:       strings.TrimSpace(v.Product),
			Description:   strings.TrimSpace(v.ShortDescription),
			RansomwareUse: strings.TrimSpace(v.KnownRansomwareUse),
		}
		// KEV dates are "2024-01-02" (date only).
		if t, perr := time.Parse("2006-01-02", strings.TrimSpace(v.DateAdded)); perr == nil {
			e.DateAdded = t
		}
		cat.Vulnerabilities = append(cat.Vulnerabilities, e)
	}
	return cat, nil
}
