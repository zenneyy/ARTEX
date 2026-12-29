package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	defaultGitHubPoCBase  = "https://api.github.com"
	maxPoCResponseBytes   = 8 << 20
	maxNucleiTemplateSize = 1 << 20
)

// PoC 是一次同步写入的聚合条目。来源两类:GitHub code search 命中(按 CVE 引用
// 计排序)与 exploit-db CVE 状态(公开 CSV)。nuclei-templates 属于"模板即检测",
// 在 FindNucleiTemplates 单独建模。
type PoC struct {
	CVEID  string
	Source string // github / exploit-db / feed
	URL    string
	Title  string
	Kind   string // poc / exploit
	Stars  int
}

// UpsertPoC writes one aggregated entry. Uniqueness is (source, url); cve_id is
// re-derivable but stored for cve-keyed lookup.
func (s *Store) UpsertPoC(ctx context.Context, p PoC) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vuln_pocs (cve_id, source, url, title, kind, stars)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (source, url) DO UPDATE SET
		  cve_id=EXCLUDED.cve_id, title=EXCLUDED.title, kind=EXCLUDED.kind,
		  stars=EXCLUDED.stars, synced_at=now()`,
		strings.ToUpper(strings.TrimSpace(p.CVEID)), p.Source, p.URL, p.Title, p.Kind, p.Stars)
	if err != nil {
		return fmt.Errorf("upsert poc %s: %w", p.CVEID, err)
	}
	return nil
}

// UpsertPoCs batches PoC upserts via json_to_recordset so large feeds (e.g. ExploitDB)
// avoid tens of thousands of single-row SQL round-trips while honoring ctx cancellation.
func (s *Store) UpsertPoCs(ctx context.Context, pocs []PoC) (int, error) {
	if s == nil || s.db == nil || len(pocs) == 0 {
		return 0, nil
	}
	type row struct {
		CVEID  string `json:"cve_id"`
		Source string `json:"source"`
		URL    string `json:"url"`
		Title  string `json:"title"`
		Kind   string `json:"kind"`
		Stars  int    `json:"stars"`
	}
	const batchSize = 2000
	total := 0
	for start := 0; start < len(pocs); start += batchSize {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		end := start + batchSize
		if end > len(pocs) {
			end = len(pocs)
		}
		dedup := make(map[string]row, end-start)
		order := make([]string, 0, end-start)
		for _, p := range pocs[start:end] {
			if p.Source == "" || p.URL == "" {
				continue
			}
			k := p.Source + "\x00" + p.URL
			if _, ok := dedup[k]; !ok {
				order = append(order, k)
			}
			dedup[k] = row{
				CVEID:  strings.ToUpper(strings.TrimSpace(p.CVEID)),
				Source: p.Source,
				URL:    p.URL,
				Title:  p.Title,
				Kind:   p.Kind,
				Stars:  p.Stars,
			}
		}
		if len(order) == 0 {
			continue
		}
		batchRows := make([]row, 0, len(order))
		for _, k := range order {
			batchRows = append(batchRows, dedup[k])
		}
		raw, err := json.Marshal(batchRows)
		if err != nil {
			return total, err
		}
		res, err := s.db.ExecContext(ctx, `INSERT INTO vuln_pocs (cve_id, source, url, title, kind, stars)
			SELECT r.cve_id, r.source, r.url, r.title, r.kind, r.stars
			FROM json_to_recordset($1::json) AS r(cve_id text, source text, url text, title text, kind text, stars int)
			ON CONFLICT (source, url) DO UPDATE SET
			  cve_id=EXCLUDED.cve_id, title=EXCLUDED.title, kind=EXCLUDED.kind,
			  stars=EXCLUDED.stars, synced_at=now()`, string(raw))
		if err != nil {
			return total, fmt.Errorf("batch upsert pocs: %w", err)
		}
		n, _ := res.RowsAffected()
		total += int(n)
	}
	return total, nil
}

// PoCHit is get_poc's per-entry output: URL + what it is, no body fetching —
// the worker decides what to open via its own HTTP tooling (through the
// recording proxy, like any other traffic).
type PoCHit struct {
	Source string `json:"source"`
	URL    string `json:"url"`
	Title  string `json:"title"`
	Kind   string `json:"kind"`
	Stars  int    `json:"stars"`
}

// GetPoCs returns aggregated PoC entries for one CVE.
func (s *Store) GetPoCs(ctx context.Context, cveID string) ([]PoCHit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, url, title, kind, stars
		FROM vuln_pocs WHERE cve_id=$1 ORDER BY stars DESC, synced_at DESC LIMIT 50`,
		strings.ToUpper(strings.TrimSpace(cveID)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PoCHit{}
	for rows.Next() {
		var h PoCHit
		if err := rows.Scan(&h.Source, &h.URL, &h.Title, &h.Kind, &h.Stars); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ---- GitHub PoC aggregation ----

// GitHubClient hits the public GitHub REST API (10 req/min unauthenticated for
// search; 60/h for code search — the sync runs daily/6-hourly and pages short
// result sets, well within budget). An optional token lifts limits. Base is
// overridable for tests.
type GitHubClient struct {
	Base       string
	PoCFeedURL string
	HTTP       *http.Client
	Token      string
}

func NewGitHubClient(token string, proxyURL string) (*GitHubClient, error) {
	return NewGitHubClientWithConfig(token, proxyURL, Config{})
}

// NewGitHubClientWithConfig constructs a GitHubClient wired from Config and config.Snapshot().Config.VulnIntel.
func NewGitHubClientWithConfig(token string, proxyURL string, cfg Config) (*GitHubClient, error) {
	transport, err := newFallbackTransportWithFallback(proxyURL, cfg.AllowDirectFallback)
	if err != nil {
		return nil, err
	}
	snap := config.Snapshot().Config.VulnIntel
	pocFeed := strings.TrimSpace(cfg.PoCFeedURL)
	if pocFeed == "" {
		pocFeed = strings.TrimSpace(snap.PoCFeedURL)
	}
	base := defaultGitHubPoCBase
	if pocFeed != "" && strings.Contains(strings.ToLower(pocFeed), "github") && !strings.HasSuffix(strings.ToLower(pocFeed), ".json") {
		base = strings.TrimRight(pocFeed, "/")
	}
	h := &http.Client{Timeout: 60 * time.Second, Transport: transport}
	return &GitHubClient{
		Base:       base,
		PoCFeedURL: pocFeed,
		HTTP:       h,
		Token:      strings.TrimSpace(token),
	}, nil
}

func (c *GitHubClient) do(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "artex-vulnintel")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return &RateLimited{RetryAfter: parseSeconds(resp.Header.Get("Retry-After"))}
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("github api status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxPoCResponseBytes)).Decode(out)
}

// SearchPoCs queries GitHub for repos referencing the CVE. Query targets repo
// names AND descriptions (in:name,description) so "CVE-2021-41773-exploit" and
// PoC repos whose description cites the CVE both surface; code search (which
// needs authenticated scope-on tokens) is intentionally not used here.
func (c *GitHubClient) SearchPoCs(ctx context.Context, cveID string) ([]PoC, error) {
	q := url.Values{}
	q.Set("q", cveID+" in:name,description")
	q.Set("sort", "stars")
	q.Set("order", "desc")
	q.Set("per_page", "30")
	var out struct {
		TotalCount int `json:"total_count"`
		Items      []struct {
			FullName    string `json:"full_name"`
			Description string `json:"description"`
			Stars       int    `json:"stargazers_count"`
			PushedAt    string `json:"pushed_at"`
			HTMLURL     string `json:"html_url"`
		} `json:"items"`
	}
	base := strings.TrimRight(strings.TrimSpace(c.Base), "/")
	if base == "" {
		base = defaultGitHubPoCBase
	}
	if err := c.do(ctx, base+"/search/repositories?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	pocs := make([]PoC, 0, len(out.Items))
	for _, it := range out.Items {
		if !strings.Contains(strings.ToLower(it.FullName), strings.ToLower(cveID)) &&
			!strings.Contains(strings.ToLower(it.Description), strings.ToLower(cveID)) {
			continue
		}
		title := firstSentence(it.Description)
		if title == "" {
			title = it.FullName
		}
		pocs = append(pocs, PoC{
			CVEID:  cveID,
			Source: "github",
			URL:    it.HTMLURL,
			Title:  title,
			Kind:   "poc",
			Stars:  it.Stars,
		})
	}
	// Star sort: search sort is advisory, client re-sorts after filtering.
	sort.Slice(pocs, func(i, j int) bool { return pocs[i].Stars > pocs[j].Stars })
	return pocs, nil
}

// FetchPoCFeed pulls an optional JSON PoC feed URL (configured via VulnIntel.PoCFeedURL).
func (c *GitHubClient) FetchPoCFeed(ctx context.Context) ([]PoC, error) {
	feedURL := strings.TrimSpace(c.PoCFeedURL)
	if feedURL == "" {
		feedURL = strings.TrimSpace(config.Snapshot().Config.VulnIntel.PoCFeedURL)
	}
	if feedURL == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "artex-vulnintel")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("poc feed status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var items []struct {
		CVEID  string `json:"cve_id"`
		Source string `json:"source"`
		URL    string `json:"url"`
		Title  string `json:"title"`
		Kind   string `json:"kind"`
		Stars  int    `json:"stars"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPoCResponseBytes)).Decode(&items); err != nil {
		return nil, fmt.Errorf("poc feed decode: %w", err)
	}
	out := make([]PoC, 0, len(items))
	for _, it := range items {
		cve := strings.ToUpper(strings.TrimSpace(it.CVEID))
		u := strings.TrimSpace(it.URL)
		if cve == "" || u == "" {
			continue
		}
		src := strings.TrimSpace(it.Source)
		if src == "" {
			src = "feed"
		}
		kind := strings.TrimSpace(it.Kind)
		if kind == "" {
			kind = "poc"
		}
		out = append(out, PoC{
			CVEID:  cve,
			Source: src,
			URL:    u,
			Title:  strings.TrimSpace(it.Title),
			Kind:   kind,
			Stars:  it.Stars,
		})
	}
	return out, nil
}

// ---- Pre-indexed Nuclei template lookup ----

var reTemplateCVE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)

type nucleiIndexEntry struct {
	stamp time.Time
	built time.Time
	byCVE map[string][]string
}

var (
	nucleiIdxMu    sync.RWMutex
	nucleiIdxCache = map[string]*nucleiIndexEntry{}
)

// InvalidateNucleiTemplateIndex clears the cached CVE -> template path index for dir
// (or all directories when dir == "").
func InvalidateNucleiTemplateIndex(dir string) {
	nucleiIdxMu.Lock()
	defer nucleiIdxMu.Unlock()
	if dir == "" {
		nucleiIdxCache = map[string]*nucleiIndexEntry{}
		return
	}
	delete(nucleiIdxCache, filepath.Clean(dir))
}

func templatesTreeStamp(dir string) time.Time {
	var latest time.Time
	for _, p := range []string{dir, filepath.Join(dir, ".git", "HEAD"), filepath.Join(dir, ".git", "FETCH_HEAD")} {
		if st, err := os.Stat(p); err == nil {
			if st.ModTime().After(latest) {
				latest = st.ModTime()
			}
		}
	}
	return latest
}

func getOrBuildNucleiIndex(templatesDir string) map[string][]string {
	cleanDir := filepath.Clean(templatesDir)
	stamp := templatesTreeStamp(cleanDir)

	nucleiIdxMu.RLock()
	entry := nucleiIdxCache[cleanDir]
	if entry != nil && !stamp.IsZero() && entry.stamp.Equal(stamp) && time.Since(entry.built) < 5*time.Minute {
		byCVE := entry.byCVE
		nucleiIdxMu.RUnlock()
		return byCVE
	}
	nucleiIdxMu.RUnlock()

	byCVE := buildNucleiIndex(cleanDir)

	nucleiIdxMu.Lock()
	nucleiIdxCache[cleanDir] = &nucleiIndexEntry{
		stamp: stamp,
		built: time.Now(),
		byCVE: byCVE,
	}
	nucleiIdxMu.Unlock()
	return byCVE
}

func buildNucleiIndex(templatesDir string) map[string][]string {
	byCVE := map[string][]string{}
	_ = filepath.WalkDir(templatesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") {
			return nil
		}
		info, ierr := d.Info()
		if ierr == nil && info.Size() > maxNucleiTemplateSize {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil || len(b) > maxNucleiTemplateSize {
			return nil
		}
		rel, rerr := filepath.Rel(templatesDir, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		matches := reTemplateCVE.FindAll(b, -1)
		if len(matches) == 0 {
			return nil
		}
		seen := make(map[string]struct{}, len(matches))
		for _, m := range matches {
			key := strings.ToUpper(string(m))
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			byCVE[key] = append(byCVE[key], relSlash)
		}
		return nil
	})
	for k := range byCVE {
		sort.Strings(byCVE[k])
	}
	return byCVE
}

// FindNucleiTemplates returns pre-indexed relative template paths under templatesDir
// mentioning cveID (building/refreshing the per-directory index lazily).
func FindNucleiTemplates(templatesDir, cveID string) []string {
	if strings.TrimSpace(templatesDir) == "" || strings.TrimSpace(cveID) == "" {
		return nil
	}
	key := strings.ToUpper(strings.TrimSpace(cveID))
	idx := getOrBuildNucleiIndex(templatesDir)
	hits := idx[key]
	if len(hits) == 0 {
		return nil
	}
	out := make([]string, len(hits))
	copy(out, hits)
	return out
}

// ---- Offensive tech/banner correlation ----

// CorrelatedFinding couples a ranked CVE hit (KEV + EPSS + version range) with
// pre-indexed Nuclei templates and cached PoC metadata/snippets.
type CorrelatedFinding struct {
	Tech            string   `json:"tech"`
	Product         string   `json:"product"`
	Version         string   `json:"version,omitempty"`
	Vuln            VulnHit  `json:"vuln"`
	NucleiTemplates []string `json:"nuclei_templates,omitempty"`
	PoCs            []PoCHit `json:"pocs,omitempty"`
	Snippet         string   `json:"snippet,omitempty"`
}

var reBannerVersion = regexp.MustCompile(`(?i)^([a-z0-9._-]+)[/\s_:-]+v?(\d+(?:\.\d+)+[a-z0-9._-]*)(?:\s.*)?$`)

// ParseTechBanner normalizes observed HTTP Server / X-Powered-By / generator / TLS
// technology banners (e.g. "nginx/1.24.0", "Apache/2.4.49 (Unix)", "PHP/8.1.2")
// into (vendor, product, version) tokens suitable for SearchVulns.
func ParseTechBanner(banner string) (vendor, product, version string) {
	s := strings.TrimSpace(banner)
	if s == "" || strings.HasPrefix(s, "TLS-CN:") {
		return "", "", ""
	}
	if m := reBannerVersion.FindStringSubmatch(s); len(m) == 3 {
		product = normalizeProductAlias(m[1])
		version = strings.TrimSpace(m[2])
		vendor = defaultVendorForProduct(product)
		return vendor, product, version
	}
	// Strip parenthesized OS/module suffixes if no version matched cleanly.
	if i := strings.IndexByte(s, '('); i > 0 {
		s = strings.TrimSpace(s[:i])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", "", ""
	}
	product = normalizeProductAlias(fields[0])
	vendor = defaultVendorForProduct(product)
	return vendor, product, ""
}

func normalizeProductAlias(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch low {
	case "apache", "httpd", "apache-httpd":
		return "http_server"
	case "microsoft-iis", "iis":
		return "internet_information_services"
	case "openssh":
		return "openssh"
	default:
		return strings.ReplaceAll(low, "-", "_")
	}
}

func defaultVendorForProduct(product string) string {
	switch product {
	case "http_server":
		return "apache"
	case "internet_information_services":
		return "microsoft"
	default:
		return ""
	}
}

// CorrelateTechs correlates discovered technology banners against the local
// vulnintel store (KEV + EPSS + version-range ranked), attaching pre-indexed
// Nuclei templates and cached PoC hits/snippets in one pass.
func (s *Store) CorrelateTechs(ctx context.Context, templatesDir string, techs []string, limitPerTech int) ([]CorrelatedFinding, error) {
	if s == nil || s.db == nil || len(techs) == 0 {
		return nil, nil
	}
	if limitPerTech <= 0 {
		limitPerTech = 5
	}
	type queryKey struct{ vendor, product, version string }
	seenQuery := map[queryKey]bool{}
	seenCVE := map[string]bool{}
	var out []CorrelatedFinding

	for _, tech := range techs {
		if ctx.Err() != nil {
			break
		}
		vendor, product, version := ParseTechBanner(tech)
		if product == "" {
			continue
		}
		qk := queryKey{vendor, product, version}
		if seenQuery[qk] {
			continue
		}
		seenQuery[qk] = true

		hits, err := s.SearchVulns(ctx, vendor, product, version, limitPerTech)
		if err != nil {
			return out, err
		}
		for _, h := range hits {
			if h.VersionInRange != nil && !*h.VersionInRange {
				continue
			}
			if seenCVE[h.CVEID] {
				continue
			}
			seenCVE[h.CVEID] = true

			cf := CorrelatedFinding{
				Tech:    tech,
				Product: product,
				Version: version,
				Vuln:    h,
			}
			if templatesDir != "" {
				cf.NucleiTemplates = FindNucleiTemplates(templatesDir, h.CVEID)
			}
			if pocs, perr := s.GetPoCs(ctx, h.CVEID); perr == nil && len(pocs) > 0 {
				cf.PoCs = pocs
				cf.Snippet = buildPoCSnippet(h, cf.NucleiTemplates, pocs)
			} else if len(cf.NucleiTemplates) > 0 {
				cf.Snippet = buildPoCSnippet(h, cf.NucleiTemplates, nil)
			}
			out = append(out, cf)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Vuln, out[j].Vuln
		if a.KEV != b.KEV {
			return a.KEV
		}
		ae, be := 0.0, 0.0
		if a.EPSS != nil {
			ae = *a.EPSS
		}
		if b.EPSS != nil {
			be = *b.EPSS
		}
		if ae != be {
			return ae > be
		}
		as, bs := 0.0, 0.0
		if a.Score != nil {
			as = *a.Score
		}
		if b.Score != nil {
			bs = *b.Score
		}
		return as > bs
	})
	return out, nil
}

func buildPoCSnippet(v VulnHit, templates []string, pocs []PoCHit) string {
	var parts []string
	if v.KEV {
		parts = append(parts, "CISA-KEV")
	}
	if v.EPSS != nil {
		parts = append(parts, fmt.Sprintf("EPSS=%.3f", *v.EPSS))
	}
	if len(templates) > 0 {
		parts = append(parts, "nuclei:"+templates[0])
	}
	if len(pocs) > 0 {
		p := pocs[0]
		desc := p.Title
		if desc == "" {
			desc = p.URL
		}
		parts = append(parts, fmt.Sprintf("%s(%s): %s [%s]", p.Source, p.Kind, desc, p.URL))
	}
	return strings.Join(parts, " | ")
}
