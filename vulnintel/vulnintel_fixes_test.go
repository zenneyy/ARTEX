package vulnintel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
)

func TestFallbackTransportStrictEgressAndConfig(t *testing.T) {
	// Default: AllowDirectFallback is true when ARTEX_STRICT_EGRESS is unset.
	t.Setenv("ARTEX_STRICT_EGRESS", "")
	t.Setenv("ARTEX_EGRESS_GUARD", "")

	tr, err := newFallbackTransport("http://127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	fb, ok := tr.(*fallbackTransport)
	if !ok || !fb.enabled {
		t.Fatalf("expected direct fallback enabled by default, got %+v", tr)
	}

	// ARTEX_STRICT_EGRESS=1 disables fallback even when proxy fails.
	t.Setenv("ARTEX_STRICT_EGRESS", "1")
	trStrict, err := newFallbackTransport("http://127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	if fbStrict := trStrict.(*fallbackTransport); fbStrict.enabled {
		t.Fatal("expected ARTEX_STRICT_EGRESS=1 to disable direct fallback")
	}
	t.Setenv("ARTEX_STRICT_EGRESS", "")

	// Config AllowDirectFallback=false disables fallback.
	orig := config.Snapshot().Config.VulnIntel
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.VulnIntel = orig
		})
	})
	falseVal := false
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.VulnIntel.AllowDirectFallback = &falseVal
	})
	trCfg, err := newFallbackTransport("http://127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	if fbCfg := trCfg.(*fallbackTransport); fbCfg.enabled {
		t.Fatal("expected config AllowDirectFallback=false to disable direct fallback")
	}
}

func TestConfigVulnIntelWiringAllFeeds(t *testing.T) {
	orig := config.Snapshot().Config.VulnIntel
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.VulnIntel = orig
		})
	})
	ghsaOn := true
	edbOff := false
	allowFB := false
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.VulnIntel = config.VulnIntelConfig{
			NVDURL:              "https://nvd.mirror.test",
			KEVURL:              "https://kev.mirror.test/kev.json",
			EPSSURL:             "https://epss.mirror.test/epss.csv.gz",
			GHSAURL:             "https://ghsa.mirror.test",
			ExploitDBURL:        "https://edb.mirror.test/files.csv",
			OSVURL:              "https://osv.mirror.test",
			PoCFeedURL:          "https://poc.mirror.test/feed.json",
			GHSAEnabled:         &ghsaOn,
			ExploitDBEnabled:    &edbOff,
			AllowDirectFallback: &allowFB,
			PageDelayMs:         250,
		}
	})

	resolved := resolveConfigFromSnapshot(Config{})
	if resolved.NVDURL != "https://nvd.mirror.test" ||
		resolved.KEVURL != "https://kev.mirror.test/kev.json" ||
		resolved.EPSSURL != "https://epss.mirror.test/epss.csv.gz" ||
		resolved.GHSAURL != "https://ghsa.mirror.test" ||
		resolved.ExploitDBURL != "https://edb.mirror.test/files.csv" ||
		resolved.OSVURL != "https://osv.mirror.test" ||
		resolved.PoCFeedURL != "https://poc.mirror.test/feed.json" {
		t.Fatalf("resolved feed URLs mismatch: %+v", resolved)
	}
	if resolved.GhsaEnabled == nil || !*resolved.GhsaEnabled {
		t.Fatalf("expected GhsaEnabled=true, got %v", resolved.GhsaEnabled)
	}
	if resolved.ExploitDBEnabled == nil || *resolved.ExploitDBEnabled {
		t.Fatalf("expected ExploitDBEnabled=false, got %v", resolved.ExploitDBEnabled)
	}
	if resolved.PageDelay != 250*time.Millisecond {
		t.Fatalf("expected PageDelay=250ms, got %v", resolved.PageDelay)
	}

	nvdCli, err := NewNvdClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	if nvdCli.Base != "https://nvd.mirror.test" || nvdCli.resolveKEVURL() != "https://kev.mirror.test/kev.json" {
		t.Fatalf("NvdClient not wired: base=%q kev=%q", nvdCli.Base, nvdCli.resolveKEVURL())
	}
	if nvdCli.PageDelay != 250*time.Millisecond {
		t.Fatalf("NvdClient PageDelay=%v want 250ms", nvdCli.PageDelay)
	}
	lim := nvdLimiterWithDelay("", nvdCli.PageDelay)
	if lim.interval != 250*time.Millisecond {
		t.Fatalf("nvdLimiter interval=%v want 250ms", lim.interval)
	}

	ghsaCli, err := NewGhsaClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	if ghsaCli.Base != "https://ghsa.mirror.test" {
		t.Fatalf("GhsaClient.Base=%q", ghsaCli.Base)
	}

	osvCli, err := NewOSVClientWithConfig("", Config{})
	if err != nil {
		t.Fatal(err)
	}
	if osvCli.Base != "https://osv.mirror.test" {
		t.Fatalf("OSVClient.Base=%q", osvCli.Base)
	}

	ghCli, err := NewGitHubClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	if ghCli.PoCFeedURL != "https://poc.mirror.test/feed.json" {
		t.Fatalf("GitHubClient.PoCFeedURL=%q", ghCli.PoCFeedURL)
	}
}

func TestRateLimiterCancelledRequestDoesNotBurnSlot(t *testing.T) {
	l := &rateLimiter{interval: 200 * time.Millisecond}
	if err := l.allow(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := l.next
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if err := l.allow(ctx); err == nil {
		t.Fatal("expected cancellation error")
	}
	if !l.next.Equal(before) {
		t.Fatalf("cancelled request burned slot: before=%v after=%v", before, l.next)
	}
}

func TestNVDDisjointCPEMatchAndHTTPDateRetryAfter(t *testing.T) {
	raw := `{"cve":{
		"id":"CVE-2026-1001",
		"descriptions":[{"lang":"en","value":"Multi-range CVE."}],
		"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.0","versionEndExcluding":"1.2.0"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:acme:app:*:*:*:*:*:*:*:*","versionStartIncluding":"2.0.0","versionEndExcluding":"2.3.0"}
		]}]}]
	}}`
	var w nvdWrapper
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		t.Fatal(err)
	}
	c, ok := ToCVE(w)
	if !ok {
		t.Fatal("ToCVE failed")
	}
	if len(c.Criteria) != 1 {
		t.Fatalf("Criteria should be deduped to 1, got %d", len(c.Criteria))
	}
	if len(c.Ranges) != 2 {
		t.Fatalf("disjoint CPE matches with same Criteria must preserve both ranges, got %d: %+v", len(c.Ranges), c.Ranges)
	}

	httpDate := time.Now().Add(4 * time.Second).UTC().Format(http.TimeFormat)
	d := parseSeconds(httpDate)
	if d <= 0 || d > 5*time.Second {
		t.Fatalf("expected positive Retry-After duration from HTTP-date %q, got %v", httpDate, d)
	}
	if got := parseSeconds("12"); got != 12*time.Second {
		t.Fatalf("expected 12s, got %v", got)
	}
}

func TestGhsaTitleUTF8AndPrereleaseAndOSV(t *testing.T) {
	longCJK := strings.Repeat("漏", 310)
	f := ParseGhsa(GhsaAdvisory{
		GHSID:   "GHSA-utf8-0001",
		CVEID:   "cve-2026-7777",
		Summary: longCJK,
	})
	if f.ID != "CVE-2026-7777" {
		t.Fatalf("expected uppercased CVE ID, got %q", f.ID)
	}
	if !utf8.ValidString(f.Title) {
		t.Fatal("Title split mid-UTF-8 rune")
	}
	if len([]rune(f.Title)) != 300 {
		t.Fatalf("expected 300 runes, got %d", len([]rune(f.Title)))
	}

	// Dotted prerelease + 8.3.1RC1 + spaceless range
	pkg := GhsaPackage{Name: "acme/lib", Range: ">=1.0.0-alpha.2, <1.0.0-alpha.10"}
	if got := GhsaVersionAffected(pkg, "1.0.0-alpha.5"); !got.Affected {
		t.Fatalf("expected 1.0.0-alpha.5 affected: %s", got.Reason)
	}
	if got := GhsaVersionAffected(pkg, "1.0.0-alpha.12"); got.Affected {
		t.Fatalf("expected 1.0.0-alpha.12 NOT affected: %s", got.Reason)
	}
	if v := parseSemver("8.3.1RC1"); !v.Valid || !strings.EqualFold(v.Pre, "rc1") || !v.Comparable {
		t.Fatalf("8.3.1RC1 parse mismatch: %+v", v)
	}

	// OSV endpoint fetch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/GHSA-osv-1" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{
			"id":"GHSA-osv-1",
			"aliases":["CVE-2026-4242"],
			"summary":"OSV test vuln",
			"affected":[{"package":{"ecosystem":"Go","name":"example.com/mod"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.3"}]}]}]
		}`))
	}))
	defer srv.Close()
	osvCli := &OSVClient{Base: srv.URL, HTTP: srv.Client()}
	of, err := osvCli.FetchOSVVuln(context.Background(), "GHSA-osv-1")
	if err != nil || of == nil {
		t.Fatalf("FetchOSVVuln failed: %v %v", of, err)
	}
	if of.ID != "CVE-2026-4242" || len(of.Packages) != 1 || of.Packages[0].Range != ">= 1.0.0, < 1.2.3" {
		t.Fatalf("unexpected OSV finding: %+v", of)
	}
}

func TestSearchHelpersAndEmptyRangesJSON(t *testing.T) {
	if got := buildProductLikePattern("core_bundle"); got != `%core\_bundle%` {
		t.Fatalf("buildProductLikePattern underscore mismatch: %q", got)
	}
	if got := buildProductLikePattern("core_bundle%"); got != `core\_bundle%` {
		t.Fatalf("buildProductLikePattern wildcard+underscore mismatch: %q", got)
	}
	if got := escapeLike(`a_b%c\d`); got != `a\_b\%c\\d` {
		t.Fatalf("escapeLike mismatch: %q", got)
	}
	if got := formatVersionRangeRaw("1.0", "", "1.5", ""); got != ">=1.0, <=1.5" {
		t.Fatalf("formatVersionRangeRaw=%q", got)
	}
	if got := formatVersionRangeRaw("", "", "", "2.0"); got != "<2.0" {
		t.Fatalf("formatVersionRangeRaw=%q", got)
	}

	// Empty / unbounded ranges_json must NOT report comparable=true.
	if in, comp := evalStoredRanges([]storedRangeRow{{rawRanges: `[{}]`}}, "1.0.0"); comp || in {
		t.Fatalf("empty ranges_json must not be comparable: in=%v comp=%v", in, comp)
	}
	if in, comp := evalStoredRanges([]storedRangeRow{{rawRanges: `[]`}}, "1.0.0"); comp || in {
		t.Fatalf("empty slice ranges_json must not be comparable: in=%v comp=%v", in, comp)
	}
}

type failingReader struct {
	headerSent bool
	err        error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.headerSent {
		f.headerSent = true
		n := copy(p, "id,description,codes\n")
		return n, nil
	}
	return 0, f.err
}

func TestExploitDBCSVPersistentIOErrorDoesNotSpin(t *testing.T) {
	sentinel := errors.New("stream broken")
	_, err := parseExploitDBCSV(&failingReader{err: sentinel}, 0)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected persistent IO error %v, got %v", sentinel, err)
	}
}

func TestPoCBannerParsingAndNucleiIndexCacheRace(t *testing.T) {
	v, p, ver := ParseTechBanner("Apache/2.4.49 (Unix)")
	if v != "apache" || p != "http_server" || ver != "2.4.49" {
		t.Fatalf("ParseTechBanner Apache mismatch: %q %q %q", v, p, ver)
	}
	v, p, ver = ParseTechBanner("nginx/1.24.0")
	if p != "nginx" || ver != "1.24.0" {
		t.Fatalf("ParseTechBanner nginx mismatch: %q %q %q", v, p, ver)
	}
	if _, p2, _ := ParseTechBanner("TLS-CN:example.com"); p2 != "" {
		t.Fatalf("expected TLS-CN ignored, got %q", p2)
	}

	// PoCFeedURL JSON fetch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[{"cve_id":"cve-2026-8888","url":"https://poc.test/1","title":"Demo PoC","stars":42}]`)
	}))
	defer srv.Close()
	cli := &GitHubClient{PoCFeedURL: srv.URL, HTTP: srv.Client()}
	feedPoCs, err := cli.FetchPoCFeed(context.Background())
	if err != nil || len(feedPoCs) != 1 || feedPoCs[0].CVEID != "CVE-2026-8888" {
		t.Fatalf("FetchPoCFeed=%+v err=%v", feedPoCs, err)
	}

	// Pre-indexed Nuclei template cache & concurrent race safety
	dir := t.TempDir()
	tplDir := filepath.Join(dir, "http", "cves")
	if err := os.MkdirAll(tplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "CVE-2026-1111.yaml"), []byte("id: CVE-2026-1111\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	InvalidateNucleiTemplateIndex(dir)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got := FindNucleiTemplates(dir, "CVE-2026-1111")
			if len(got) != 1 || got[0] != "http/cves/CVE-2026-1111.yaml" {
				t.Errorf("worker %d got %v", idx, got)
			}
		}(i)
	}
	wg.Wait()

	// Add second template & invalidate
	if err := os.WriteFile(filepath.Join(tplDir, "CVE-2026-2222.yaml"), []byte("id: CVE-2026-2222\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	InvalidateNucleiTemplateIndex(dir)
	if got := FindNucleiTemplates(dir, "CVE-2026-2222"); len(got) != 1 {
		t.Fatalf("expected new template after invalidation, got %v", got)
	}
}

func TestFastLaneTruncationAndFailureDoNotRegressCursorDB(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = st.db.Exec(`DELETE FROM vuln_sync_state WHERE source=$1`, fastLaneSyncSource)
		_, _ = st.db.Exec(`DELETE FROM vuln_cves WHERE cve_id='CVE-9099-0001'`)
		_, _ = st.db.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id='CVE-9099-0001'`)
	})

	// Seed an existing cursor and verify failed fetch does NOT advance cursor past failed window.
	initialCursor := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)
	if err := st.SaveSyncState(ctx, SyncState{
		Source: fastLaneSyncSource,
		Cursor: initialCursor,
	}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nvd down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := RunFastLane(ctx, st, FastLaneConfig{
		NVDURL:     srv.URL,
		WindowDays: 7,
		MaxRuntime: 0, // Must NOT abort before attempting page 0
		PageDelay:  time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected error when NVD returns 500")
	}
	after, gerr := st.GetSyncState(ctx, fastLaneSyncSource)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if after.Cursor != initialCursor {
		t.Fatalf("failed window must not advance or regress cursor: got %q want %q", after.Cursor, initialCursor)
	}
}
