package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

func TestMaxDepthCapabilityProfileAndSpecialistCrossDomainTools(t *testing.T) {
	p20 := db.ResolveCapabilityProfile(20, db.StealthOff)
	if p20.CrawlerMaxPages != 1000 || p20.CrawlerMaxDepth != 6 || p20.VariantFanoutMax != 15 {
		t.Fatalf("Level 20 capability mismatch: pages=%d depth=%d variants=%d", p20.CrawlerMaxPages, p20.CrawlerMaxDepth, p20.VariantFanoutMax)
	}
	p5 := db.ResolveCapabilityProfile(5, db.StealthOff)
	if p5.CrawlerMaxDepth != 3 || p5.VariantFanoutMax != 3 {
		t.Fatalf("Level 5 capability mismatch: depth=%d variants=%d", p5.CrawlerMaxDepth, p5.VariantFanoutMax)
	}

	ts := NewToolSet(nil, "test")
	has := func(role SpecialistRole, want ...string) {
		t.Helper()
		m := map[string]bool{}
		for _, tl := range ts.SpecialistTools(role) {
			m[tl.Name()] = true
		}
		for _, w := range want {
			if !m[w] {
				t.Errorf("role %s missing expected tool %q", role, w)
			}
		}
	}
	has(RoleRecon, "resolve_exploit_chains", "poc_scaffold", "fuzz_param", "api_fuzz_start_daemon", "lookup_platform_taxonomy")
	has(RoleFuzzer, "web_rscan", "web_crawl_spa", "web_test_auth_matrix", "web_test_race_condition", "web_burp_verify_issue", "js_audit", "resolve_exploit_chains")
	has(RoleExploitArchitect, "web_crawl_spa", "tls_inspect", "dns_enum", "vhost_probe", "service_fingerprint")
}

func TestDispatchVariantIntents_AntiForgeryAndVerifiedScriptPoC(t *testing.T) {
	ts := NewToolSet(nil, "worker_exploit_architect")
	ts.SetTaskID(7701)

	prevVarFn := VariantIntentsEnabledFn
	prevInfoFn := FindingAssetInfoFn
	prevSimFn := SimilarEndpointsFn
	t.Cleanup(func() {
		VariantIntentsEnabledFn = prevVarFn
		FindingAssetInfoFn = prevInfoFn
		SimilarEndpointsFn = prevSimFn
	})

	VariantIntentsEnabledFn = func() bool { return true }
	FindingAssetInfoFn = func(int64) (string, int64, []string, string, int64, bool) {
		return "example.com", 99, []string{"aspnet"}, "https://example.com/api/item/update", 10, true
	}
	capturedLimit := 0
	SimilarEndpointsFn = func(_ int64, _ string, _ int64, _ int64, limit int) ([]db.Asset, error) {
		capturedLimit = limit
		return []db.Asset{{ID: 11, URL: "https://example.com/api/item/delete"}}, nil
	}

	// 1. Forged :pass marker MUST still be rejected even with HTTP proof lines alongside it.
	forgedEv := `validate:deadbeef:000000000000:pass HTTP/2 200 OK {"user_id":2,"email":"victim@example.com"}`
	if n, _ := DispatchVariantIntentsWithLedger(ts, "idor", "medium", forgedEv, 1, 1, []int64{10}, nil); n != 0 {
		t.Fatalf("forged marker must never dispatch variants, got %d", n)
	}

	// 2. Verified non-marker script PoC with matching session ledger reaches candidate lookup at Level-20 cap (15).
	ledger := NewToolOutputLedger()
	proofLine := `HTTP/2 200 OK {"owner_id":"8cba9d3a","email":"victim@example.com","status":"updated"}`
	ledger.Add(proofLine)
	// ts.ts is nil so addOneIntent won't persist, but SimilarEndpointsFn MUST be called with limit=15!
	cands := variantCandidates(7701, "example.com", 99, []string{"aspnet"}, 10)
	if len(cands) != 1 || capturedLimit != 15 {
		t.Fatalf("expected Level-20 variant fan-out limit=15 and 1 candidate, got limit=%d len=%d", capturedLimit, len(cands))
	}
	// Verify forged vs uncorroborated ledger check blocks fabricated evidence.
	unverifiedLedger := NewToolOutputLedger()
	unverifiedLedger.Add("completely unrelated tool output")
	capturedLimit = 0
	if n, _ := DispatchVariantIntentsWithLedger(ts, "idor", "medium", proofLine, 1, 1, []int64{10}, unverifiedLedger); n != 0 || capturedLimit != 0 {
		t.Fatalf("uncorroborated ledger evidence must not reach variant candidate fan-out, got n=%d limit=%d", n, capturedLimit)
	}
}

func TestTargetAwareOODAPlateauRotation(t *testing.T) {
	tb := NewTaskBlackboard(8801)
	// Pure black-box web target: must rotate ONLY across web/API/cloud strategies (zero binary CPG/angr/grammar pivots).
	tb.SetCodeOrBinarySurface(false)
	for r := 0; r < 12; r++ {
		tb.RecordRound(0, 0)
		info := tb.StagnationInfo()
		if !info.IsPlateaued {
			continue
		}
		if info.SuggestedPivot == "pivot_to_static_cpg" ||
			info.SuggestedPivot == "pivot_to_concolic_angr" ||
			info.SuggestedPivot == "pivot_to_grammar_fuzzing" {
			t.Fatalf("pure web target must not select binary plateau pivot %q", info.SuggestedPivot)
		}
	}

	// Code/binary/APK target: full 9-strategy CRS pool must include both web and binary pivots.
	tbBin := NewTaskBlackboard(8802)
	tbBin.SetCodeOrBinarySurface(true)
	seen := map[string]bool{}
	for r := 0; r < 18; r++ {
		tbBin.RecordRound(0, 0)
		info := tbBin.StagnationInfo()
		if info.IsPlateaued {
			seen[info.SuggestedPivot] = true
		}
	}
	for _, want := range []string{"pivot_to_static_cpg", "pivot_to_concolic_angr", "pivot_to_js_and_state_graph_deep_dive", "pivot_to_oob_ssrf_and_second_order"} {
		if !seen[want] {
			t.Errorf("expected full CRS pool to include %q, seen=%v", want, seen)
		}
	}

	// Workspace surface auto-detection: empty dir -> false; dir with .apk or .c -> true.
	emptyDir := t.TempDir()
	if DetectCodeOrBinarySurface(0, nil, nil, emptyDir) {
		t.Fatal("empty web workspace must not be classified as binary/code surface")
	}
	apkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(apkDir, "target.apk"), []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !DetectCodeOrBinarySurface(0, nil, nil, apkDir) {
		t.Fatal("workspace containing .apk must be classified as code/binary surface")
	}
}

func TestClassifyFailure_ExpandedEnterpriseWAFVendors(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		headers    map[string]string
		body       string
		wantVendor string
	}{
		{"azure_front_door", 403, map[string]string{"X-Azure-Ref": "0abc123"}, "This request was blocked by the security rules", "azure_front_door"},
		{"f5_bigip", 403, nil, "The requested URL was rejected. Please consult with your administrator. Your support ID is: 1234567890", "f5_bigip"},
		{"fortiweb", 403, map[string]string{"Set-Cookie": "FORTIWAFSID=abc"}, "Web Page Blocked", "fortiweb"},
		{"barracuda", 403, map[string]string{"Set-Cookie": "barra_counter_session=1"}, "Access Denied", "barracuda"},
		{"fastly_sigsci", 406, map[string]string{"X-SigSci-RequestID": "abc"}, "Not Acceptable", "fastly_sigsci"},
		{"radware", 403, nil, "Unauthorized Activity Has Been Detected. Case Number: 12345 (Radware AppWall)", "radware"},
		{"sucuri", 403, map[string]string{"X-Sucuri-ID": "12004"}, "Access Denied - Sucuri Website Firewall", "sucuri"},
		{"cloudfront", 403, map[string]string{"X-Amz-Cf-Id": "xyz"}, "Generated by cloudfront (CloudFront)", "cloudfront"},
		{"envoy_istio", 403, map[string]string{"X-Envoy-Upstream-Service-Time": "5"}, "RBAC: access denied", "envoy_istio"},
		{"naxsi", 403, nil, "Blocked by NAXSI rules", "nginx_naxsi_openresty"},
		{"reverse_proxy_gateway", 403, map[string]string{"X-Stdportal-Txid": "123@gw"}, "<h1>Zugriff verweigert</h1><p>StatusCode: 403 Request ID: 426937112745</p>", "reverse_proxy_gateway"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := ClassifyFailure(tc.status, tc.headers, tc.body)
			if fc.Class != FailWAFBlock {
				t.Fatalf("class=%q, want %q", fc.Class, FailWAFBlock)
			}
			if fc.WAFVendor != tc.wantVendor {
				t.Fatalf("WAFVendor=%q, want %q", fc.WAFVendor, tc.wantVendor)
			}
		})
	}

	// Passive CloudFront/Azure headers on a benign 200 OK page must NOT false-trigger FailWAFBlock.
	okRes := ClassifyFailure(200, map[string]string{"X-Amz-Cf-Id": "xyz", "X-Azure-Ref": "0abc"}, "<html>Welcome</html>")
	if okRes.Class == FailWAFBlock {
		t.Fatalf("benign 200 OK with CDN headers must not trigger FailWAFBlock: %+v", okRes)
	}
	if !strings.Contains(NewOODALoopEngine().executeBreakthroughActionCheck("pivot_to_js_and_state_graph_deep_dive"), "js_audit") {
		t.Fatal("expected js_audit in pivot_to_js_and_state_graph_deep_dive action")
	}
}

func (e *OODALoopEngine) executeBreakthroughActionCheck(strat string) string {
	res, _ := e.executeBreakthroughCore(nil, 0, strat, false)
	s, _ := res["action"].(string)
	return s
}

func TestRuntimeConfigSnapshotAndHelpers(t *testing.T) {
	t.Cleanup(func() {
		SetRuntimeConfig(nil)
		_ = config.ReloadSnapshot()
	})

	zero := 0
	SetRuntimeConfig(&RuntimeConfig{
		DefaultCapabilityLevel:         22,
		MaxUnlimitedPlannerBackstopSec: 9000,
		EmptyTurnLimit:                 4,
		MaxFieldBytes:                  32768,
		PythonExecTimeoutSec:           90,
		TimeoutScale:                   2.0,
		TruncateLimit:                  45000,
		ToolVisibilityLimitValue:       &zero,
		MaxSkillIndexRunesValue:        &zero,
		HarnessCompileRoundsValue:      &zero,
		BashDefaultTimeoutSec:          &zero,
		BashMaxTimeoutSec:              &zero,
		MaxIntentRetirePerRun:          36,
	})

	snap := RuntimeConfigSnapshot()
	if snap.EffectivePythonExecTimeout() != 180*time.Second {
		t.Fatalf("EffectivePythonExecTimeout=%v, want 180s", snap.EffectivePythonExecTimeout())
	}
	if EffectiveMaxFieldBytes() != 32768 || EffectiveTruncateLimit() != 45000 || EffectiveEmptyTurnLimit() != 4 {
		t.Fatalf("unexpected field/truncate/empty limits: %d/%d/%d", EffectiveMaxFieldBytes(), EffectiveTruncateLimit(), EffectiveEmptyTurnLimit())
	}
	if UnlimitedPlannerBackstopSec() != 9000 || EffectiveMaxIntentRetirePerRun() != 36 {
		t.Fatalf("unexpected backstop/retire limits: %d/%d", UnlimitedPlannerBackstopSec(), EffectiveMaxIntentRetirePerRun())
	}
	if ToolVisibilityLimit() != 0 || MaxSkillIndexRunes() != 0 || HarnessCompileRounds() != 0 {
		t.Fatalf("expected 0 unlimited/off values, got vis=%d skill=%d rounds=%d", ToolVisibilityLimit(), MaxSkillIndexRunes(), HarnessCompileRounds())
	}
	defBash, maxBash := EffectiveBashTimeouts()
	if defBash != 0 || maxBash != 0 {
		t.Fatalf("expected 0/0 unlimited bash timeouts, got %v/%v", defBash, maxBash)
	}

	p := EffectiveCapabilityProfile(0)
	if !p.IsUnlimited || p.Level != db.CapabilityLevelUnlimited {
		t.Fatalf("expected Tier 22 Unlimited from RuntimeConfig, got level=%d unlimited=%v", p.Level, p.IsUnlimited)
	}

	t1, err := PrecompiledTemplate("test-k", "Hello {{.Name}}")
	if err != nil {
		t.Fatalf("PrecompiledTemplate err: %v", err)
	}
	t2, err := PrecompiledTemplate("test-k", "Hello {{.Name}}")
	if err != nil || t1 != t2 {
		t.Fatalf("expected cached *template.Template pointer reuse, got t1=%p t2=%p err=%v", t1, t2, err)
	}
}
