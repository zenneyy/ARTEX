package guard

import (
	"testing"
)

func TestIsSoftFailureResult_TracksExpandedToolsAndZeroAllocsOnCleanOutput(t *testing.T) {
	soft403 := []byte(`{"status":403,"error":"403 Forbidden"}`)
	soft429 := []byte(`{"status_code":429,"message":"429 Too Many Requests"}`)
	soft422 := []byte(`{"code":422,"error":"unprocessable entity"}`)
	wafBody := []byte(`<html><title>Just a moment...</title><div>cf-challenge</div></html>`)
	clean200 := []byte(`{"status":200,"ok":true,"data":{"items":[1,2,3]}}`)

	expandedTools := []string{
		"ext_dynamic_probe",
		"patch_resolve_upstream_diff",
		"target_version_recon",
		"poc_scaffold",
		"run_script",
		"WebSearch",
		"build_ingest_project",
		"miniapp_audit",
	}
	for _, tool := range expandedTools {
		if !IsSoftFailureResult(tool, soft403) {
			t.Errorf("expected IsSoftFailureResult(%q, soft403) = true", tool)
		}
		if !IsSoftFailureResult(tool, soft429) {
			t.Errorf("expected IsSoftFailureResult(%q, soft429) = true", tool)
		}
		if !IsSoftFailureResult(tool, soft422) {
			t.Errorf("expected IsSoftFailureResult(%q, soft422) = true", tool)
		}
		if !IsSoftFailureResult(tool, wafBody) {
			t.Errorf("expected IsSoftFailureResult(%q, wafBody) = true", tool)
		}
		if IsSoftFailureResult(tool, clean200) {
			t.Errorf("expected IsSoftFailureResult(%q, clean200) = false", tool)
		}
	}

	if IsSoftFailureResult("Read", soft403) {
		t.Error("expected untracked tool Read to return false")
	}

	if inner, ok := UnwrapDeferredToolName("ExecuteExtraTool", []byte(`{"tool_name":"ext_dynamic_probe","params":{"url":"https://a.test"}}`)); !ok || inner != "ext_dynamic_probe" {
		t.Fatalf("UnwrapDeferredToolName mismatch: inner=%q ok=%v", inner, ok)
	}

	if !raceDetectorEnabled {
		allocs := testing.AllocsPerRun(100, func() {
			if IsSoftFailureResult("http_request", clean200) {
				t.Fatal("clean200 must not match")
			}
		})
		if allocs != 0 {
			t.Fatalf("expected 0 allocs on clean HTTP 200 output, got %.1f", allocs)
		}
	}
}

func TestBountyScopeGovernor_StrictDNSDomainAndWildcardPolicies(t *testing.T) {
	resolver := newMockDNSResolver(t, map[string][4]byte{
		"clean.target.com":        {93, 184, 216, 34},
		"rebind-imds.target.com":  {169, 254, 169, 254},
		"rebind-cgnat.target.com": {100, 64, 10, 5},
		"rebind-priv.target.com":  {127, 0, 0, 1},
	})

	// 1. Domain-scoped policy with StrictDNS blocks resolved IMDS, CGNAT, and private IPs.
	govDomain, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:        "StrictDomain",
		InScopeDomains:     []string{"*.target.com"},
		DisallowPrivateIPs: true,
		StrictDNS:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	govDomain.mu.Lock()
	govDomain.resolver = resolver
	govDomain.mu.Unlock()

	if ok, reason := govDomain.ValidateTarget("https://clean.target.com/api"); !ok {
		t.Fatalf("expected clean.target.com to pass, got: %s", reason)
	}
	// Cached hit on clean.target.com should keep succeeding cleanly.
	if ok, reason := govDomain.ValidateTarget("https://clean.target.com/api/v2"); !ok {
		t.Fatalf("expected cached clean.target.com to pass, got: %s", reason)
	}
	for _, blocked := range []string{
		"https://rebind-imds.target.com/latest",
		"https://rebind-cgnat.target.com/admin",
		"https://rebind-priv.target.com/internal",
	} {
		if ok, _ := govDomain.ValidateTarget(blocked); ok {
			t.Fatalf("expected %s to be blocked under StrictDNS domain policy", blocked)
		}
	}
	// Unresolvable offline domain explicitly allowlisted must still pass offline unit tests.
	if ok, reason := govDomain.ValidateTarget("https://offline.target.com/login"); !ok {
		t.Fatalf("expected offline allowlisted domain to pass, got: %s", reason)
	}

	// 2. Wildcard policy with StrictDNS still blocks resolved IMDS & CGNAT.
	govWildcard, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:    "StrictWildcard",
		InScopeDomains: []string{"*"},
		StrictDNS:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	govWildcard.mu.Lock()
	govWildcard.resolver = resolver
	govWildcard.mu.Unlock()

	if ok, _ := govWildcard.ValidateTarget("https://rebind-imds.target.com/latest"); ok {
		t.Fatal("expected wildcard StrictDNS policy to block resolved IMDS")
	}
	if ok, _ := govWildcard.ValidateTarget("https://rebind-cgnat.target.com/api"); ok {
		t.Fatal("expected wildcard StrictDNS policy to block resolved CGNAT")
	}

	// 3. Policy flags AllowIMDS / AllowCGNAT / AllowPrivateLab are preserved under StrictDNS.
	govLab, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:        "StrictLabOptIns",
		InScopeDomains:     []string{"*.target.com"},
		DisallowPrivateIPs: true,
		AllowPrivateLab:    true,
		AllowIMDS:          true,
		AllowCGNAT:         true,
		StrictDNS:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	govLab.mu.Lock()
	govLab.resolver = resolver
	govLab.mu.Unlock()

	for _, allowed := range []string{
		"https://rebind-imds.target.com/latest",
		"https://rebind-cgnat.target.com/api",
		"https://rebind-priv.target.com/app",
	} {
		if ok, reason := govLab.ValidateTarget(allowed); !ok {
			t.Fatalf("expected %s allowed when AllowIMDS/AllowCGNAT/AllowPrivateLab are set, got: %s", allowed, reason)
		}
	}
}
