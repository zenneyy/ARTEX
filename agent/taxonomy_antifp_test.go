package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateFindingCandidate_CVSSMathQuarantineAndDedup(t *testing.T) {
	bcProf := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium},
		ExcludedVulnClasses:       []string{"csrf", "request_smuggling"},
		StrictTaxonomy:            true,
	}

	// 1. Pure mathematical CVSS 3.1 C:N/I:N/A:N (score 0.0) overrides subjective "medium" and quarantines
	// without any hardcoded endpoint or keyword list.
	zeroRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "unauth_access",
		Name:           "Anonymous read on public endpoint",
		Severity:       "medium",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:        "Endpoint returns non-confidential data with no write or service impact",
		Evidence:       "curl -X POST https://target.example/api/query HTTP/2 200 OK baseline vs proof",
		RootCauseKey:   "public-route-zero-cia",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, nil)
	if zeroRep.Verdict != "quarantine" || !zeroRep.Quarantined {
		t.Fatalf("expected quarantine for CVSS 0.0 (C:N/I:N/A:N), got %+v", zeroRep)
	}
	if zeroRep.CVSS == nil || zeroRep.CVSS.Score != 0.0 {
		t.Fatalf("expected parsed CVSS 0.0 result, got %+v", zeroRep.CVSS)
	}

	// 2. Low (P4) is non-destructively quarantined under P1-P3 profile (skipping Reporter, keeping audit trail).
	lowRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "open_redirect",
		Name:           "GET-Based Open Redirect",
		Severity:       "low",
		CVSSVector:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		Summary:        "Redirects to evil.example",
		Evidence:       "curl -i https://target.example/go?next=https://evil.example HTTP/1.1 302 baseline",
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if lowRep.Verdict != "quarantine" || !lowRep.Quarantined {
		t.Fatalf("expected P4/low quarantined under P1-P3 profile, got %+v", lowRep)
	}

	// 3. Excluded vuln class (csrf) is still hard-rejected.
	csrfRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "csrf",
		Name:           "CSRF on profile update",
		Severity:       "medium",
		Summary:        "Cross-site request forgery",
		Evidence:       "curl -X POST https://target.example/profile HTTP/1.1 200 baseline",
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if csrfRep.Verdict != "reject_false_positive" {
		t.Fatalf("expected excluded csrf rejected, got %+v", csrfRep)
	}

	// 4. Same RootCauseKey on overlapping asset flagged as duplicate even with different name/summary.
	existing := []*db.DBFinding{
		{
			ID:           3,
			VulnClass:    "unauth_access",
			Name:         "/api/v1/export access control bypass",
			Summary:      "Missing tenant check on export",
			RootCauseKey: "shared-tenant-middleware",
			AssetIDs:     []int64{55},
			Status:       db.FindingPending,
		},
	}
	dupRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Different endpoint same middleware bypass",
		Severity:       "high",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:        "Reads private admin email records via same middleware bypass",
		Evidence:       `curl -i https://target.example/admin HTTP/2 200 OK {"email":"victim@example.com","token":"abc"}`,
		RootCauseKey:   "shared-tenant-middleware",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, existing)
	if dupRep.Verdict != "duplicate" {
		t.Fatalf("expected duplicate on matching RootCauseKey, got %+v", dupRep)
	}

	// 5. Genuine 0-day / cross-account IDOR with real C:H impact passes cleanly with exact CVSS score (6.5).
	realRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Cross-Account IDOR in /broker/api/profile",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers)",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:        "Account A reads Account B private email and address using sequential user_id=2",
		Evidence:       `curl -H "Cookie: sess=user_a" https://target.example/broker/api/users/2 HTTP/2 200 OK {"email":"user_b@example.at","user_id":2}`,
		RootCauseKey:   "broker-api-user-idor",
		AssetIDs:       []int64{12},
		ProgramProfile: bcProf,
	}, existing)
	if realRep.Verdict != "pass" || realRep.Quarantined {
		t.Fatalf("expected genuine IDOR to pass, got %+v", realRep)
	}
	if realRep.CVSS == nil || realRep.CVSS.Score != 6.5 {
		t.Fatalf("expected CVSS 6.5 for authenticated C:H IDOR, got %+v", realRep.CVSS)
	}
}

func TestEvaluateFindingCandidate_TaxonomyPriorityAndProofConsistency(t *testing.T) {
	bcProf := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium},
		StrictTaxonomy:            true,
	}
	_ = bcProf.Normalize()

	// Find a real P4 IDOR entry dynamically from the Bugcrowd VRT catalog (no hardcoded string assumptions).
	bcTax, _ := db.GetPlatformTaxonomy("bugcrowd")
	var p4IDOREntry string
	for _, cat := range bcTax.Categories {
		if cat.ID == "P4" {
			for _, e := range cat.Entries {
				if strings.Contains(strings.ToLower(e.Name), "idor") {
					p4IDOREntry = e.Name
					break
				}
			}
		}
	}
	if p4IDOREntry == "" {
		t.Fatal("expected a P4 IDOR entry in Bugcrowd VRT catalog")
	}

	// 1. Bugcrowd taxonomy_priority: P4 UUIDv4 IDOR with CVSS 5.4 MUST quarantine (CVSS 5.4 cannot promote P4 to P3).
	p4Rep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Cross-Account Datablock Takeover via UUIDv4",
		Severity:       "medium",
		TaxonomyEntry:  p4IDOREntry,
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L",
		Summary:        "user_b overwrote user_a Datablock by random UUIDv4 id; no enumeration path found",
		Evidence:       `HTTP/1.1 200 OK {"besitzerId":"8cba9d3a-2270-4ab5-8bab-712fb8c0890a","id":"2b8e9624-7dbc-4d76-9439-5af239ba3b2e"}`,
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if p4Rep.Verdict != "quarantine" || !p4Rep.Quarantined {
		t.Fatalf("expected Bugcrowd P4 UUIDv4 IDOR with CVSS 5.4 to be quarantined, got %+v", p4Rep)
	}

	// 2. Claiming Iterable P2 while evidence explicitly describes random UUIDv4 with no leak path -> needs_verification.
	mismatchRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Cross-Account Datablock IDOR",
		Severity:       "high",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > Modify Sensitive Information(Iterable Object Identifiers)",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L",
		Summary:        "Object ID is random UUID v4; no enumeration or leak path demonstrated",
		Evidence:       `HTTP/1.1 200 OK {"besitzerId":"8cba9d3a","id":"2b8e9624-7dbc-4d76-9439-5af239ba3b2e"} 未证明任何枚举/泄露路径`,
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if mismatchRep.Verdict != "needs_verification" {
		t.Fatalf("expected Iterable-vs-UUIDv4 mismatch to require verification, got %+v", mismatchRep)
	}

	// 3. WAF-blocked / unexecuted XSS (HAS_MARKER: 0, 403) MUST be blocked even WITHOUT any VRT configured.
	wafBlocked := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:    1,
		VulnClass: "xss",
		Name:      "Reflected XSS blocked by gateway WAF",
		Severity:  "medium",
		Summary:   "HTML canary reflected, but script execution blocked by gateway WAF 403 Zugriff verweigert",
		Evidence:  "HTTP/2 403 Zugriff verweigert; Playwright Chromium STATUS: 403 HAS_MARKER: 0; 脚本执行未闭环",
		AssetIDs:  []int64{20},
	}, nil)
	if wafBlocked.Verdict != "needs_verification" {
		t.Fatalf("expected WAF-blocked unexecuted XSS to return needs_verification, got %+v", wafBlocked)
	}

	// 4. WAF blocked first attempt, THEN a separate bypass succeeded (HAS_MARKER: 1) -> MUST PASS!
	wafBypassed := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:    1,
		VulnClass: "xss",
		Name:      "Reflected XSS via WAF bypass",
		Severity:  "medium",
		Summary:   "Attempt 1 hit WAF 403, attempt 2 bypassed WAF and executed JS in Chromium",
		Evidence:  "Attempt 1: HTTP/2 403 Zugriff verweigert. Attempt 2 bypass succeeded: HTTP/2 200 OK Playwright Chromium HAS_MARKER: 1 document.domain=target.example",
		AssetIDs:  []int64{20},
	}, nil)
	if wafBypassed.Verdict != "pass" {
		t.Fatalf("expected confirmed WAF bypass (HAS_MARKER: 1) to pass, got %+v", wafBypassed)
	}

	// 5. Raw-socket-only browser-unreachable XSS MUST return needs_verification even without VRT.
	rawSock := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:    1,
		VulnClass: "xss",
		Name:      "Reflected XSS in path",
		Severity:  "medium",
		Summary:   "Only reproducible via raw socket; modern browsers percent-encode the payload",
		Evidence:  "raw socket HTTP/1.1 200 OK reflected; modern browsers automatically percent-encode path bytes",
		AssetIDs:  []int64{21},
	}, nil)
	if rawSock.Verdict != "needs_verification" {
		t.Fatalf("expected raw-socket-only browser-unreachable XSS to return needs_verification, got %+v", rawSock)
	}

	// 6. Secret-less public source map (secret_signals: 0) MUST quarantine as Informational even without VRT.
	srcMap := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:    1,
		VulnClass: "info_disclosure",
		Name:      "Public Webpack Source Map Exposure (.js.map)",
		Severity:  "high",
		Summary:   "Recovered frontend TypeScript source via .js.map; no secrets found",
		Evidence:  `{"event":"sourcemap","found":true,"secret_signals":0,"sources":42} HTTP/2 200 OK application/json`,
		AssetIDs:  []int64{22},
	}, nil)
	if srcMap.Verdict != "quarantine" || !srcMap.Quarantined {
		t.Fatalf("expected secret-less source map to be quarantined, got %+v", srcMap)
	}

	// 7. YesWeHack (cvss31 mode): Category A IDOR + CVSS 5.3 Medium passes when Medium allowed, quarantines when High+ only.
	ywhMed := &db.ProgramProfile{
		Platform:                  "yeswehack",
		AllowedTaxonomyCategories: []string{"A"},
		AllowedSeverities:         []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium},
		StrictTaxonomy:            true,
	}
	_ = ywhMed.Normalize()
	ywhHighOnly := &db.ProgramProfile{
		Platform:                  "yeswehack",
		AllowedTaxonomyCategories: []string{"A"},
		AllowedSeverities:         []string{db.SeverityCritical, db.SeverityHigh},
		StrictTaxonomy:            true,
	}
	_ = ywhHighOnly.Normalize()
	ywhCand := findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "IDOR reading private invoice",
		Severity:       "medium",
		TaxonomyEntry:  "IDOR (Insecure Direct Object Reference)",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", // 5.4 Medium
		Summary:        "User A reads and modifies User B invoice #102",
		Evidence:       `HTTP/2 200 OK {"user_id":102,"email":"victim@example.com","status":"updated"}`,
		AssetIDs:       []int64{30},
		ProgramProfile: ywhMed,
	}
	if r := evaluateFindingCandidate(ywhCand, nil); r.Verdict != "pass" {
		t.Fatalf("expected YesWeHack Medium IDOR to pass when Medium allowed, got %+v", r)
	}
	ywhCand.ProgramProfile = ywhHighOnly
	if r := evaluateFindingCandidate(ywhCand, nil); r.Verdict != "quarantine" {
		t.Fatalf("expected YesWeHack Medium IDOR to quarantine when only High+ allowed, got %+v", r)
	}
}

func TestChainEnablerP4AndVulnClassPrecedence(t *testing.T) {
	// Explicit vulnclass "idor" must win over summary words like "no xss" or "header".
	if dim := inferFindingDimension("idor", "Datablock takeover", "Cross-account UUID write; no xss or ssrf observed"); dim != dimAuthz {
		t.Fatalf("expected dimAuthz for explicit idor vulnclass, got %q", dim)
	}
	if !isChainEnablerDim(dimAuthz) {
		t.Fatal("expected dimAuthz to be a valid P4->P1 chain enabler dimension")
	}
	if title, detail := chainNext(dimAuthz); !strings.Contains(title+" "+detail, "UUID") {
		t.Fatalf("expected dimAuthz chainNext guidance to include UUID/ID leak hunting, got title=%q detail=%q", title, detail)
	}
}

func TestWorkerAndPlannerBudgetResolver(t *testing.T) {
	wk := NewWorker(nil, "m", "", nil, 0, 50)
	wk.SetRunTimeout(3600 * 1e9)
	wk.SetBudgetResolver(func(agentKey string) (int, time.Duration) {
		if agentKey == "worker_recon" {
			return 0, 7200 * time.Second
		}
		return 100, 3600 * time.Second
	})
	if mt, dur := wk.resolveBudget("worker_recon"); mt != 0 || dur != 7200*time.Second {
		t.Fatalf("worker_recon budget = (%d, %v), want (0, 2h)", mt, dur)
	}
	if mt, dur := wk.resolveBudget("worker"); mt != 100 || dur != 3600*time.Second {
		t.Fatalf("worker budget = (%d, %v), want (100, 1h)", mt, dur)
	}

	pl := NewPlanner(nil, "m", "", nil, 0, 40)
	pl.SetRunTimeout(3600 * time.Second)
	if mt, dur := pl.resolveBudget(); mt != 40 || dur != 3600*time.Second {
		t.Fatalf("planner budget = (%d, %v), want (40, 1h)", mt, dur)
	}
}

func TestLookupPlatformTaxonomyTool(t *testing.T) {
	ts := NewToolSet(nil, "worker_recon")
	bcProf := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		StrictTaxonomy:            true,
	}
	_ = bcProf.Normalize()
	ts.SetProgramProfile(bcProf)

	tool := ts.lookupPlatformTaxonomy()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"query":"IDOR","limit":15}`), nil)
	if err != nil {
		t.Fatalf("lookup_platform_taxonomy error: %v", err)
	}
	if res.IsError {
		t.Fatalf("lookup_platform_taxonomy returned tool error: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, `"scoring_mode":"taxonomy_priority"`) {
		t.Fatalf("expected taxonomy_priority scoring_mode in tool output, got:\n%s", out)
	}
	if !strings.Contains(out, `[ALLOWED]`) || !strings.Contains(out, `[DISALLOWED]`) {
		t.Fatalf("expected both [ALLOWED] and [DISALLOWED] tags in tool output, got:\n%s", out)
	}
}

func TestRenderReporterTaxonomyBlock_RespectsSelectedCategories(t *testing.T) {
	ywh := &db.ProgramProfile{
		Platform:                  "yeswehack",
		Handle:                    "demo-ywh",
		AllowedTaxonomyCategories: []string{"A"},
		StrictTaxonomy:            true,
	}
	block := RenderReporterTaxonomyBlock(ywh)
	if !strings.Contains(block, "IDOR (Insecure Direct Object Reference) — CWE-639") {
		t.Fatalf("expected Category A entry in YesWeHack block, got:\n%s", block)
	}
	if strings.Contains(block, "SQL Injection — CWE-89") {
		t.Fatalf("Category E entry must NOT appear when only Category A is selected")
	}
	if !strings.Contains(block, "GraphQL Mutation") || !strings.Contains(block, "CVSS:3.1") {
		t.Fatalf("expected YesWeHack Vulnerable Part dropdown and CVSS 3.1 guidance in block")
	}

	inti := &db.ProgramProfile{
		Platform:                  "intigriti",
		Handle:                    "demo-intigriti",
		AllowedTaxonomyCategories: []string{"Broken Authentication"},
		StrictTaxonomy:            true,
	}
	intiBlock := RenderReporterTaxonomyBlock(inti)
	if !strings.Contains(intiBlock, "CAPEC-115 Authentication Bypass (Broken Authentication)") {
		t.Fatalf("expected Broken Authentication entry in Intigriti block, got:\n%s", intiBlock)
	}
	if strings.Contains(intiBlock, "CWE-79 Stored Cross-Site Scripting (Cross site scripting)") {
		t.Fatalf("unselected Cross site scripting entry must NOT appear in Intigriti block")
	}
	if !strings.Contains(intiBlock, "Exceptional (9.5 - 10.0)") || !strings.Contains(intiBlock, "Critical (9.0 - 9.4)") || !strings.Contains(intiBlock, "CVSS:3.1") {
		t.Fatalf("expected Intigriti CVSS 3.1 and Severity Selector bands in block, got:\n%s", intiBlock)
	}
}
