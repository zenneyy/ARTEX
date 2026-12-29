package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type mockFindingAuditor struct {
	rows        []*db.DBFinding
	lastStatus  string
	lastTriage  int64
	notifyState bool
}

func (m *mockFindingAuditor) GetFindingByIDOrNodeID(_ context.Context, idOrNodeID int64) (*db.DBFinding, error) {
	for _, f := range m.rows {
		if f.ID == idOrNodeID || (f.NodeID != nil && *f.NodeID == idOrNodeID) {
			return f, nil
		}
	}
	return nil, nil
}

func (m *mockFindingAuditor) ListFindingsByTask(_ context.Context, _ int64, _ int) ([]*db.DBFinding, error) {
	return m.rows, nil
}

func (m *mockFindingAuditor) SetFindingStatusWithNotify(_ context.Context, id int64, status string) (string, bool, bool, error) {
	for _, f := range m.rows {
		if f.ID == id {
			prev := f.Status
			f.Status = status
			m.lastTriage = id
			m.lastStatus = status
			return prev, true, m.notifyState, nil
		}
	}
	return "", false, false, nil
}

func TestFindingAuditAndTriageGates(t *testing.T) {
	nodeID := int64(202)
	existing := []*db.DBFinding{
		{
			ID:        101,
			NodeID:    &nodeID,
			VulnClass: "IDOR",
			Name:      "User profile IDOR",
			Severity:  "high",
			Summary:   "GET /api/users/2 leaks victim PII without authz",
			Evidence:  `HTTP/1.1 200 OK {"email":"victim@example.com"}`,
			AssetIDs:  []int64{7},
			Status:    db.FindingPending,
		},
	}
	aud := &mockFindingAuditor{rows: existing, notifyState: true}

	ts := NewToolSet(nil, "worker_exploit_architect")
	ts.SetTaskID(5)
	ts.SetFindingAuditor(aud)

	auditTool := ts.auditFinding()
	triageTool := ts.triageFinding()

	// 1. Placeholder evidence must be rejected
	resPlaceholder, err := auditTool.Call(context.Background(), json.RawMessage(`{"vulnclass":"XSS","severity":"high","summary":"Reflected XSS","evidence":"TBD"}`), nil)
	if err != nil || !strings.Contains(resPlaceholder.Flatten(), "reject_false_positive") {
		t.Fatalf("expected reject_false_positive for TBD evidence, got: err=%v out=%s", err, resPlaceholder.Flatten())
	}

	// 2. Concise genuine PoC proof (JWT alg:none / short IDOR JSON) must pass
	resConcise, err := auditTool.Call(context.Background(), json.RawMessage(`{"vulnclass":"Auth Bypass","severity":"high","summary":"JWT alg:none accepted","evidence":"alg:none status=200 OK","asset_ids":[9]}`), nil)
	if err != nil || !strings.Contains(resConcise.Flatten(), `"verdict":"pass"`) {
		t.Fatalf("expected pass for concise JWT alg:none PoC, got: err=%v out=%s", err, resConcise.Flatten())
	}

	// 2b. Concise native/binary crash proof (SIGABRT / ASan / CWE) must also pass
	resBinary, err := auditTool.Call(context.Background(), json.RawMessage(`{"vulnclass":"Memory Corruption","severity":"critical","summary":"Heap buffer overflow in parse_hdr","evidence":"AddressSanitizer: heap-buffer-overflow WRITE of size 8 (CWE-122)","asset_ids":[10]}`), nil)
	if err != nil || !strings.Contains(resBinary.Flatten(), `"verdict":"pass"`) {
		t.Fatalf("expected pass for concise ASan binary proof, got: err=%v out=%s", err, resBinary.Flatten())
	}

	// 3. Banner/version-only speculation must be flagged needs_verification
	resBanner, err := auditTool.Call(context.Background(), json.RawMessage(`{"vulnclass":"RCE","severity":"critical","summary":"Apache 2.4.49 appears to be vulnerable based on version match, not exploited","evidence":"Server banner match Apache/2.4.49 detected version, theoretical","asset_ids":[8]}`), nil)
	if err != nil || !strings.Contains(resBanner.Flatten(), `"verdict":"needs_verification"`) {
		t.Fatalf("expected needs_verification for banner-only claim, got: err=%v out=%s", err, resBanner.Flatten())
	}

	// 4. Duplicate detection against existing task finding
	resDup, err := auditTool.Call(context.Background(), json.RawMessage(`{"vulnclass":"IDOR","name":"User profile IDOR","severity":"high","summary":"GET /api/users/2 leaks victim PII without authz","evidence":"HTTP/1.1 200 OK {\"email\":\"victim@example.com\"}","asset_ids":[7]}`), nil)
	if err != nil || !strings.Contains(resDup.Flatten(), `"verdict":"duplicate"`) {
		t.Fatalf("expected duplicate verdict, got: err=%v out=%s", err, resDup.Flatten())
	}

	// 5. triage_finding accepts exploration node_id and invokes SetFindingStatusWithNotify
	resTriage, err := triageTool.Call(context.Background(), json.RawMessage(`{"finding_id":202,"status":"confirmed","reason":"Verified cross-account read via Repeater baseline vs proof replay"}`), nil)
	if err != nil || aud.lastTriage != 101 || aud.lastStatus != "confirmed" || !strings.Contains(resTriage.Flatten(), `"notified":true`) {
		t.Fatalf("expected triage via node_id=202 to resolve finding 101 & notify, got err=%v aud=%+v out=%s", err, aud, resTriage.Flatten())
	}
}

func TestCollectTaskFindings_OmitsTargetCForWebPrimitives(t *testing.T) {
	ts := NewToolSet(nil, "worker_recon")
	pg := ts.PrimitiveGraph()
	pg.Register(Primitive{
		ID:         "P-WEB-1",
		Class:      ClassSSRFPivot,
		Name:       "Blind Cloud SSRF",
		Confidence: "verified",
		Context:    map[string]any{"endpoint": "https://api.example.com/fetch"},
	})
	findings := ts.collectTaskFindings(context.Background(), 1, 0)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if _, hasFile := findings[0]["file"]; hasFile {
		t.Fatalf("web finding must not contain hardcoded src/target.c: %+v", findings[0])
	}
	if findings[0]["location"] != "https://api.example.com/fetch" {
		t.Fatalf("expected endpoint location preserved, got %+v", findings[0]["location"])
	}
}

func TestDeferredSystemPlacesBoundedSkillIndexInSystemZero(t *testing.T) {
	bigSkills := "## Available Skills\n" + strings.Repeat("- very-long-skill-entry-with-detail\n", 400)
	sys, boundary := deferredSystem("base system prompt", DeferredInfo{
		SkillIndexBlock: bigSkills,
		GlobalNames:     []string{"mcp__burp__send_http1_request"},
	})
	if len(sys) != 2 || boundary != 2 {
		t.Fatalf("expected 2 system segments with boundary=2, got len=%d boundary=%d", len(sys), boundary)
	}
	if !strings.Contains(sys[0], "## Available Skills") {
		t.Fatalf("expected SkillIndexBlock inside cacheable system[0], got: %s", sys[0])
	}
	if len([]rune(sys[0])) > maxSkillIndexRunes+200 {
		t.Fatalf("expected bounded skill index rune count inside system[0], got %d", len([]rune(sys[0])))
	}
}

func TestAuditFinding_ForwardsTaxonomyEntryAndStructuredProofs(t *testing.T) {
	ts := NewToolSet(nil, "worker_recon")
	ts.SetTaskID(501)
	ts.SetProgramProfile(&db.ProgramProfile{
		Platform:                  "bugcrowd",
		StrictTaxonomy:            true,
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{"critical", "high", "medium"},
	})
	auditTool := ts.auditFinding()

	// 1. fid == 0 must forward taxonomy_entry so strict_taxonomy passes and rep.Taxonomy is populated.
	resTax, err := auditTool.Call(context.Background(), json.RawMessage(`{
		"vulnclass":"IDOR",
		"name":"Cross-account email disclosure",
		"severity":"medium",
		"taxonomy_entry":"Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		"summary":"Account A reads Account B private email across sequential user_id=2 and user_id=3.",
		"evidence":"GET /api/profile?user_id=2 -> HTTP/1.1 200 OK {\"email\":\"bob@example.com\"}; GET /api/profile?user_id=3 -> HTTP/1.1 200 OK {\"email\":\"carol@example.com\"}"
	}`), nil)
	if err != nil {
		t.Fatalf("audit_finding error: %v", err)
	}
	flatTax := resTax.Flatten()
	if !strings.Contains(flatTax, `"verdict":"pass"`) || !strings.Contains(flatTax, `"taxonomy":{`) {
		t.Fatalf("expected pass with populated taxonomy when fid==0, got: %s", flatTax)
	}

	// 2. Structured differential, timing, and numeric state proofs pass hasConcreteProofSignal.
	for _, tc := range []struct {
		name     string
		evidence string
		summary  string
	}{
		{"diff", `baseline={"status":403} vs proof={"status":200,"diff":"admin panel"}`, "Auth bypass differential"},
		{"timing", `pg_sleep(5) payload elapsed=5140ms vs baseline=42ms`, "Time-based blind SQLi"},
		{"numeric_state", `Race transfer 10/10 succeeded; balance: 100 -> -400`, "Negative balance race condition"},
		{"non_200_http", `HTTP/1.1 302 Found Location: https://evil.example/cb?token=abc`, "Open redirect leaking token"},
	} {
		if !hasConcreteProofSignal(tc.evidence, tc.summary, nil) {
			t.Errorf("%s: expected hasConcreteProofSignal=true for %q", tc.name, tc.evidence)
		}
	}

	// 3. "not reproduced" must NOT clear speculative banner-only flag.
	if !isBannerOnlyHeuristic("Detected version Apache/2.4.49; not reproduced", "Banner match", nil) {
		t.Fatalf("expected 'not reproduced' banner-only evidence to remain flagged")
	}

	// 4. Exceptional severity missing header should require verification.
	repExc := evaluateFindingCandidate(findingAuditCandidate{
		VulnClass: "Missing Header",
		Name:      "Missing X-Frame-Options",
		Severity:  db.SeverityExceptional,
		Summary:   "Missing header on homepage",
		Evidence:  "HTTP/1.1 200 OK baseline diff: missing header admin",
	}, nil)
	if repExc.Verdict != "needs_verification" {
		t.Fatalf("expected exceptional missing header to return needs_verification, got %q", repExc.Verdict)
	}
}
