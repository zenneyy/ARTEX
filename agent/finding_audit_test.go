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
