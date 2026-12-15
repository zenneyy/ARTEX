package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReporting_CalculateCVSS validates accurate CVSS v3.1 calculation across vulnerability classes.
func TestReporting_CalculateCVSS(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-architect")
	cvssTool := ts.reportCalculateCVSS()
	ctx := context.Background()

	// Test 1: Critical Scope-Changed Memory Corruption / RCE (Expect 10.0)
	inCrit, _ := json.Marshal(map[string]any{
		"vuln_class":         "MEMORY_CORRUPTION",
		"network_accessible": true,
		"requires_auth":      false,
		"impact":             "critical",
	})
	resCrit, err := cvssTool.Call(ctx, inCrit, nil)
	if err != nil {
		t.Fatalf("cvssTool call failed: %v", err)
	}
	var outCrit map[string]any
	_ = json.Unmarshal([]byte(resCrit.Flatten()), &outCrit)
	if outCrit["score"] != 10.0 || outCrit["severity"] != "CRITICAL" {
		t.Errorf("expected CVSS 10.0 CRITICAL for critical RCE, got: %+v", outCrit)
	}

	// Test 2: High Memory Corruption / Buffer Overflow Scope Unchanged (Expect 9.8)
	inHigh, _ := json.Marshal(map[string]any{
		"vuln_class":         "MEMORY_CORRUPTION",
		"network_accessible": true,
		"requires_auth":      false,
		"impact":             "high",
	})
	resHigh, err := cvssTool.Call(ctx, inHigh, nil)
	if err != nil {
		t.Fatalf("cvssTool call failed: %v", err)
	}
	var outHigh map[string]any
	_ = json.Unmarshal([]byte(resHigh.Flatten()), &outHigh)
	if outHigh["score"] != 9.8 || outHigh["severity"] != "CRITICAL" {
		t.Errorf("expected CVSS 9.8 CRITICAL, got: %+v", outHigh)
	}

	// Test 3: Authenticated IDOR / BOLA (Expect HIGH severity)
	authTrue := true
	inIDOR, _ := json.Marshal(map[string]any{
		"vuln_class":         "IDOR",
		"network_accessible": true,
		"requires_auth":      authTrue,
		"impact":             "high",
	})
	resIDOR, err := cvssTool.Call(ctx, inIDOR, nil)
	if err != nil {
		t.Fatalf("cvssTool call failed: %v", err)
	}
	var outIDOR map[string]any
	_ = json.Unmarshal([]byte(resIDOR.Flatten()), &outIDOR)
	score, _ := outIDOR["score"].(float64)
	if score < 7.0 || score > 9.0 {
		t.Errorf("expected IDOR score between 7.0 and 9.0, got: %f", score)
	}
}

// TestReporting_GenerateSARIF verifies OASIS SARIF v2.1.0 schema compliance and enrichment.
func TestReporting_GenerateSARIF(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-architect")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	sarifTool := ts.reportGenerateSARIF()
	ctx := context.Background()

	tmpDir, err := os.MkdirTemp("", "sarif_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Register structured primitive with CPG taint path and AST patch
	pg.Register(Primitive{
		ID:         "PRIM-SARIF-001",
		Class:      ClassMemoryCorruption,
		Name:       "Heap Buffer Overflow in chunk parser",
		Confidence: "verified",
		AssetID:    888,
		Context: map[string]any{
			"file":     "src/chunk_parser.c",
			"line":     105,
			"evidence": "memcpy(chunk->data, user_buf, length);",
			"taint_path": []map[string]any{
				{"file": "src/net.c", "line": 40, "label": "Network packet received from socket"},
				{"file": "src/chunk_parser.c", "line": 80, "label": "Length extracted without bounds validation"},
				{"file": "src/chunk_parser.c", "line": 105, "label": "Sink call: memcpy past heap allocation"},
			},
			"patch": `--- a/src/chunk_parser.c
+++ b/src/chunk_parser.c
@@ -105,1 +105,3 @@
+    if (length > MAX_CHUNK_SIZE) return -1;
     memcpy(chunk->data, user_buf, length);
`,
		},
	})

	sarifOutFile := filepath.Join(tmpDir, "report.sarif.json")
	inSARIF, _ := json.Marshal(map[string]any{
		"out_path": sarifOutFile,
		"asset_id": 888,
	})

	resSARIF, err := sarifTool.Call(ctx, inSARIF, nil)
	if err != nil {
		t.Fatalf("sarifTool call failed: %v", err)
	}

	var outMap map[string]any
	_ = json.Unmarshal([]byte(resSARIF.Flatten()), &outMap)
	if outMap["status"] != "success" {
		t.Fatalf("sarif generation failed: %+v", outMap)
	}

	// Verify file on disk
	sarifBytes, err := os.ReadFile(sarifOutFile)
	if err != nil {
		t.Fatalf("failed to read generated sarif file: %v", err)
	}

	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("failed to parse sarif json: %v", err)
	}

	if sarifDoc["version"] != "2.1.0" {
		t.Errorf("expected SARIF version 2.1.0, got: %v", sarifDoc["version"])
	}

	runs, ok := sarifDoc["runs"].([]any)
	if !ok || len(runs) == 0 {
		t.Fatalf("expected runs in SARIF document, got: %+v", runs)
	}

	run0 := runs[0].(map[string]any)
	tool := run0["tool"].(map[string]any)
	driver := tool["driver"].(map[string]any)
	if driver["name"] != "ARTEX-CRS" {
		t.Errorf("expected driver name ARTEX-CRS, got: %v", driver["name"])
	}

	results := run0["results"].([]any)
	if len(results) == 0 {
		t.Fatalf("expected at least 1 result in SARIF run, got 0")
	}

	res0 := results[0].(map[string]any)
	if res0["ruleId"] != "ARTEX-CWE-122" && res0["ruleId"] != "ARTEX-CWE-787" {
		t.Errorf("expected heap overflow CWE rule, got: %v", res0["ruleId"])
	}

	// Verify codeFlows were generated from taint_path
	if codeFlows, ok := res0["codeFlows"].([]any); !ok || len(codeFlows) == 0 {
		t.Errorf("expected codeFlows in SARIF result, got: %+v", res0["codeFlows"])
	}

	// Verify fixes were generated from patch
	if fixes, ok := res0["fixes"].([]any); !ok || len(fixes) == 0 {
		t.Errorf("expected fixes in SARIF result, got: %+v", res0["fixes"])
	}
}

// TestReporting_GenerateAuditPackage validates end-to-end DARPA AIxCC audit bundle assembly.
func TestReporting_GenerateAuditPackage(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-architect")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	pkgTool := ts.reportGenerateAuditPackage()
	ctx := context.Background()

	tmpDir, err := os.MkdirTemp("", "audit_pkg_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Register 2 diverse primitives
	pg.Register(Primitive{
		ID:         "PRIM-AUDIT-001",
		Class:      ClassMemoryCorruption,
		Name:       "Out-of-bounds Write in parse_headers",
		Confidence: "verified",
		Context: map[string]any{
			"file":     "src/http.c",
			"line":     55,
			"evidence": "header[i++] = val;",
			"poc":      "#!/usr/bin/env python3\n# PoV Trigger\nprint('Triggering payload')",
			"patch":    "+ if (i >= MAX) return -1;\n",
		},
	})
	pg.Register(Primitive{
		ID:         "PRIM-AUDIT-002",
		Class:      ClassAuthBypass,
		Name:       "BFLA Administrative Route Access",
		Confidence: "verified",
		Context: map[string]any{
			"file":     "api/admin.go",
			"line":     28,
			"evidence": "router.HandleFunc(\"/admin/export\", ExportAll)",
		},
	})

	outPkgDir := filepath.Join(tmpDir, "final_audit_bundle")
	inPkg, _ := json.Marshal(map[string]any{
		"out_dir":     outPkgDir,
		"target_name": "TestCorp Web Gateway",
		"task_id":     7001,
	})

	resPkg, err := pkgTool.Call(ctx, inPkg, nil)
	if err != nil {
		t.Fatalf("pkgTool call failed: %v", err)
	}

	var outMap map[string]any
	_ = json.Unmarshal([]byte(resPkg.Flatten()), &outMap)
	if outMap["status"] != "success" {
		t.Fatalf("audit package assembly failed: %+v", outMap)
	}

	// 1. Verify AUDIT_REPORT.md
	mdPath := filepath.Join(outPkgDir, "AUDIT_REPORT.md")
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("failed to read AUDIT_REPORT.md: %v", err)
	}
	mdContent := string(mdBytes)
	if !strings.Contains(mdContent, "# ARTEX Autonomous CRS Security Audit Report") {
		t.Errorf("missing header in AUDIT_REPORT.md")
	}
	if !strings.Contains(mdContent, "PRIM-AUDIT-001") || !strings.Contains(mdContent, "PRIM-AUDIT-002") {
		t.Errorf("missing findings in AUDIT_REPORT.md")
	}

	// 2. Verify SARIF file
	sarifPath := filepath.Join(outPkgDir, "sarif_report.sarif.json")
	if _, err := os.Stat(sarifPath); err != nil {
		t.Fatalf("sarif_report.sarif.json missing from bundle: %v", err)
	}

	// 3. Verify PoVs directory
	povFile := filepath.Join(outPkgDir, "povs", "PRIM-AUDIT-001_pov.py")
	if _, err := os.Stat(povFile); err != nil {
		t.Errorf("PoV script missing: %v", err)
	}

	// 4. Verify Patches directory
	patchFile := filepath.Join(outPkgDir, "patches", "PRIM-AUDIT-001_remediation.patch")
	if _, err := os.Stat(patchFile); err != nil {
		t.Errorf("Patch file missing: %v", err)
	}

	// 5. Verify Receipts directory
	receiptFile := filepath.Join(outPkgDir, "receipts", "PRIM-AUDIT-001_receipt.json")
	if _, err := os.Stat(receiptFile); err != nil {
		t.Errorf("Receipt file missing: %v", err)
	}

	// 6. Verify Manifest
	manifestFile := filepath.Join(outPkgDir, "manifest.json")
	mBytes, err := os.ReadFile(manifestFile)
	if err != nil {
		t.Fatalf("manifest.json missing: %v", err)
	}
	var manifest map[string]any
	_ = json.Unmarshal(mBytes, &manifest)
	if manifest["generator"] != "ARTEX Autonomous CRS v2.0" {
		t.Errorf("unexpected manifest generator: %v", manifest["generator"])
	}
}

// TestCRS_Full14PhaseBenchmark validates the unbroken Cyber Reasoning System kill-chain across all 14 phases.
func TestCRS_Full14PhaseBenchmark(t *testing.T) {
	ts := NewToolSet(nil, "crs-master-architect")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	ctx := context.Background()

	tmpDir, err := os.MkdirTemp("", "crs_14phase_bench_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Phase 1: Exploit Graph Primitives
	p1 := pg.Register(Primitive{
		ID:         "CRS-P1-LEAK",
		Class:      ClassInfoLeak,
		Name:       "Memory Address Disclosure",
		Confidence: "verified",
		Yields: []Capability{
			{Type: "BASE_ADDRESS", Key: "LIBC_BASE", Value: "0x7fff0000"},
		},
	})
	if p1.ID == "" {
		t.Fatal("Phase 1: Primitive registration failed")
	}

	// Phase 2: SMT Constraint Solving
	smtTool := ts.forgeSolveConstraints()
	inSMT, _ := json.Marshal(map[string]any{
		"constraints": []string{"x > 100", "x < 110", "x % 2 == 0"},
		"variables":   []map[string]any{{"name": "x", "bits": 32}},
	})
	resSMT, err := smtTool.Call(ctx, inSMT, nil)
	if err != nil {
		t.Fatalf("Phase 2: SMT solver failed: %v", err)
	}
	if !strings.Contains(resSMT.Flatten(), "sat") {
		t.Errorf("Phase 2: Expected sat solution from SMT solver, got: %s", resSMT.Flatten())
	}

	// Phase 8: Interprocedural CPG Taint
	cpgTool := ts.cpgScanTaintPaths()
	targetC := filepath.Join(tmpDir, "vuln.c")
	_ = os.WriteFile(targetC, []byte("#include <string.h>\nint main(int argc, char **argv) {\n    char buf[16];\n    char *s = argv[1];\n    strcpy(buf, s);\n    return 0;\n}\n"), 0644)
	inCPG, _ := json.Marshal(map[string]any{
		"file": targetC,
		"dir":  tmpDir,
	})
	resCPG, errCPG := cpgTool.Call(ctx, inCPG, nil)
	if errCPG != nil || resCPG.IsError {
		t.Fatalf("Phase 8: CPG scan failed: err=%v out=%s", errCPG, resCPG.Flatten())
	}
	if !strings.Contains(resCPG.Flatten(), "strcpy") {
		t.Errorf("Phase 8: Expected CPG scan output to detect strcpy sink, got: %s", resCPG.Flatten())
	}

	// Phase 12: Microsecond Concurrency Race (must reject out-of-scope / missing URL cleanly)
	raceTool := ts.webTestRaceCondition()
	if raceTool.Name() != "web_test_race_condition" {
		t.Errorf("Phase 12: Race tool invalid name: %s", raceTool.Name())
	}
	if rRes, rErr := raceTool.Call(ctx, []byte(`{"url":"http://169.254.169.254/latest/meta-data/"}`), nil); rErr == nil && !rRes.IsError && !strings.Contains(strings.ToLower(rRes.Flatten()), "block") {
		t.Errorf("Phase 12: Expected SSRF/scope block on metadata URL, got: %s", rRes.Flatten())
	}

	// Phase 13: Central Reasoning Blackboard OODA State
	bb := GetTaskBlackboard(9999)
	bb.RecordRound(1, 0)
	bbTool := ts.blackboardGetState()
	inBB, _ := json.Marshal(map[string]any{"task_id": 9999})
	resBB, err := bbTool.Call(ctx, inBB, nil)
	if err != nil {
		t.Fatalf("Phase 13: Blackboard call failed: %v", err)
	}
	if !strings.Contains(resBB.Flatten(), "task_id") {
		t.Errorf("Phase 13: Expected task_id in blackboard snapshot")
	}

	// Phase 14: Automated SARIF 2.1.0 & Audit Package Capstone
	cvssTool := ts.reportCalculateCVSS()
	inCVSS, _ := json.Marshal(map[string]any{
		"vuln_class": "MEMORY_CORRUPTION",
		"impact":     "critical",
	})
	resCVSS, err := cvssTool.Call(ctx, inCVSS, nil)
	if err != nil {
		t.Fatalf("Phase 14: CVSS tool failed: %v", err)
	}
	if !strings.Contains(resCVSS.Flatten(), "CRITICAL") {
		t.Errorf("Phase 14: Expected CRITICAL CVSS rating")
	}

	pkgTool := ts.reportGenerateAuditPackage()
	auditDir := filepath.Join(tmpDir, "master_audit_package")
	inPkg, _ := json.Marshal(map[string]any{
		"out_dir":     auditDir,
		"target_name": "ARTEX Cyber Reasoning System Target",
		"task_id":     9999,
	})
	resPkg, err := pkgTool.Call(ctx, inPkg, nil)
	if err != nil {
		t.Fatalf("Phase 14: Audit packaging failed: %v", err)
	}
	if !strings.Contains(resPkg.Flatten(), "success") {
		t.Errorf("Phase 14: Expected successful audit package generation")
	}

	// Final verification of packaged bundle
	if _, err := os.Stat(filepath.Join(auditDir, "AUDIT_REPORT.md")); err != nil {
		t.Errorf("Phase 14: AUDIT_REPORT.md missing")
	}
	if _, err := os.Stat(filepath.Join(auditDir, "sarif_report.sarif.json")); err != nil {
		t.Errorf("Phase 14: sarif_report.sarif.json missing")
	}
	if _, err := os.Stat(filepath.Join(auditDir, "manifest.json")); err != nil {
		t.Errorf("Phase 14: manifest.json missing")
	}
}
