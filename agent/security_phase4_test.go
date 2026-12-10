package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestPhase4_PocScaffold_SafeAgainstPythonInjectionAndTraversal(t *testing.T) {
	tmpDir := t.TempDir()
	ts := NewToolSet(nil, "")
	tool := ts.pocScaffold()

	pp := guard.DefaultTaskPathPolicy(tmpDir, tmpDir, "", "", "")
	ctx := guard.WithPathPolicy(context.Background(), pp)

	// 1. Traversal outside allowed write roots must be blocked
	badIn, _ := json.Marshal(map[string]any{
		"vuln_class":       "sqli",
		"target_url":       "http://127.0.0.1:8080/login",
		"success_criteria": "admin",
		"script_name":      "../../escape_evil.py",
		"auto_verify":      false,
	})
	badRes, err := tool.Call(ctx, badIn, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !badRes.IsError {
		t.Fatalf("expected traversal script_name to be rejected, got: %s", badRes.Flatten())
	}

	// 2. Triple-quote & newline breakout attempt must be safely encoded (no code injection)
	evilPayload := `x"""` + "\n" + `import os; os.system("echo PWNED")` + "\n" + `"""`
	evilCriteria := `""" + str(eval("1+1")) + """`
	scriptPath := filepath.Join(tmpDir, "safe_poc.py")
	okIn, _ := json.Marshal(map[string]any{
		"vuln_class":       "sqli",
		"target_url":       "https://example.com/api?q=1",
		"method":           "POST",
		"payload":          evilPayload,
		"success_criteria": evilCriteria,
		"script_name":      scriptPath,
		"auto_verify":      false,
	})
	okRes, err := tool.Call(ctx, okIn, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if okRes.IsError {
		t.Fatalf("expected confined safe_poc.py to succeed, got: %s", okRes.Flatten())
	}
	codeBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read generated poc: %v", err)
	}
	code := string(codeBytes)
	if !strings.Contains(code, "CONFIG_B64 = ") || strings.Contains(code, "os.system(\"echo PWNED\")") || strings.Contains(code, "\nprint('INJECTED')") {
		t.Fatalf("PoC scaffold left unescaped injection payload in source:\n%s", code)
	}
}

func TestPhase4_ReportGenerateSARIF_NoFabricatedSampleFindings(t *testing.T) {
	tmpDir := t.TempDir()
	sarifPath := filepath.Join(tmpDir, "empty.sarif.json")
	ts := NewToolSet(nil, "")
	res, err := ts.reportGenerateSARIF().Call(context.Background(), json.RawMessage(`{"out_path":`+jsonString(sarifPath)+`}`), nil)
	if err != nil {
		t.Fatalf("report_generate_sarif err: %v", err)
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("expected SARIF output %s (res=%s): %v", sarifPath, res.Flatten(), err)
	}
	if strings.Contains(string(raw), "ARTEX-SAMPLE-001") {
		t.Fatalf("SARIF report fabricated synthetic ARTEX-SAMPLE-001 finding:\n%s", string(raw))
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
