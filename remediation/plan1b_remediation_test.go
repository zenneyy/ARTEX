package remediation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestPlan1B_BenchmarkDefaultsAndPoVFeedbackContract(t *testing.T) {
	if DefaultBenchmarkIterations != 10 {
		t.Fatalf("expected DefaultBenchmarkIterations=10, got %d", DefaultBenchmarkIterations)
	}
	if DefaultBenchmarkCPUPct != 5.0 || DefaultBenchmarkRSSPct != 10.0 {
		t.Fatalf("expected 5.0%%/10.0%% CPU/RSS defaults, got %.1f%%/%.1f%%", DefaultBenchmarkCPUPct, DefaultBenchmarkRSSPct)
	}

	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "vuln.c")
	srcCode := `#include <string.h>
int handle_pkt(const char *src, size_t n) {
    char buf[32];
    if (n > 0) {
        memcpy(buf, src, n);
    }
    return 0;
cleanup:
    return -1;
}
`
	if err := os.WriteFile(srcFile, []byte(srcCode), 0o644); err != nil {
		t.Fatal(err)
	}
	traceFile := filepath.Join(tmpDir, "feedback.txt")
	feedback := "=== PREVIOUS REPAIR ITERATION FAILURE DIAGNOSTICS ===\nPOV_STILL_EXPLOITABLE_OR_UNVERIFIED (EXPLOIT_SUCCESS):\nPoV ExitCode: 0, Status: EXPLOIT_SUCCESS, Verified: true\n"
	if err := os.WriteFile(traceFile, []byte(feedback), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := NewRemediationEngine(nil)
	res, err := eng.SynthesizePatch(context.Background(), srcFile, 5, "heap-buffer-overflow", traceFile, tmpDir, false)
	if err != nil {
		t.Fatalf("SynthesizePatch failed: %v", err)
	}
	if fp, _ := res["feedback_parsed"].(bool); !fp {
		t.Fatalf("expected feedback_parsed=true, got %+v", res)
	}
	diff, _ := res["unified_diff"].(string)
	if diff == "" || !containsSubstr(diff, "goto cleanup;") {
		t.Fatalf("expected POV_STILL_EXPLOITABLE_OR_UNVERIFIED to trigger goto cleanup repair, got diff:\n%s", diff)
	}

	// Verify patch_benchmark_gate.py emits rss_measured boolean explicitly even on missing binary
	scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "patch_benchmark_gate.py")
	out, execErr := sandbox.RunToolExec(context.Background(), sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    []string{scriptPath, "--unpatched", filepath.Join(tmpDir, "missing_u"), "--patched", filepath.Join(tmpDir, "missing_p")},
	})
	if execErr != nil {
		t.Fatalf("patch_benchmark_gate.py failed: %v (%s)", execErr, string(out))
	}
	var benchMap map[string]any
	if err := json.Unmarshal(out, &benchMap); err != nil {
		t.Fatalf("invalid benchmark json: %v (%s)", err, string(out))
	}
	if _, hasKey := benchMap["rss_measured"]; !hasKey {
		t.Fatalf("expected rss_measured field in benchmark output, got %+v", benchMap)
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexString(s, sub) >= 0)
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
