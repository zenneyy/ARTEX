package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcessJailSandbox_Lifecycle(t *testing.T) {
	cfg := SandboxConfig{
		ID:      "test_jail_1",
		Timeout: 5 * time.Second,
	}
	sbx, err := NewProcessJailSandbox(cfg)
	if err != nil {
		t.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sbx.Cleanup()

	// Verify ID and Backend
	if sbx.ID() != "test_jail_1" {
		t.Errorf("ID mismatch: got %s", sbx.ID())
	}
	if sbx.Backend() != BackendProcessJail {
		t.Errorf("Backend mismatch: got %s", sbx.Backend())
	}

	// Test Write and Read file inside sandbox
	testData := []byte("secret_payload_content_12345")
	if err := sbx.WriteFile("payloads/test.bin", testData, 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	readBack, err := sbx.ReadFile("payloads/test.bin")
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(readBack) != string(testData) {
		t.Errorf("ReadFile mismatch: got %q, want %q", readBack, testData)
	}

	// Test Path Traversal Escape Prevention
	if err := sbx.WriteFile("../../escaped.txt", []byte("leak"), 0o644); err == nil {
		t.Error("Expected error for directory traversal path")
	}

	// Test Cleanup
	workDir := sbx.WorkDir()
	if err := sbx.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Errorf("WorkDir was not removed on cleanup: %s", workDir)
	}
}

func TestProcessJailSandbox_Execute(t *testing.T) {
	cfg := SandboxConfig{
		ID:      "test_exec_1",
		Timeout: 10 * time.Second,
	}
	sbx, err := NewProcessJailSandbox(cfg)
	if err != nil {
		t.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sbx.Cleanup()

	ctx := context.Background()
	res, err := sbx.Execute(ctx, []string{"python", "-c", "print('sandbox_stdout_ok')"}, nil, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if res.ExitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", res.ExitCode)
	}
	if !strings.Contains(string(res.Stdout), "sandbox_stdout_ok") {
		t.Errorf("Expected stdout to contain 'sandbox_stdout_ok', got %q", res.Stdout)
	}
	if res.TimedOut {
		t.Error("Execution should not have timed out")
	}
}

func TestProcessJailSandbox_EnvironmentScrubbing(t *testing.T) {
	// Inject a simulated sensitive host environment variable
	os.Setenv("ARTEX_TOP_SECRET_API_KEY", "sensitive_super_token_xyz")
	defer os.Unsetenv("ARTEX_TOP_SECRET_API_KEY")

	cfg := SandboxConfig{
		ID:      "test_env_1",
		Timeout: 5 * time.Second,
	}
	sbx, err := NewProcessJailSandbox(cfg)
	if err != nil {
		t.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sbx.Cleanup()

	ctx := context.Background()
	res, err := sbx.Execute(ctx, []string{"python", "-c", "import os; print('ENV_KEYS:', list(os.environ.keys()))"}, nil, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	stdoutStr := string(res.Stdout)
	if strings.Contains(stdoutStr, "ARTEX_TOP_SECRET_API_KEY") {
		t.Errorf("Security violation: sensitive environment variable leaked into sandbox! Output: %s", stdoutStr)
	}
}

func TestProcessJailSandbox_TimeoutWatchdog(t *testing.T) {
	cfg := SandboxConfig{
		ID:      "test_timeout_1",
		Timeout: 800 * time.Millisecond,
	}
	sbx, err := NewProcessJailSandbox(cfg)
	if err != nil {
		t.Fatalf("Failed to create sandbox: %v", err)
	}
	defer sbx.Cleanup()

	ctx := context.Background()
	// Attempt to sleep for 5 seconds (exceeds 800ms timeout)
	pyExe := "python3"
	if _, lerr := exec.LookPath(pyExe); lerr != nil {
		pyExe = "python"
	}
	start := time.Now()
	res, _ := sbx.Execute(ctx, []string{pyExe, "-c", "import time; time.sleep(5)"}, nil, nil)
	duration := time.Since(start)

	if duration > 3*time.Second {
		t.Errorf("Watchdog did not kill process promptly: took %v", duration)
	}
	if res == nil || !res.TimedOut {
		t.Fatalf("Expected non-nil res with TimedOut=true, got %+v", res)
	}
}

func TestSandboxManager_Lifecycle(t *testing.T) {
	mgr := NewSandboxManager()

	backends := mgr.AvailableBackends()
	if len(backends) == 0 {
		t.Fatal("Expected at least one available backend")
	}

	foundProcessJail := false
	for _, b := range backends {
		if b == BackendProcessJail {
			foundProcessJail = true
		}
	}
	if !foundProcessJail {
		t.Error("ProcessJail should always be an available backend")
	}

	// Create a sandbox
	sbx, err := mgr.CreateSandbox(SandboxConfig{Backend: BackendProcessJail})
	if err != nil {
		t.Fatalf("CreateSandbox failed: %v", err)
	}

	if mgr.ActiveCount() != 1 {
		t.Errorf("Expected active count 1, got %d", mgr.ActiveCount())
	}

	// Retrieve
	retrieved, ok := mgr.GetSandbox(sbx.ID())
	if !ok || retrieved.ID() != sbx.ID() {
		t.Fatal("Failed to retrieve active sandbox")
	}

	// Destroy
	if err := mgr.DestroySandbox(sbx.ID()); err != nil {
		t.Fatalf("DestroySandbox failed: %v", err)
	}
	if mgr.ActiveCount() != 0 {
		t.Errorf("Expected active count 0, got %d", mgr.ActiveCount())
	}
}

func TestPoVVerifier_SuccessExit0(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)

	// Create a temporary mock PoV script that exits with 0 (Standard CRS Oracle Contract)
	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "exploit_pov.py")
	povCode := `import sys
print("[+] Target exploitation confirmed!")
sys.exit(0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	req := VerificationRequest{
		PoVScript:         povFile,
		ExpectedVulnClass: "CODE_EXECUTION",
		TimeoutSec:        5,
		Backend:           string(BackendProcessJail),
	}

	receipt, err := verifier.Verify(ctx, req)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if !receipt.Verified {
		t.Errorf("Expected Verified=true, got %+v", receipt)
	}
	if receipt.OracleStatus != "SUCCESS" {
		t.Errorf("Expected OracleStatus=SUCCESS, got %s", receipt.OracleStatus)
	}
	if receipt.ExitCode != 0 {
		t.Errorf("Expected ExitCode=0, got %d", receipt.ExitCode)
	}
	if receipt.ReceiptID == "" || !strings.HasPrefix(receipt.ReceiptID, "rcpt_") {
		t.Errorf("Invalid ReceiptID: %s", receipt.ReceiptID)
	}
	if receipt.PoVHash == "" {
		t.Error("Missing PoVHash in receipt")
	}
}

func TestPoVVerifier_SuccessASanCrash(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)

	// Create a mock PoV script that simulates an AddressSanitizer crash output
	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "trigger_asan.py")
	povCode := `import sys
sys.stderr.write("==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n")
sys.stderr.write("WRITE of size 8 at 0x602000000010 thread T0\n")
sys.stderr.write("SUMMARY: AddressSanitizer: heap-buffer-overflow src/parser.c:42:10 in parse\n")
sys.exit(1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	req := VerificationRequest{
		PoVScript:         povFile,
		ExpectedVulnClass: "MEMORY_CORRUPTION",
		TimeoutSec:        5,
		Backend:           string(BackendProcessJail),
	}

	receipt, err := verifier.Verify(ctx, req)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if !receipt.Verified {
		t.Errorf("Expected Verified=true for ASan crash, got %+v", receipt)
	}
	if receipt.CrashType != "heap-buffer-overflow" {
		t.Errorf("Expected CrashType=heap-buffer-overflow, got %s", receipt.CrashType)
	}
	if receipt.FaultAddress != "0x602000000010" {
		t.Errorf("Expected FaultAddress=0x602000000010, got %s", receipt.FaultAddress)
	}
}

func TestPoVVerifier_ExploitFailed(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)

	// Mock PoV that simply fails with Exit 1 and normal output
	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "failed_exploit.py")
	povCode := `import sys
print("[-] Payload rejected by WAF/filter")
sys.exit(1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	req := VerificationRequest{
		PoVScript:         povFile,
		ExpectedVulnClass: "AUTH_BYPASS",
		TimeoutSec:        5,
		Backend:           string(BackendProcessJail),
	}

	receipt, err := verifier.Verify(ctx, req)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if receipt.Verified {
		t.Errorf("Expected Verified=false for failed exploit, got %+v", receipt)
	}
	if receipt.OracleStatus != "EXPLOIT_FAILED" {
		t.Errorf("Expected OracleStatus=EXPLOIT_FAILED, got %s", receipt.OracleStatus)
	}
}

func TestPoVVerifier_MultiTrialDeterministic(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)

	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "deterministic_pov.py")
	povCode := `import sys
# Consistently exits 0 (breach confirmed)
sys.exit(0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	req := VerificationRequest{
		PoVScript:           povFile,
		ExpectedVulnClass:   "MEMORY_CORRUPTION",
		TimeoutSec:          5,
		Backend:             string(BackendProcessJail),
		Trials:              5,
		RequiredSuccessRate: 0.90,
	}

	receipt, err := verifier.Verify(ctx, req)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if !receipt.Verified {
		t.Errorf("Expected Verified=true, got %+v", receipt)
	}
	if !receipt.IsDeterministic {
		t.Errorf("Expected IsDeterministic=true")
	}
	if receipt.SuccessCount != 5 || receipt.Trials != 5 || receipt.SuccessRate != 1.0 {
		t.Errorf("Unexpected statistical results: count=%d, trials=%d, rate=%.2f", receipt.SuccessCount, receipt.Trials, receipt.SuccessRate)
	}
}

func TestPoVVerifier_MultiTrialFlaky(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)

	tmpDir := t.TempDir()
	// Counter file to simulate flaky exploit succeeding only on odd runs
	stateFile := filepath.Join(tmpDir, "state.txt")
	_ = os.WriteFile(stateFile, []byte("0"), 0o644)

	povFile := filepath.Join(tmpDir, "flaky_pov.py")
	// Python script that reads state, increments, and exits 0 on even, 1 on odd (50% failure rate)
	povCode := fmt.Sprintf(`import sys, os
state_file = %q
val = 0
if os.path.exists(state_file):
    try:
        with open(state_file, 'r') as f:
            val = int(f.read().strip())
    except:
        val = 0
val += 1
with open(state_file, 'w') as f:
    f.write(str(val))

if val %% 2 == 0:
    sys.exit(0) # Success 50%%
else:
    sys.exit(1) # Fail 50%%
`, stateFile)

	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	req := VerificationRequest{
		PoVScript:           povFile,
		ExpectedVulnClass:   "MEMORY_CORRUPTION",
		TimeoutSec:          5,
		Backend:             string(BackendProcessJail),
		Trials:              4,
		RequiredSuccessRate: 0.90,
	}

	receipt, err := verifier.Verify(ctx, req)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if receipt.Verified {
		t.Errorf("Expected Verified=false for flaky exploit, got %+v", receipt)
	}
	if receipt.OracleStatus != "FLAKY_POV" {
		t.Errorf("Expected OracleStatus=FLAKY_POV, got %s", receipt.OracleStatus)
	}
	if receipt.IsDeterministic {
		t.Errorf("Expected IsDeterministic=false")
	}
}

func TestPoVVerifier_SetsVerifyTargetEnvVar(t *testing.T) {
	mgr := NewSandboxManager()
	verifier := NewPoVVerifier(mgr)
	tmpDir := t.TempDir()

	targetBin := filepath.Join(tmpDir, "target_bin_orig")
	if err := os.WriteFile(targetBin, []byte("dummy_bin_payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	povFile := filepath.Join(tmpDir, "check_verify_target.py")
	povCode := `import os, sys
vt = os.environ.get("ARTEX_VERIFY_TARGET", "")
assert vt and os.path.exists(vt), f"missing ARTEX_VERIFY_TARGET: {vt}"
sys.exit(0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	receipt, err := verifier.Verify(context.Background(), VerificationRequest{
		TargetBinary:      targetBin,
		PoVScript:         povFile,
		ExpectedVulnClass: "MEMORY_CORRUPTION",
		TimeoutSec:        5,
		Backend:           string(BackendProcessJail),
		Trials:            1,
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if !receipt.Verified || receipt.OracleStatus != "SUCCESS" {
		t.Fatalf("expected PoV script to observe staged ARTEX_VERIFY_TARGET, got %+v", receipt)
	}
}
