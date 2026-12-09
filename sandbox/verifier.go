package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	asanHeaderRe  = regexp.MustCompile(`ERROR:\s*(?:AddressSanitizer|ThreadSanitizer|MemorySanitizer|LeakSanitizer|UndefinedBehaviorSanitizer):\s*([\w\-]+)(?:\s+on\s+(?:unknown\s+)?address\s+(0x[0-9a-fA-F]+))?`)
	asanSummaryRe = regexp.MustCompile(`SUMMARY:\s*(?:AddressSanitizer|ThreadSanitizer|MemorySanitizer|LeakSanitizer|UndefinedBehaviorSanitizer):\s*([\w\-]+)`)
	ubsanLineRe   = regexp.MustCompile(`runtime error:\s*([^\r\n]+)`)
)

// VerificationRequest specifies parameters for an automated PoV verification run.
type VerificationRequest struct {
	TargetBinary        string  `json:"target_binary"`                  // Path to local target binary
	PoVScript           string  `json:"pov_script"`                     // Path to PoV python script or executable
	BenignInput         []byte  `json:"benign_input,omitempty"`         // Optional normal input for anti-flakiness baseline
	ExploitPayload      []byte  `json:"exploit_payload,omitempty"`      // Raw payload string/bytes
	Port                int     `json:"port"`                           // Target port if network service
	VerifyURL           string  `json:"verify_url,omitempty"`           // Optional HTTP/HTTPS target URL enabling networked PoV verification even when Port == 0
	DisableASLR         bool    `json:"disable_aslr,omitempty"`         // Optional explicit ASLR toggle (defaults to OS ASLR kept ON)
	TimeoutSec          int     `json:"timeout_sec"`                    // Execution watchdog timeout (default 15s)
	ExpectedVulnClass   string  `json:"expected_vuln_class"`            // e.g. "CODE_EXECUTION", "MEMORY_CORRUPTION"
	PrimitiveID         string  `json:"primitive_id,omitempty"`         // Target Primitive to verify & promote
	Backend             string  `json:"backend,omitempty"`              // Specific backend override (docker, wsl, process_jail)
	Trials              int     `json:"trials,omitempty"`               // Number of statistical trials (default 1, e.g. 5-10)
	RequiredSuccessRate float64 `json:"required_success_rate,omitempty"` // Required empirical trigger rate (default 0.90)
}

// VerificationReceipt represents cryptographic and technical proof of vulnerability verification.
type VerificationReceipt struct {
	ReceiptID           string   `json:"receipt_id"`
	Verified            bool     `json:"verified"`
	OracleStatus        string   `json:"oracle_status"` // SUCCESS, FLAKY_POV, BENIGN_FAILED_FLAKY, EXPLOIT_FAILED, TIMEOUT, EXECUTION_ERROR
	ExitCode            int      `json:"exit_code"`
	ExecutionDurationMs int64    `json:"execution_duration_ms"`
	CrashType           string   `json:"crash_type,omitempty"`
	FaultAddress        string   `json:"fault_address,omitempty"`
	TargetHash          string   `json:"target_hash"`
	PoVHash             string   `json:"pov_hash"`
	Trials              int      `json:"trials"`
	SuccessCount        int      `json:"success_count"`
	SuccessRate         float64  `json:"success_rate"`
	IsDeterministic     bool     `json:"is_deterministic"`
	TrialDurationsMs    []int64  `json:"trial_durations_ms,omitempty"`
	AvgDurationMs       int64    `json:"avg_duration_ms"`
	StdoutExcerpt       string   `json:"stdout_excerpt"`
	StderrExcerpt       string   `json:"stderr_excerpt"`
	VerifiedAt          string   `json:"verified_at"`
	BackendUsed         string   `json:"backend_used"`
}

// PoVVerifier executes candidate exploits inside ephemeral sandboxes under the DARPA AIxCC oracle contract.
type PoVVerifier struct {
	mgr *SandboxManager
}

// NewPoVVerifier creates a new PoVVerifier instance.
func NewPoVVerifier(mgr *SandboxManager) *PoVVerifier {
	if mgr == nil {
		mgr = NewSandboxManager()
	}
	return &PoVVerifier{mgr: mgr}
}

// Verify executes the full oracle pipeline against a candidate exploit.
// Supports multi-trial statistical execution to eliminate flaky PoVs (Trail of Bits Buttercup benchmark).
func (v *PoVVerifier) Verify(ctx context.Context, req VerificationRequest) (*VerificationReceipt, error) {
	trials := req.Trials
	if trials <= 0 {
		trials = 1
	}

	requiredRate := req.RequiredSuccessRate
	if requiredRate <= 0 {
		requiredRate = 0.90
	}

	receipt := &VerificationReceipt{
		VerifiedAt:          time.Now().UTC().Format(time.RFC3339),
		Trials:              trials,
		TrialDurationsMs:    make([]int64, 0, trials),
	}

	// 1. Calculate SHA-256 hashes of target and PoV
	if req.TargetBinary != "" {
		if data, err := os.ReadFile(req.TargetBinary); err == nil {
			sum := sha256.Sum256(data)
			receipt.TargetHash = hex.EncodeToString(sum[:])
		}
	}
	if req.PoVScript != "" {
		if data, err := os.ReadFile(req.PoVScript); err == nil {
			sum := sha256.Sum256(data)
			receipt.PoVHash = hex.EncodeToString(sum[:])
		}
	}

	// Generate deterministic Receipt ID from hashes
	hInput := fmt.Sprintf("%s:%s:%s:%d", receipt.TargetHash, receipt.PoVHash, req.ExpectedVulnClass, time.Now().UnixNano())
	rSum := sha256.Sum256([]byte(hInput))
	receipt.ReceiptID = "rcpt_" + hex.EncodeToString(rSum[:12])

	var totalDuration int64
	var lastStderr string
	var lastStdout string
	var lastExitCode int

	// Execute N independent trials with randomized per-trial memory/stack perturbation
	for t := 1; t <= trials; t++ {
		singleReceipt, err := v.verifySingleTrial(ctx, req, t)
		if err != nil {
			receipt.OracleStatus = "EXECUTION_ERROR"
			receipt.StderrExcerpt = err.Error()
			receipt.Verified = false
			return receipt, nil
		}

		receipt.BackendUsed = singleReceipt.BackendUsed
		receipt.TrialDurationsMs = append(receipt.TrialDurationsMs, singleReceipt.ExecutionDurationMs)
		totalDuration += singleReceipt.ExecutionDurationMs

		lastStdout = singleReceipt.StdoutExcerpt
		lastStderr = singleReceipt.StderrExcerpt
		lastExitCode = singleReceipt.ExitCode

		if singleReceipt.Verified {
			receipt.SuccessCount++
			if receipt.CrashType == "" && singleReceipt.CrashType != "" {
				receipt.CrashType = singleReceipt.CrashType
				receipt.FaultAddress = singleReceipt.FaultAddress
			}
		} else if singleReceipt.OracleStatus == "BENIGN_FAILED_FLAKY" {
			receipt.OracleStatus = "BENIGN_FAILED_FLAKY"
			receipt.Verified = false
			receipt.StderrExcerpt = singleReceipt.StderrExcerpt
			return receipt, nil
		}
	}

	receipt.StdoutExcerpt = lastStdout
	receipt.StderrExcerpt = lastStderr
	receipt.ExitCode = lastExitCode
	receipt.ExecutionDurationMs = totalDuration
	if trials > 0 {
		receipt.AvgDurationMs = totalDuration / int64(trials)
		receipt.SuccessRate = float64(receipt.SuccessCount) / float64(trials)
	}

	// Multi-trial evaluation
	if receipt.SuccessRate >= requiredRate {
		receipt.Verified = true
		receipt.IsDeterministic = true
		receipt.OracleStatus = "SUCCESS"
	} else if receipt.SuccessCount > 0 {
		// Exploited sometimes, but failed statistical determinism threshold -> Flaky!
		receipt.Verified = false
		receipt.IsDeterministic = false
		receipt.OracleStatus = "FLAKY_POV"
	} else {
		receipt.Verified = false
		receipt.IsDeterministic = false
		receipt.OracleStatus = "EXPLOIT_FAILED"
	}

	return receipt, nil
}

// verifySingleTrial runs an individual execution trial inside an isolated ephemeral sandbox.
func (v *PoVVerifier) verifySingleTrial(ctx context.Context, req VerificationRequest, trialIdx int) (*VerificationReceipt, error) {
	receipt := &VerificationReceipt{}

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	// 1. Provision Ephemeral Sandbox
	cfg := SandboxConfig{
		Backend:      BackendType(req.Backend),
		Timeout:      timeout,
		AllowNetwork: req.Port > 0 || strings.TrimSpace(req.VerifyURL) != "",
	}
	sbx, err := v.mgr.CreateSandbox(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to provision verification sandbox: %w", err)
	}
	defer func() {
		_ = v.mgr.DestroySandbox(sbx.ID())
	}()

	receipt.BackendUsed = string(sbx.Backend())

	// 1b. Build per-trial heap/stack jitter environment (preserves OS ASLR while varying stack & chunk state across trials)
	perturbByte := ((trialIdx * 37) % 251) + 1
	padLen := ((trialIdx * 113) % 4096) + 64
	trialEnv := []string{
		fmt.Sprintf("MALLOC_PERTURB_=%d", perturbByte),
		fmt.Sprintf("GLIBC_TUNABLES=glibc.malloc.perturb=%d", perturbByte),
		fmt.Sprintf("ARTEX_STACK_PAD=%s", strings.Repeat("A", padLen)),
		fmt.Sprintf("ARTEX_TRIAL_INDEX=%d", trialIdx),
	}
	if u := strings.TrimSpace(req.VerifyURL); u != "" {
		trialEnv = append(trialEnv, "ARTEX_VERIFY_URL="+u)
	}

	// 2. Stage files into sandbox. Remote/container backends (WSL, Docker) execute
	// with working directory already rooted at the staged workspace, so use relative
	// basenames and container-native interpreters rather than host Windows paths.
	remoteFS := sbx.Backend() == BackendWSL || sbx.Backend() == BackendDocker

	var targetInSandbox string
	if req.TargetBinary != "" {
		tData, err := os.ReadFile(req.TargetBinary)
		if err == nil {
			tName := filepath.Base(req.TargetBinary)
			_ = sbx.WriteFile(tName, tData, 0o755)
			if remoteFS {
				targetInSandbox = "./" + tName
			} else {
				targetInSandbox = filepath.Join(sbx.WorkDir(), tName)
			}
			trialEnv = append(trialEnv, "ARTEX_VERIFY_TARGET="+targetInSandbox)
		}
	}

	var povInSandbox string
	if req.PoVScript != "" {
		pData, err := os.ReadFile(req.PoVScript)
		if err == nil {
			pName := filepath.Base(req.PoVScript)
			_ = sbx.WriteFile(pName, pData, 0o755)
			if remoteFS {
				povInSandbox = pName
			} else {
				povInSandbox = filepath.Join(sbx.WorkDir(), pName)
			}
		}
	}

	// 3. Benign Baseline Control Test (runs BEFORE exploit assertion)
	if len(req.BenignInput) > 0 && targetInSandbox != "" {
		benignRes, err := sbx.Execute(ctx, []string{targetInSandbox}, trialEnv, req.BenignInput)
		benignStderr := ""
		if benignRes != nil {
			benignStderr = string(benignRes.Stderr)
		}
		if err != nil || benignRes == nil || benignRes.ExitCode != 0 || asanHeaderRe.MatchString(benignStderr) || asanSummaryRe.MatchString(benignStderr) || ubsanLineRe.MatchString(benignStderr) {
			receipt.OracleStatus = "BENIGN_FAILED_FLAKY"
			receipt.Verified = false
			receipt.StderrExcerpt = truncateOutput(benignStderr, 512)
			return receipt, nil
		}
	}

	// 4. Exploit Execution Test
	var execArgs []string
	usingPoVScript := false
	if povInSandbox != "" {
		usingPoVScript = true
		if strings.HasSuffix(povInSandbox, ".py") {
			pyBin := ResolvePythonBin()
			if remoteFS {
				pyBin = "python3"
			}
			execArgs = []string{pyBin, povInSandbox}
		} else {
			execArgs = []string{povInSandbox}
		}
	} else if targetInSandbox != "" && len(req.ExploitPayload) > 0 {
		execArgs = []string{targetInSandbox}
		if req.DisableASLR && (remoteFS || sbx.Backend() != BackendProcessJail) {
			execArgs = append([]string{"setarch", "x86_64", "-R"}, execArgs...)
		}
	} else {
		return nil, fmt.Errorf("must provide either PoVScript or TargetBinary with ExploitPayload")
	}

	start := time.Now()
	res, err := sbx.Execute(ctx, execArgs, trialEnv, req.ExploitPayload)
	receipt.ExecutionDurationMs = time.Since(start).Milliseconds()

	if err != nil {
		receipt.OracleStatus = "EXECUTION_ERROR"
		receipt.StderrExcerpt = err.Error()
		return receipt, nil
	}

	receipt.ExitCode = res.ExitCode
	receipt.StdoutExcerpt = truncateOutput(string(res.Stdout), 512)
	receipt.StderrExcerpt = truncateOutput(string(res.Stderr), 512)

	if res.TimedOut {
		receipt.OracleStatus = "TIMEOUT"
		receipt.Verified = false
		return receipt, nil
	}

	// 5. Oracle Contract Evaluation
	// Case A: Explicit PoV oracle script exited with Code 0 (never grant ExitCode==0 to unscripted native binaries)
	if usingPoVScript && res.ExitCode == 0 {
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	}

	// Case B: Sanitizer crash detection (ASan, TSan, MSan, LSan, UBSan)
	stderrStr := string(res.Stderr)
	stdoutStr := string(res.Stdout)
	if m := asanHeaderRe.FindStringSubmatch(stderrStr); len(m) >= 2 {
		receipt.CrashType = m[1]
		if len(m) >= 3 && m[2] != "" {
			receipt.FaultAddress = m[2]
		}
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	} else if sm := asanSummaryRe.FindStringSubmatch(stderrStr); len(sm) >= 2 {
		receipt.CrashType = sm[1]
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	} else if um := ubsanLineRe.FindStringSubmatch(stderrStr); len(um) >= 2 {
		receipt.CrashType = "ubsan:" + strings.TrimSpace(um[1])
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	}

	// Case C: Raw native binary terminated by fatal POSIX signal (SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE)
	if !usingPoVScript && (res.ExitCode >= 128 || res.ExitCode < 0) {
		receipt.CrashType = fmt.Sprintf("signal_exit_%d", res.ExitCode)
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	}
	if !usingPoVScript && (strings.Contains(stdoutStr, "[+] POV SUCCESS") || strings.Contains(stdoutStr, "ARTEX_POV_CONFIRMED")) {
		receipt.OracleStatus = "SUCCESS"
		receipt.Verified = true
		return receipt, nil
	}

	// Case D: Unverified or non-crashing execution
	receipt.OracleStatus = "EXPLOIT_FAILED"
	receipt.Verified = false
	return receipt, nil
}

func truncateOutput(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + " ... [truncated]"
}
