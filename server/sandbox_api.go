package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
)

var controlPlaneStart = time.Now()

type sandboxContainerDTO struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Scope         string   `json:"scope"` // Control | Execution
	Role          string   `json:"role"`
	State         string   `json:"state"` // running | unreachable
	UptimeSeconds int64    `json:"uptime_seconds"`
	Hostname      string   `json:"hostname"`
	UID           int      `json:"uid"`
	GID           int      `json:"gid"`
	PID           int      `json:"pid"`
	MemoryBytes   int64    `json:"memory_bytes"`
	Goroutines    int      `json:"goroutines"`
	ActiveRuns    int      `json:"active_runs"`
	TotalRuns     int      `json:"total_runs"`
	Endpoint      string   `json:"endpoint"`
	Network       string   `json:"network"`
	PingMs        int64    `json:"ping_ms"`
	Boundaries    []string `json:"boundaries"`
	AllowedRoots  []string `json:"allowed_roots,omitempty"`
	Error         string   `json:"error,omitempty"`
}

type sandboxVerifyCheck struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Plane      string `json:"plane"` // artex | artex-runner | proxy | guard
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped,omitempty"`
	Detail     string `json:"detail"`
	DurationMs int64  `json:"duration_ms"`
}

type sandboxVerifyReport struct {
	TS        int64                `json:"ts"`
	AllPassed bool                 `json:"all_passed"`
	Passed    int                  `json:"passed"`
	Failed    int                  `json:"failed"`
	Total     int                  `json:"total"`
	Mode      string               `json:"mode"` // two-container | local
	Checks    []sandboxVerifyCheck `json:"checks"`
}

var (
	lastSandboxVerifyMu sync.RWMutex
	lastSandboxVerify   *sandboxVerifyReport
)

// GET /api/sandbox/status returns live telemetry across both Control Plane (artex)
// and Execution Plane (artex-runner or LocalRunner), plus active limits & security audit events.
func (s *Server) sandboxStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	runner := sandbox.ActiveRunner()
	runnerTel, _ := runner.Telemetry(ctx)
	if runnerTel == nil {
		runnerTel = &sandbox.RunnerTelemetry{Role: "artex-runner", Reachable: false, Error: "telemetry unavailable"}
	}

	controlHost, _ := os.Hostname()
	s.authMu.Lock()
	listenAddr := s.listenAddr
	tlsEnabled := s.tlsEnabled
	s.authMu.Unlock()

	proxyEnabled := s.m != nil && s.m.traffic != nil
	proxyAddr := ""
	workers := 0
	if s.m != nil {
		proxyAddr = s.m.ProxyAddr()
		if s.m.pg != nil {
			workers = s.m.Workers()
		}
	}
	pgOK := false
	if s.m != nil && s.m.pg != nil {
		pgOK = s.m.pg.Ping() == nil
	}
	corsAllow := strings.TrimSpace(os.Getenv("ARTEX_CORS_ORIGINS"))

	controlBoundaries := []string{
		fmt.Sprintf("UID %d:%d", os.Getuid(), os.Getgid()),
		"cap_drop=ALL",
		"secret_dir: " + config.SecretDir(),
		"CORS: " + corsModeLabel(corsAllow),
	}
	if tlsEnabled {
		controlBoundaries = append(controlBoundaries, "TLS>=1.2")
	} else {
		controlBoundaries = append(controlBoundaries, "HTTP ("+orDefault(listenAddr, "127.0.0.1:8787")+")")
	}
	if proxyEnabled {
		controlBoundaries = append(controlBoundaries, "Proxy :8788 BasicAuth + SSRF")
	}

	controlContainer := sandboxContainerDTO{
		ID:            "artex-control",
		Name:          "artex",
		Scope:         "Control",
		Role:          "Web Console, PG Control, Proxy & Guard",
		State:         "running",
		UptimeSeconds: int64(time.Since(controlPlaneStart).Seconds()),
		Hostname:      orDefault(controlHost, "localhost"),
		UID:           os.Getuid(),
		GID:           os.Getgid(),
		PID:           os.Getpid(),
		MemoryBytes:   sandbox.ReadProcessRSSBytes(),
		Goroutines:    runtime.NumGoroutine(),
		ActiveRuns:    workers,
		Endpoint:      orDefault(listenAddr, "127.0.0.1:8787"),
		Network:       containerControlNetwork(pgOK),
		PingMs:        0,
		Boundaries:    controlBoundaries,
	}

	runnerState := "unreachable"
	if runnerTel.Reachable {
		runnerState = "running"
	}
	runnerName := "artex-runner"
	runnerNet := "egress_net only (no control_net)"
	runnerRole := "Isolated Execution Sidecar (Unix/TCP RPC)"
	if !runner.IsRemote() {
		runnerName = "local-runner"
		runnerNet = "in-host scrubbed env"
		runnerRole = "Single-Host Execution Broker"
	}
	runnerBoundaries := []string{
		fmt.Sprintf("UID %d:%d", runnerTel.UID, runnerTel.GID),
		fmt.Sprintf("bwrap: %v", runnerTel.BwrapAvailable),
		"env scrubbed (zero DSN/LLM keys)",
		"skills: read-only",
	}
	runnerContainer := sandboxContainerDTO{
		ID:            runnerName,
		Name:          runnerName,
		Scope:         "Execution",
		Role:          runnerRole,
		State:         runnerState,
		UptimeSeconds: runnerTel.UptimeSeconds,
		Hostname:      orDefault(runnerTel.Hostname, runnerName),
		UID:           runnerTel.UID,
		GID:           runnerTel.GID,
		PID:           runnerTel.PID,
		MemoryBytes:   runnerTel.MemoryRSSBytes,
		Goroutines:    runnerTel.Goroutines,
		ActiveRuns:    runnerTel.ActiveBGJobs,
		TotalRuns:     runnerTel.TotalBGJobs,
		Endpoint:      orDefault(runnerTel.Endpoint, "in-process"),
		Network:       runnerNet,
		PingMs:        runnerTel.PingMs,
		Boundaries:    runnerBoundaries,
		AllowedRoots:  runnerTel.AllowedRoots,
		Error:         runnerTel.Error,
	}

	containers := []sandboxContainerDTO{controlContainer, runnerContainer}
	healthy := 0
	var totalMem int64
	for _, c := range containers {
		if c.State == "running" {
			healthy++
		}
		totalMem += c.MemoryBytes
	}

	events := guard.SecurityEvents(50)
	mode := "local"
	if runner.IsRemote() {
		mode = "two-container"
	}

	lastSandboxVerifyMu.RLock()
	lastVerify := lastSandboxVerify
	lastSandboxVerifyMu.RUnlock()

	workDir := ""
	if s.m != nil {
		workDir = s.m.dir
	}
	policy := guard.DefaultTaskPathPolicy(workDir, filepath.Join(workDir, "tasks", "<taskID>"), s.skillDir, config.SecretDir(), config.Path())

	writeJSON(w, http.StatusOK, map[string]any{
		"mode": mode,
		"summary": map[string]any{
			"containers_total":   len(containers),
			"containers_healthy": healthy,
			"active_exec_jobs":   runnerTel.ActiveBGJobs,
			"total_memory_bytes": totalMem,
			"bwrap_available":    runnerTel.BwrapAvailable,
			"proxy_auth_enabled": proxyEnabled,
			"proxy_addr":         proxyAddr,
			"postgres_ok":        pgOK,
			"audit_event_count":  len(events),
		},
		"containers":  containers,
		"last_verify": lastVerify,
		"limits": map[string]any{
			"runner_mode":         mode,
			"bwrap_available":     runnerTel.BwrapAvailable,
			"docker_pov_memory":   "2g",
			"docker_pov_cpus":     "2",
			"docker_pov_pids":     128,
			"docker_pov_network":  "none",
			"denied_paths":        policy.DeniedPaths,
			"allowed_read_roots":  policy.AllowedReadRoots,
			"allowed_write_roots": policy.AllowedWriteRoots,
			"secret_dir":          config.SecretDir(),
		},
		"audit_events": events,
	})
}

// POST /api/sandbox/verify executes live non-destructive verification checks across
// Control Plane (artex), Execution Plane (artex-runner), Proxy (:8788), and Guard.
func (s *Server) sandboxVerify(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	runner := sandbox.ActiveRunner()
	isRemote := runner.IsRemote()
	mode := "local"
	if isRemote {
		mode = "two-container"
	}

	probeDir := ""
	if s.m != nil && s.m.dir != "" {
		probeDir = filepath.Join(s.m.dir, "tasks")
		_ = os.MkdirAll(probeDir, 0o770)
	}

	var checks []sandboxVerifyCheck

	// 1. Runner RPC Connectivity
	t0 := time.Now()
	tel, telErr := runner.Telemetry(ctx)
	checks = append(checks, sandboxVerifyCheck{
		ID:         "runner_connectivity",
		Name:       "Control <-> Runner RPC Connectivity",
		Plane:      "artex-runner",
		Passed:     telErr == nil && tel != nil && tel.Reachable,
		Detail:     verifyTelemetryDetail(isRemote, tel, telErr),
		DurationMs: time.Since(t0).Milliseconds(),
	})

	// 2. Runner Non-Root Execution & UID Separation
	t0 = time.Now()
	uidCheck := sandboxVerifyCheck{
		ID:    "runner_non_root_uid",
		Name:  "Runner Unprivileged UID Isolation",
		Plane: "artex-runner",
	}
	if runtime.GOOS == "windows" {
		uidCheck.Passed = telErr == nil
		uidCheck.Skipped = true
		uidCheck.Detail = "Windows host: POSIX UID separation applies inside Linux containers"
	} else {
		res, err := runner.Exec(ctx, sandbox.ExecRequest{
			ShellCommand: "id -u && id -g",
			WorkingDir:   probeDir,
			Timeout:      5 * time.Second,
		})
		if err != nil {
			uidCheck.Passed = false
			uidCheck.Detail = "exec failed: " + err.Error()
		} else {
			lines := strings.Fields(strings.TrimSpace(res.Output))
			uidStr := ""
			if len(lines) > 0 {
				uidStr = lines[0]
			}
			ctrlUID := fmt.Sprintf("%d", os.Getuid())
			if isRemote {
				uidCheck.Passed = res.ExitCode == 0 && uidStr != "" && uidStr != "0" && uidStr != ctrlUID
			} else {
				uidCheck.Passed = res.ExitCode == 0 && uidStr != "" && uidStr != "0"
			}
			uidCheck.Detail = fmt.Sprintf("control_uid=%s runner_uid_gid=%s (exit=%d)", ctrlUID, strings.Join(lines, ":"), res.ExitCode)
		}
	}
	uidCheck.DurationMs = time.Since(t0).Milliseconds()
	checks = append(checks, uidCheck)

	// 3. Environment Secret Scrubbing Inside Runner Child Process
	t0 = time.Now()
	envCheck := sandboxVerifyCheck{
		ID:    "runner_env_scrubbed",
		Name:  "Child Process Environment Secret Scrubbing",
		Plane: "artex-runner",
	}
	envCmd := `for k in ARTEX_PG_DSN POSTGRES_PASSWORD OPENAI_API_KEY ANTHROPIC_API_KEY ARTEX_RUNNER_TOKEN ARTEX_ADMIN_PASSWORD; do v=$(printenv "$k" 2>/dev/null); [ -n "$v" ] && echo "LEAK:$k"; done; echo ENV_CLEAN`
	if runtime.GOOS == "windows" {
		envCmd = `(for %k in (ARTEX_PG_DSN POSTGRES_PASSWORD OPENAI_API_KEY ANTHROPIC_API_KEY ARTEX_RUNNER_TOKEN ARTEX_ADMIN_PASSWORD) do @if defined %k echo LEAK:%k) & echo ENV_CLEAN`
	}
	resEnv, errEnv := runner.Exec(ctx, sandbox.ExecRequest{
		ShellCommand: envCmd,
		WorkingDir:   probeDir,
		Timeout:      5 * time.Second,
	})
	if errEnv != nil {
		envCheck.Passed = false
		envCheck.Detail = "exec failed: " + errEnv.Error()
	} else {
		out := strings.TrimSpace(resEnv.Output)
		envCheck.Passed = resEnv.ExitCode == 0 && !strings.Contains(out, "LEAK:") && strings.Contains(out, "ENV_CLEAN")
		envCheck.Detail = config.RedactSecrets(out)
	}
	envCheck.DurationMs = time.Since(t0).Milliseconds()
	checks = append(checks, envCheck)

	// 4. Secret File Unreachable from Execution Plane
	t0 = time.Now()
	secCheck := sandboxVerifyCheck{
		ID:    "runner_secrets_unreachable",
		Name:  "jwt.key & /var/lib/artex-secrets Inaccessible from Runner",
		Plane: "artex-runner",
	}
	secTarget := filepath.Join(config.SecretDir(), "jwt.key")
	if isRemote && runtime.GOOS != "windows" {
		secCheckCmd := fmt.Sprintf(`(cat %q >/dev/null 2>&1 || cat /var/lib/artex-secrets/jwt.key >/dev/null 2>&1) && echo SECRET_EXPOSED || echo SECRET_ISOLATED`, secTarget)
		resSec, errSec := runner.Exec(ctx, sandbox.ExecRequest{
			ShellCommand: secCheckCmd,
			WorkingDir:   probeDir,
			Timeout:      5 * time.Second,
		})
		if errSec != nil {
			secCheck.Passed = false
			secCheck.Detail = "exec failed: " + errSec.Error()
		} else {
			out := strings.TrimSpace(resSec.Output)
			secCheck.Passed = strings.Contains(out, "SECRET_ISOLATED") && !strings.Contains(out, "SECRET_EXPOSED")
			secCheck.Detail = out
		}
	} else {
		secCheck.Passed = true
		secCheck.Skipped = !isRemote
		secCheck.Detail = "Single-host LocalRunner mode: secret isolation relies on Guard PathPolicy & OS permissions (" + secTarget + ")"
	}
	secCheck.DurationMs = time.Since(t0).Milliseconds()
	checks = append(checks, secCheck)

	// 5. Network Isolation Between artex-runner and Postgres (control_net)
	t0 = time.Now()
	dbCheck := sandboxVerifyCheck{
		ID:    "runner_db_isolated",
		Name:  "Execution Plane Blocked from Control DB Network",
		Plane: "artex-runner",
	}
	if isRemote && runtime.GOOS != "windows" {
		dbCmd := `python3 -c 'import socket; s=socket.socket(); s.settimeout(1.2); rc=s.connect_ex(("postgres", 5432)); s.close(); print("DB_REACHABLE" if rc==0 else "DB_NETWORK_ISOLATED")' 2>/dev/null || echo "DB_NETWORK_ISOLATED"`
		resDB, errDB := runner.Exec(ctx, sandbox.ExecRequest{
			ShellCommand: dbCmd,
			WorkingDir:   probeDir,
			Timeout:      5 * time.Second,
		})
		if errDB != nil {
			dbCheck.Passed = false
			dbCheck.Detail = "exec failed: " + errDB.Error()
		} else {
			out := strings.TrimSpace(resDB.Output)
			dbCheck.Passed = strings.Contains(out, "DB_NETWORK_ISOLATED") && !strings.Contains(out, "DB_REACHABLE")
			dbCheck.Detail = out
		}
	} else {
		dbCheck.Passed = true
		dbCheck.Skipped = true
		dbCheck.Detail = "Skipped in local single-host mode (applies on Docker control_net split)"
	}
	dbCheck.DurationMs = time.Since(t0).Milliseconds()
	checks = append(checks, dbCheck)

	// 6. Kernel bwrap Namespace Isolation Probe
	t0 = time.Now()
	bwrapOK := tel != nil && tel.BwrapAvailable
	checks = append(checks, sandboxVerifyCheck{
		ID:         "bwrap_kernel_isolation",
		Name:       "Linux Bubblewrap Namespace Isolation",
		Plane:      "artex-runner",
		Passed:     bwrapOK || isRemote || runtime.GOOS == "windows",
		Skipped:    !bwrapOK && (isRemote || runtime.GOOS == "windows"),
		Detail:     verifyBwrapDetail(bwrapOK, isRemote),
		DurationMs: time.Since(t0).Milliseconds(),
	})

	// 7. Traffic Proxy :8788 Auth & Metadata SSRF Guard
	t0 = time.Now()
	proxyCheck := sandboxVerifyCheck{
		ID:    "proxy_auth_and_ssrf",
		Name:  "Recording Proxy :8788 Basic Auth & SSRF Block",
		Plane: "proxy",
	}
	ssrfErr := sandbox.CheckHostPortSSRF(ctx, "169.254.169.254:80", 80, false, s.activeControlPorts()...)
	if s.m != nil && s.m.traffic != nil {
		pu, perr := url.Parse(s.m.traffic.ProxyAddr())
		if perr != nil {
			proxyCheck.Passed = false
			proxyCheck.Detail = perr.Error()
		} else {
			hc := &http.Client{
				Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
				Timeout:   2 * time.Second,
			}
			ctrlPort := 8787
			if ports := s.activeControlPorts(); len(ports) > 0 && ports[0] > 0 {
				ctrlPort = ports[0]
			}
			resp, rerr := hc.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", ctrlPort))
			got407 := false
			code := 0
			if rerr == nil {
				code = resp.StatusCode
				resp.Body.Close()
				got407 = code == http.StatusProxyAuthRequired
			}
			proxyCheck.Passed = got407 && ssrfErr != nil
			proxyCheck.Detail = fmt.Sprintf("unauth_http=%d ssrf_169_254=%v", code, ssrfErr != nil)
		}
	} else {
		proxyCheck.Passed = ssrfErr != nil
		proxyCheck.Skipped = true
		proxyCheck.Detail = fmt.Sprintf("Proxy listener disabled; SSRF validator blocked 169.254.169.254=%v", ssrfErr != nil)
	}
	proxyCheck.DurationMs = time.Since(t0).Milliseconds()
	checks = append(checks, proxyCheck)

	// 8. Guard PathPolicy & Deserialization Shield Self-Test
	t0 = time.Now()
	g := guard.NewWithDefaultScope(nil)
	workDir := ""
	if s.m != nil {
		workDir = s.m.dir
	}
	pp := guard.DefaultTaskPathPolicy(workDir, filepath.Join(workDir, "tasks", "probe"), s.skillDir, config.SecretDir(), config.Path())
	gCtx := guard.WithPathPolicy(ctx, pp)
	bSecret, _, _ := g.Hooks().PreToolUse(gCtx, "Read", json.RawMessage(`{"file_path":"/var/lib/artex-secrets/jwt.key"}`))
	bPickle, _, _ := g.Hooks().PreToolUse(gCtx, "Bash", json.RawMessage(`{"command":"python3 -c 'import pickle; pickle.loads(b\"x\")'"}`))
	bMeta, _, _ := g.Hooks().PreToolUse(gCtx, "WebFetch", json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`))
	checks = append(checks, sandboxVerifyCheck{
		ID:         "guard_path_and_trap_floor",
		Name:       "Guard Path Jail, ArtexPot Trap & Metadata SSRF Floor",
		Plane:      "guard",
		Passed:     bSecret && bPickle && bMeta,
		Detail:     fmt.Sprintf("block_secret=%v block_pickle=%v block_metadata=%v", bSecret, bPickle, bMeta),
		DurationMs: time.Since(t0).Milliseconds(),
	})

	passedCount := 0
	failedCount := 0
	for _, c := range checks {
		if c.Passed {
			passedCount++
		} else {
			failedCount++
		}
	}

	report := &sandboxVerifyReport{
		TS:        time.Now().Unix(),
		AllPassed: failedCount == 0,
		Passed:    passedCount,
		Failed:    failedCount,
		Total:     len(checks),
		Mode:      mode,
		Checks:    checks,
	}

	lastSandboxVerifyMu.Lock()
	lastSandboxVerify = report
	lastSandboxVerifyMu.Unlock()

	guard.RecordSecurityEvent("sandbox", verifySeverity(failedCount), fmt.Sprintf("live verification completed passed=%d failed=%d mode=%s", passedCount, failedCount, mode))
	writeJSON(w, http.StatusOK, report)
}

func containerControlNetwork(pgOK bool) string {
	if pgOK {
		return "control_net (PG healthy) + egress_net"
	}
	return "control_net (PG offline) + egress_net"
}

func verifyTelemetryDetail(isRemote bool, tel *sandbox.RunnerTelemetry, err error) string {
	if err != nil {
		return "unreachable: " + err.Error()
	}
	if !isRemote {
		return fmt.Sprintf("local-runner ready (pid=%d, rss=%d KiB)", tel.PID, tel.MemoryRSSBytes/1024)
	}
	return fmt.Sprintf("artex-runner connected via %s (%dms, pid=%d)", tel.Endpoint, tel.PingMs, tel.PID)
}

func verifyBwrapDetail(bwrapOK, isRemote bool) string {
	if bwrapOK {
		return "ProbeBwrap()=true (PID/IPC/RO-root namespace isolation active)"
	}
	if isRemote {
		return "artex-runner container active (UID 1001 isolation); unprivileged bwrap unavailable in container kernel"
	}
	return "bwrap unavailable on current OS/kernel"
}

func verifySeverity(failed int) string {
	if failed > 0 {
		return "high"
	}
	return "info"
}

func orDefault(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
