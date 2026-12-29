package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

var allowedCLIRunners = map[string]bool{
	"nuclei":    true,
	"sqlmap":    true,
	"ffuf":      true,
	"dalfox":    true,
	"subfinder": true,
	"httpx":     true,
}

func sanitizeCLIExtraArgs(extra []string) ([]string, error) {
	out := make([]string, 0, len(extra))
	for _, raw := range extra {
		arg := strings.TrimSpace(raw)
		if arg == "" {
			continue
		}
		if strings.ContainsAny(arg, "\r\n\x00;`$&|><=") {
			return nil, fmt.Errorf("extra_args 含非法控制、赋值(=)或注入字符: %q", arg)
		}
		low := strings.ToLower(arg)
		if low == "--eval" || low == "-e" ||
			low == "-t" || low == "-w" ||
			low == "--templates" || low == "-templates" ||
			low == "--wordlist" || low == "-wordlist" ||
			low == "--workflows" || low == "-workflows" ||
			low == "--os-pwn" || low == "--os-bof" ||
			low == "--sql-shell" || low == "--file-write" ||
			low == "--file-read" || low == "--file-dest" ||
			strings.HasPrefix(low, "--exec") || strings.HasPrefix(low, "--os-cmd") || strings.HasPrefix(low, "--os-shell") {
			return nil, fmt.Errorf("extra_args 包含禁止的高危或越界参数: %q", arg)
		}
		out = append(out, arg)
	}
	return out, nil
}

// lookupRunnerBinary resolves a binary on the active execution plane (remote runner or local host).
func lookupRunnerBinary(ctx context.Context, name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", false
	}
	runner := sandbox.ActiveRunner()
	if runner != nil && runner.IsRemote() {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		prog := "which"
		if runtime.GOOS == "windows" {
			prog = "where"
		}
		if res, err := runner.Exec(lctx, sandbox.ExecRequest{
			Program: prog,
			Args:    []string{trimmed},
			Timeout: 5 * time.Second,
		}); err == nil && res != nil && res.ExitCode == 0 {
			for _, ln := range strings.Split(res.Output, "\n") {
				cand := strings.TrimSpace(ln)
				if cand != "" {
					return cand, true
				}
			}
		}
		return "", false
	}
	p, err := exec.LookPath(trimmed)
	if err != nil || strings.TrimSpace(p) == "" {
		return "", false
	}
	return p, true
}

func (t *ToolSet) buildCLIProxyEnv() []string {
	return t.buildCLIProxyEnvForProfile(opsec.ActiveProfileForTarget(t.taskID, ""))
}

func (t *ToolSet) buildCLIProxyEnvForProfile(prof opsec.IdentityProfile) []string {
	var env []string
	if proxy := strings.TrimSpace(t.egressProxy); proxy != "" {
		if !strings.Contains(proxy, "://") {
			proxy = "http://" + proxy
		}
		env = append(env, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy, "ALL_PROXY="+proxy, "http_proxy="+proxy, "https_proxy="+proxy)
	}
	if ca := strings.TrimSpace(t.egressCA); ca != "" {
		env = append(env, "SSL_CERT_FILE="+ca, "REQUESTS_CA_BUNDLE="+ca, "NODE_EXTRA_CA_CERTS="+ca)
	}
	// Forward ARTEX_PROGRAM_* env vars for child wrappers/scripts.
	if pp := GetTaskProgramProfile(t.taskID); pp != nil && !pp.IsZero() {
		env = append(env, ExportProgramProfileEnv(pp, pp.DryRun || t.dryRun)...)
	}
	// Refresh per-profile .curlrc / _curlrc and CURL_HOME for CLI tools & curl invocations.
	env = append(env, opsec.IdentityChildEnvForProfile(prof)...)
	return env
}

// cliRunAdapted (O6) executes supported external assessment CLIs (nuclei, sqlmap, ffuf, dalfox, subfinder, httpx)
// under ARTEX scope, RPS, OPSEC identity, and proxy policies, adapts flags + egress automatically on
// 403/429 blocks, seamlessly fails over to native Go implementations if a binary is absent, and pipes
// structured outputs straight through processCLIScanOutput into AssetStore/CRSRuntime/PrimitiveGraph.
func (t *ToolSet) cliRunAdapted() actool.CoreTool {
	return writeTool(
		"cli_run_adapted",
		"【作用域受控与自适应 CLI 执行编排】调用 nuclei/sqlmap/ffuf/dalfox/subfinder/httpx 并执行闭环适配：触发 403/429 自动轮换代理与 UA 并降速/切换参数重试；若二进制未安装则自动降级至 ARTEX 原生内置探测验证器；结果自动结构化写入 AssetStore、CRSRuntime 与 PrimitiveGraph。",
		obj(map[string]any{
			"tool":       str("工具名：nuclei | sqlmap | ffuf | dalfox | subfinder | httpx"),
			"target":     str("目标 URL 或域名（须通过任务授权作用域校验）"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加 CLI 参数"},
			"asset_id":   intp("可选：关联资产 ID"),
		}, "tool", "target"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool      string   `json:"tool"`
				Target    string   `json:"target"`
				ExtraArgs []string `json:"extra_args"`
				AssetID   int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedCLIRunners[toolName] {
				return toolErrorf("不支持或未授权的工具 %q（仅允许 nuclei / sqlmap / ffuf / dalfox / subfinder / httpx）", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgs(in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			target := strings.TrimSpace(in.Target)
			if target == "" {
				return toolError("target 必填"), nil
			}
			scopeURL := target
			if !strings.HasPrefix(scopeURL, "http://") && !strings.HasPrefix(scopeURL, "https://") {
				scopeURL = "https://" + scopeURL
			}
			preMethod := "GET"
			switch toolName {
			case "sqlmap", "nuclei", "ffuf", "dalfox":
				preMethod = "POST"
			}
			for i := 0; i < len(safeExtra); i++ {
				fl := strings.ToLower(safeExtra[i])
				if (fl == "-x" || fl == "-m" || fl == "--method") && i+1 < len(safeExtra) {
					candM := strings.ToUpper(strings.TrimSpace(safeExtra[i+1]))
					if candM != "" && !isSafeHTTPMethod(candM) {
						preMethod = candM
					}
				}
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if isDryRun && !isSafeHTTPMethod(preMethod) {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行主动漏洞扫描工具: " + toolName), nil
			}
			rel, err := t.preflightProgramHTTP(ctx, preMethod, scopeURL)
			if err != nil {
				return toolError("【范围安全拦截】" + err.Error()), nil
			}
			defer rel()
			if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
				return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			if capProf.StealthSuppressBrute {
				switch toolName {
				case "ffuf", "feroxbuster", "gobuster", "dirb", "dirsearch":
					return toolError("【Stealth Mode 降噪拦截】已抑制高频目录爆破工具 " + toolName + "；请改用被动流量、JS 静态路由审计、OpenAPI 契约解析或 web_crawl_spa 发现端点。"), nil
				}
			}

			binPath, found := lookupRunnerBinary(ctx, toolName)
			if !found || binPath == "" {
				return t.cliNativeFailover(ctx, toolName, scopeURL, in.AssetID)
			}

			host := extractHostFromRawURL(scopeURL)
			tb := GetTaskBlackboard(t.taskID)
			hostIntel := tb.QueryHostIntelligence(host, scopeURL)
			plan := applyStealthToCLIPlan(RecommendAdaptiveCLIParams(host, scopeURL, tb), capProf)
			if bp := tb.ActiveBypassPolicyForHost(host); bp != nil {
				plan.WAFEvasive = true
			}
			initialEvasive := plan.WAFEvasive
			prof := opsec.ActiveProfileForTarget(t.taskID, host)
			baseArgs := buildCLIArgsWithPlanAndStealth(toolName, target, prof.UserAgent, plan, capProf, safeExtra)
			cliEnv := t.buildCLIProxyEnvForProfile(prof)

			res, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       baseArgs,
				Env:        cliEnv,
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
			})
			outText := ""
			if res != nil {
				outText = res.Output
			}

			// Detect live WAF / 429 rate-limit signals in CLI output and adapt automatically up to CLIEvasiveRetries
			lowOut := strings.ToLower(outText)
			adapted := false
			hasBlockSignal := func(lo string) bool {
				return strings.Contains(lo, "429") || strings.Contains(lo, "too many requests") || strings.Contains(lo, "403 forbidden") || strings.Contains(lo, "waf")
			}
			if hasBlockSignal(lowOut) {
				unlimitedCLI := capProf.IsKnobUnlimited(capProf.CLIEvasiveRetries) || capProf.CLIEvasiveRetries == 0
				maxRetries := capProf.CLIEvasiveRetries
				if !unlimitedCLI && maxRetries <= 0 {
					maxRetries = 1
				}
				stallCutoff := capProf.Protection.UnlimitedStallCutoff
				if stallCutoff <= 0 {
					stallCutoff = 4
				}
				prevSig := ""
				zeroProgressStreak := 0
				for attempt := 0; unlimitedCLI || attempt < maxRetries; attempt++ {
					if ctx.Err() != nil || IsHostAuthLocked(t.taskID, host) {
						break
					}
					adapted = true
					fc := ClassifyFailureCatchAll(0, nil, outText, true)
					if fc.Class == FailNone || fc.Class == FailUnclassifiedBarrier {
						cls := FailWAFBlock
						if strings.Contains(lowOut, "429") || strings.Contains(lowOut, "too many requests") {
							cls = FailRateLimited
						}
						fc = FailureClassification{
							Class:     cls,
							WAFVendor: hostIntel.KnownWAF,
							Pivots:    []string{"rotate_egress", "evasive_rate_limit", "tamper_retry"},
							Directive: "CLI scanner " + toolName + " hit WAF/429 rate limiting; rotating egress and retrying with evasive throttling.",
						}
					}
					sigStatus := 403
					if fc.Class == FailRateLimited {
						sigStatus = 429
					}
					RecordTargetGuardSignal(t.taskID, host, sigStatus, fc.Class, fc.RetryAfterSec, outText)
					tb.RecordFailure(fc)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						WAFVendor:       fc.WAFVendor,
						EndpointPattern: scopeURL,
						ToolName:        "cli_" + toolName,
						Class:           fc.Class,
						Success:         false,
						Technique:       fmt.Sprintf("cli_adaptive_wave_%d", attempt),
						IdentityProfile: prof.ID,
						Directive:       fc.Directive,
						ErrorSample:     outText,
					})
					_ = WaitTargetGuard(ctx, t.taskID, scopeURL)
					_ = triggerEgressRotate(t.taskID, host, "cli_"+toolName+"_blocked")
					rotProf := opsec.RotateTargetProfile(t.taskID, host)
					retryEnv := t.buildCLIProxyEnvForProfile(rotProf)
					evPlan := applyStealthToCLIPlan(RecommendAdaptiveCLIParams(host, scopeURL, tb), capProf)
					evPlan.WAFEvasive = true
					retryArgs := buildCLIArgsWithPlanAndStealth(toolName, target, rotProf.UserAgent, evPlan, capProf, safeExtra)
					retryRes, rerr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
						Program:    binPath,
						Args:       retryArgs,
						Env:        retryEnv,
						WorkingDir: t.runDir,
						Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
					})
					if rerr != nil || retryRes == nil || len(retryRes.Output) == 0 {
						zeroProgressStreak++
						if unlimitedCLI && zeroProgressStreak >= stallCutoff {
							break
						}
						continue
					}
					outText = retryRes.Output
					res = retryRes
					err = rerr
					lowOut = strings.ToLower(retryRes.Output)
					if !hasBlockSignal(lowOut) {
						RecordTargetGuardSuccess(t.taskID, host)
						tb.RecordBreakthrough(host, fc.WAFVendor, scopeURL, "cli_"+toolName, "cli_evasive_retry", "", "", "", t.egressProxy, rotProf.ID)
						break
					}
					sigSample := truncateUTF8Bytes(lowOut, 256)
					curSig := fmt.Sprintf("%d:%d:%s", retryRes.ExitCode, len(lowOut), sigSample)
					if curSig == prevSig {
						zeroProgressStreak++
					} else {
						prevSig = curSig
						zeroProgressStreak = 0
					}
					if unlimitedCLI && zeroProgressStreak >= stallCutoff {
						break
					}
				}
			} else if err == nil {
				RecordTargetGuardSuccess(t.taskID, host)
				if initialEvasive || hostIntel.ConsecutiveBlocks > 0 {
					tb.RecordBreakthrough(host, hostIntel.KnownWAF, scopeURL, "cli_"+toolName, "cli_evasive_warm", "", "", "", t.egressProxy, prof.ID)
				}
			}

			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)
			exitCode := 0
			if res != nil {
				exitCode = res.ExitCode
			}
			if err != nil && outText == "" {
				return t.cliNativeFailover(ctx, toolName, scopeURL, in.AssetID)
			}
			previewLimit := EffectiveTruncateLimit()
			if previewLimit <= 0 || previewLimit > 2000 {
				previewLimit = 2000
			}
			preview := outText
			if len(preview) > previewLimit {
				preview = truncateUTF8Bytes(preview, previewLimit) + "\n...[truncated]"
			}
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"adapted":   adapted,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    preview,
			})
		},
	)
}

func applyStealthToCLIPlan(plan CLIAdaptationPlan, capProf db.CapabilityProfile) CLIAdaptationPlan {
	if capProf.StealthMode != "" && capProf.StealthMode != "off" {
		if capProf.StealthMaxRPS > 0 {
			rl := max(1, int(math.Ceil(capProf.StealthMaxRPS)))
			if plan.RateLimit <= 0 || rl < plan.RateLimit {
				plan.RateLimit = rl
			}
		}
		if capProf.StealthMaxConcurrent > 0 {
			if plan.Threads <= 0 || capProf.StealthMaxConcurrent < plan.Threads {
				plan.Threads = capProf.StealthMaxConcurrent
			}
		}
	}
	return plan
}

func buildCLIArgsWithPlan(toolName, target, ua string, plan CLIAdaptationPlan, extra []string) []string {
	return buildCLIArgsWithPlanAndStealth(toolName, target, ua, plan, db.CapabilityProfile{}, extra)
}

func buildCLIArgsWithPlanAndStealth(toolName, target, ua string, plan CLIAdaptationPlan, capProf db.CapabilityProfile, extra []string) []string {
	var args []string
	rl := plan.RateLimit
	if rl <= 0 {
		rl = 5
	}
	tSec := plan.TimeoutSec
	if tSec <= 0 {
		tSec = 10
	}
	threads := plan.Threads
	if threads <= 0 {
		threads = 5
	}
	stealthActive := capProf.StealthMode != "" && capProf.StealthMode != "off"
	subSecondDelayMs := 250
	delaySec := 1
	if stealthActive && capProf.StealthMaxRPS > 0 {
		ms := int(math.Ceil(1000.0 / capProf.StealthMaxRPS))
		if ms > subSecondDelayMs {
			subSecondDelayMs = ms
		}
		sec := int(math.Ceil(1.0 / capProf.StealthMaxRPS))
		if sec > delaySec {
			delaySec = sec
		}
	}
	switch toolName {
	case "nuclei":
		args = []string{"-u", target, "-jsonl", "-silent", "-H", "User-Agent: " + ua}
		if plan.WAFEvasive || stealthActive {
			args = append(args, "-rate-limit", strconv.Itoa(rl), "-c", strconv.Itoa(threads), "-timeout", strconv.Itoa(tSec))
		}
	case "ffuf":
		u := target
		if !strings.Contains(u, "FUZZ") {
			u = strings.TrimRight(u, "/") + "/FUZZ"
		}
		args = []string{"-u", u, "-of", "json", "-s", "-H", "User-Agent: " + ua}
		if plan.WAFEvasive || stealthActive {
			args = append(args, "-rate", strconv.Itoa(rl), "-t", strconv.Itoa(threads), "-p", "0.2")
		}
	case "sqlmap":
		args = []string{"-u", target, "--batch"}
		if strings.TrimSpace(ua) != "" {
			args = append(args, "--user-agent="+ua)
		} else if plan.WAFEvasive {
			args = append(args, "--random-agent")
		}
		if stealthActive {
			args = append(args, "--threads="+strconv.Itoa(threads), "--delay="+strconv.Itoa(delaySec))
		}
		if plan.WAFEvasive {
			tamper := plan.ExtraTamper
			if tamper == "" {
				tamper = "space2comment,between"
			}
			args = append(args, "--tamper="+tamper)
			if !stealthActive {
				args = append(args, "--delay=1")
			}
		}
	case "dalfox":
		args = []string{"url", target, "--format", "json", "--user-agent", ua}
		if stealthActive {
			args = append(args, "--delay", strconv.Itoa(subSecondDelayMs), "--worker", strconv.Itoa(threads))
		}
		if plan.WAFEvasive {
			if !stealthActive {
				args = append(args, "--delay", "250")
			}
			args = append(args, "--waf-evasion")
		}
	case "httpx":
		args = []string{"-u", target, "-json", "-silent", "-H", "User-Agent: " + ua}
		if plan.WAFEvasive || stealthActive {
			args = append(args, "-rl", strconv.Itoa(rl), "-threads", strconv.Itoa(threads))
		}
	case "subfinder":
		dom := extractHostFromRawURL(target)
		args = []string{"-d", dom, "-oJ", "-silent"}
		if plan.WAFEvasive || stealthActive {
			args = append(args, "-rl", strconv.Itoa(rl), "-t", strconv.Itoa(threads), "-timeout", strconv.Itoa(tSec))
		}
	default:
		args = []string{target}
	}
	return append(args, extra...)
}

func buildCLIArgsForTool(toolName, target, ua string, evasive bool, extra []string) []string {
	return buildCLIArgsWithPlan(toolName, target, ua, CLIAdaptationPlan{
		WAFEvasive: evasive,
		RateLimit:  5,
		TimeoutSec: 10,
	}, extra)
}

func (t *ToolSet) cliNativeFailover(ctx context.Context, toolName, scopeURL string, assetID int64) (actool.Result, error) {
	isDryRun := t != nil && (t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun))
	if toolName == "subfinder" {
		if t != nil && t.taskID > 0 {
			GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
				Class:     FailMissingDep,
				Pivots:    []string{"dns_enum", "vhost_probe", "api_recon_harvest_static"},
				Directive: "CLI binary subfinder missing; use passive DNS/OSINT or native recon tools instead of active HTTP probing.",
			})
		}
		return jsonResult(map[string]any{
			"status":              "unavailable",
			"tool":                toolName,
			"reason":              "binary_not_installed",
			"target":              scopeURL,
			"native_alternatives": []string{"dns_enum", "vhost_probe", "api_recon_harvest_static"},
		})
	}
	if isDryRun {
		return jsonResult(map[string]any{
			"status":              "unavailable",
			"tool":                toolName,
			"reason":              "binary_not_installed_dry_run",
			"target":              scopeURL,
			"native_alternatives": []string{"http_probe", "web_crawl_spa"},
		})
	}
	host := extractHostFromRawURL(scopeURL)
	var tb *TaskBlackboard
	var hostIntel HostIntelligenceSummary
	if t.taskID > 0 {
		tb = GetTaskBlackboard(t.taskID)
		tb.RecordFailure(FailureClassification{
			Class:     FailMissingDep,
			Pivots:    []string{"native_go_validator_failover"},
			Directive: fmt.Sprintf("CLI binary %s missing; automatically running ARTEX native Go failover.", toolName),
		})
		if host != "" {
			hostIntel = tb.QueryHostIntelligence(host, scopeURL)
		}
		if err := WaitTargetGuard(ctx, t.taskID, scopeURL); err != nil {
			return jsonResult(map[string]any{"status": "failover_error", "tool": toolName, "error": err.Error()})
		}
	}
	client, err := t.buildValidatorHTTPClient(nil, false, true, 12*time.Second)
	if err != nil {
		return jsonResult(map[string]any{"status": "failover_error", "tool": toolName, "error": err.Error()})
	}
	capProf := EffectiveCapabilityProfile(t.taskID)
	var spec validators.TargetSpec
	spec.WAFVendor = hostIntel.KnownWAF
	ApplyCapabilityToTargetSpec(&spec, capProf)
	tok := validators.NewToken()
	findings := []map[string]any{}
	recordHit := func(r *validators.Result, pClass PrimitiveClass) {
		if r == nil || r.Verdict != validators.VerdictPass {
			return
		}
		marker := MintValidationMarkerWithNonce(t.taskID, "validate", r.Token)
		findings = append(findings, map[string]any{
			"class":  r.Class,
			"marker": marker,
			"note":   r.Note,
		})
		t.persistPrimitive(assetID, Primitive{
			Class:      pClass,
			Name:       fmt.Sprintf("Native Failover [%s/%s] on %s", toolName, r.Class, scopeURL),
			Confidence: "verified",
			SourceNode: t.ownerNode,
			AssetID:    assetID,
			Yields:     []Capability{{Type: "VULN_PROOF", Key: strings.ToUpper(r.Class), Value: marker}},
			Context:    map[string]any{"url": scopeURL, "source": "cli_native_failover_" + toolName, "marker": marker},
		}, true)
		if tb != nil && host != "" {
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				WAFVendor:       hostIntel.KnownWAF,
				EndpointPattern: scopeURL,
				ToolName:        "cli_failover_" + toolName,
				Class:           FailWAFBlock,
				Success:         true,
				Technique:       "native_" + r.Class,
			})
			tb.RecordBreakthrough(host, hostIntel.KnownWAF, scopeURL, "cli_failover_"+toolName, "native_"+r.Class, "", "", "", "", "")
		}
	}
	switch toolName {
	case "dalfox":
		recordHit(validators.RunXSS(ctx, client, scopeURL, "q", tok, validators.XSSOptions{Browser: true, ProxyURL: t.egressProxy, Spec: &spec}), ClassXSS)
	case "sqlmap":
		recordHit(validators.RunSQLi(ctx, client, scopeURL, "id", tok, spec), ClassArbitraryRead)
	default:
		recordHit(validators.RunCORS(ctx, client, scopeURL, "", tok, spec), ClassAuthBypass)
		recordHit(validators.RunAuthBypass(ctx, client, scopeURL, "", tok, spec), ClassAuthBypass)
	}
	return jsonResult(map[string]any{
		"status":   "completed_via_native_failover",
		"tool":     toolName,
		"target":   scopeURL,
		"asset_id": assetID,
		"findings": findings,
	})
}
