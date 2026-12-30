package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	allowedHexStrikeSubdomainOSINT = map[string]bool{
		"subfinder": true, "amass": true, "assetfinder": true, "findomain": true,
		"fierce": true, "dnsenum": true, "dnsrecon": true, "theharvester": true,
		"sherlock": true, "trufflehog": true, "gitleaks": true,
	}
	allowedHexStrikeNetFastScan = map[string]bool{
		"rustscan": true, "masscan": true, "nmap": true, "nmap_advanced": true,
		"autorecon": true, "nbtscan": true, "arp-scan": true,
	}
	allowedHexStrikeCredAudit = map[string]bool{
		"john": true, "hashcat": true, "hydra": true, "medusa": true, "patator": true,
	}
	allowedHexStrikeC2MSF = map[string]bool{
		"msfconsole": true, "msfvenom": true,
	}
)

func (t *ToolSet) isLabAuthorized() bool {
	if t == nil || t.taskID <= 0 {
		return false
	}
	pol, _ := GetTaskBountySnapshot(t.taskID)
	return pol.AllowPrivateLab
}

// hexstrikeSubdomainOSINT covers passive subdomain discovery, DNS enum, OSINT, and secret scanners.
func (t *ToolSet) hexstrikeSubdomainOSINT() actool.CoreTool {
	return readTool(
		"hexstrike_subdomain_osint",
		"【子域/DNS/OSINT 与凭据泄露扫描（HexStrike CLI 适配）】安全执行 subfinder / amass / assetfinder / findomain / fierce / dnsenum / dnsrecon / theHarvester / sherlock / trufflehog / gitleaks；自动入队发现的子域/URL/敏感凭据到 AssetStore 与 PrimitiveGraph。",
		obj(map[string]any{
			"tool":        str("工具名：subfinder | amass | assetfinder | findomain | fierce | dnsenum | dnsrecon | theharvester | sherlock | trufflehog | gitleaks"),
			"target":      str("目标域名/URL（用于域名/DNS/OSINT 工具）"),
			"target_path": str("可选：工作区内本地仓库/目录路径（用于 trufflehog / gitleaks，受 PathPolicy 约束）"),
			"extra_args":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"asset_id":    intp("可选：关联资产 ID"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool       string   `json:"tool"`
				Target     string   `json:"target"`
				TargetPath string   `json:"target_path"`
				ExtraArgs  []string `json:"extra_args"`
				AssetID    int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeSubdomainOSINT[toolName] {
				return toolErrorf("不支持的工具 %q", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}

			isSecretRepoTool := toolName == "trufflehog" || toolName == "gitleaks"
			var safePath, scopeURL, domain string
			if strings.TrimSpace(in.TargetPath) != "" {
				p, pErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.TargetPath)
				if pErr != nil {
					return toolError("【路径安全拦截】" + pErr.Error()), nil
				}
				safePath = p
			}
			if strings.TrimSpace(in.Target) != "" {
				if !isSecretRepoTool || toolName != "trufflehog" {
					scopeURL = normalizeHexStrikeScopeURL(in.Target)
					if toolName != "sherlock" {
						rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, scopeURL)
						if err != nil {
							return toolError("【范围安全拦截】" + err.Error()), nil
						}
						defer rel()
						if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
							return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
						}
					}
					domain = extractHostFromRawURL(scopeURL)
				}
			}
			if safePath == "" && scopeURL == "" && strings.TrimSpace(in.Target) == "" {
				return toolError("必须提供 target 或 target_path"), nil
			}

			execName := toolName
			if toolName == "theharvester" {
				execName = "theHarvester"
			}
			binPath, found := lookupRunnerBinary(ctx, execName)
			if !found && toolName == "theharvester" {
				binPath, found = lookupRunnerBinary(ctx, "theharvester")
			}
			alts := []string{"dns_enum", "vhost_probe", "api_recon_harvest_static"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(execName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(execName, alts, "binary not found in PATH"), nil
			}

			var args []string
			switch toolName {
			case "subfinder":
				args = []string{"-d", domain, "-oJ", "-silent"}
			case "amass":
				args = []string{"enum", "-passive", "-d", domain, "-nocolor"}
			case "assetfinder":
				args = []string{"--subs-only", domain}
			case "findomain":
				args = []string{"-t", domain, "-q"}
			case "fierce":
				args = []string{"--domain", domain}
			case "dnsenum":
				args = []string{"--noreverse", domain}
			case "dnsrecon":
				args = []string{"-d", domain, "-t", "std"}
			case "theharvester":
				args = []string{"-d", domain, "-b", "crtsh,duckduckgo,hackertarget"}
			case "sherlock":
				user := strings.TrimSpace(in.Target)
				if !regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`).MatchString(user) {
					return toolError("sherlock 目标用户名仅允许字母数字及 . _ -"), nil
				}
				args = []string{user, "--timeout", "8", "--print-found"}
			case "trufflehog":
				if safePath == "" {
					return toolError("trufflehog 仅允许对工作区内 target_path 运行 filesystem 扫描"), nil
				}
				args = []string{"filesystem", safePath, "--json", "--no-update"}
			case "gitleaks":
				if safePath == "" {
					return toolError("gitleaks 仅允许对工作区内 target_path 运行 detect"), nil
				}
				args = []string{"detect", "--source", safePath, "--report-format", "json", "--no-git", "--exit-code", "0"}
			}
			args = append(args, safeExtra...)

			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnv(),
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
			})
			outText := ""
			exitCode := 0
			if res != nil {
				outText = res.Output
				exitCode = res.ExitCode
			}
			if execErr != nil && outText == "" {
				return jsonResult(map[string]any{"status": "error", "tool": toolName, "error": execErr.Error(), "fallback": alts})
			}

			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikePipelineTransform implements anew, qsreplace, and uro deterministically in pure Go.
func (t *ToolSet) hexstrikePipelineTransform() actool.CoreTool {
	return readTool(
		"hexstrike_pipeline_transform",
		"【URL/行流纯 Go 管道变换（替代 anew / qsreplace / uro）】零子进程安全执行行去重（anew）、URL 参数值批量替换（qsreplace）或动态参数URL聚类去重（uro）。",
		obj(map[string]any{
			"mode":    str("变换模式：anew | qsreplace | uro"),
			"lines":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "输入行或 URL 列表"},
			"payload": str("qsreplace 模式替换参数值，如 ARTEX_CANARY"),
		}, "mode", "lines"),
		func(_ context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Mode    string   `json:"mode"`
				Lines   []string `json:"lines"`
				Payload string   `json:"payload"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode := strings.ToLower(strings.TrimSpace(in.Mode))
			var out []string
			seen := make(map[string]bool)
			switch mode {
			case "anew":
				for _, l := range in.Lines {
					tr := strings.TrimSpace(l)
					if tr == "" || seen[tr] {
						continue
					}
					seen[tr] = true
					out = append(out, tr)
				}
			case "qsreplace":
				val := in.Payload
				for _, raw := range in.Lines {
					u, err := url.Parse(strings.TrimSpace(raw))
					if err != nil || u.RawQuery == "" {
						continue
					}
					q := u.Query()
					keys := make([]string, 0, len(q))
					for k := range q {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						q.Set(k, val)
					}
					u.RawQuery = q.Encode()
					resU := u.String()
					if !seen[resU] {
						seen[resU] = true
						out = append(out, resU)
					}
				}
			case "uro":
				numSegmentRE := regexp.MustCompile(`/\d+([/?]|$)`)
				for _, raw := range in.Lines {
					u, err := url.Parse(strings.TrimSpace(raw))
					if err != nil {
						continue
					}
					lowExt := strings.ToLower(filepath.Ext(u.Path))
					if lowExt == ".png" || lowExt == ".jpg" || lowExt == ".jpeg" || lowExt == ".gif" || lowExt == ".css" || lowExt == ".svg" || lowExt == ".woff" || lowExt == ".woff2" {
						continue
					}
					normPath := numSegmentRE.ReplaceAllString(u.Path, "/{id}$1")
					keys := make([]string, 0, len(u.Query()))
					for k := range u.Query() {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					sig := u.Scheme + "://" + u.Host + normPath + "?" + strings.Join(keys, "&")
					if !seen[sig] {
						seen[sig] = true
						out = append(out, u.String())
					}
				}
			default:
				return toolErrorf("不支持的 mode %q（仅允许 anew / qsreplace / uro）", in.Mode), nil
			}
			return jsonResult(map[string]any{
				"status":       "completed",
				"mode":         mode,
				"input_count":  len(in.Lines),
				"output_count": len(out),
				"lines":        out,
			})
		},
	)
}

// hexstrikeNetworkFastScan runs rustscan, masscan, nmap, autorecon, nbtscan, or arp-scan safely.
func (t *ToolSet) hexstrikeNetworkFastScan() actool.CoreTool {
	return writeTool(
		"hexstrike_network_fast_scan",
		"【高速端口与网络服务发现（HexStrike CLI 适配）】在作用域与 SSRF 防护下执行 nmap / nmap_advanced / rustscan / masscan / autorecon / nbtscan / arp-scan；主动高速发包类工具在 dry_run 下拦截。",
		obj(map[string]any{
			"tool":       str("工具名：nmap | nmap_advanced | rustscan | masscan | autorecon | nbtscan | arp-scan"),
			"target":     str("目标主机名/IP/CIDR（须在任务授权作用域内）"),
			"ports":      str("可选：端口范围如 80,443,8000-8100"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"asset_id":   intp("可选：关联资产 ID"),
		}, "tool", "target"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool      string   `json:"tool"`
				Target    string   `json:"target"`
				Ports     string   `json:"ports"`
				ExtraArgs []string `json:"extra_args"`
				AssetID   int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeNetFastScan[toolName] {
				return toolErrorf("不支持的工具 %q", in.Tool), nil
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if isDryRun && (toolName == "masscan" || toolName == "rustscan" || toolName == "autorecon" || toolName == "nmap_advanced" || toolName == "arp-scan") {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行高并发主动端口/全自动扫描: " + toolName), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			cleanHost, rel, pErr := preflightNetworkHost(ctx, t, in.Target)
			if pErr != nil {
				return toolError("【范围/网络安全拦截】" + pErr.Error()), nil
			}
			defer rel()
			if in.Ports != "" && !regexp.MustCompile(`^[0-9,-]{1,64}$`).MatchString(strings.TrimSpace(in.Ports)) {
				return toolError("ports 仅允许数字、逗号和连字符"), nil
			}

			execName := toolName
			if toolName == "nmap_advanced" {
				execName = "nmap"
			}
			binPath, found := lookupRunnerBinary(ctx, execName)
			alts := []string{"infra_middleware_audit", "service_fingerprint", "tls_inspect"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(execName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(execName, alts, "binary not found in PATH"), nil
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			stealthActive := capProf.StealthMode != "" && capProf.StealthMode != "off"
			stealthRL := 200
			if stealthActive && capProf.StealthMaxRPS > 0 {
				stealthRL = max(1, int(capProf.StealthMaxRPS))
			}

			ports := strings.TrimSpace(in.Ports)
			if ports == "" {
				ports = "21,22,80,443,445,3306,5432,6379,8080,8443"
			}
			var args []string
			switch toolName {
			case "nmap":
				timing := "-T3"
				if stealthActive {
					timing = "-T2"
				}
				args = []string{"-sV", "-Pn", timing, "-p", ports, "-oX", "-", cleanHost}
				if stealthActive {
					args = append(args, "--max-rate", strconv.Itoa(stealthRL))
				}
			case "nmap_advanced":
				timing := "-T3"
				if stealthActive {
					timing = "-T2"
				}
				args = []string{"-sV", "-sC", "-Pn", timing, "-p", ports, "-oX", "-", cleanHost}
				if stealthActive {
					args = append(args, "--max-rate", strconv.Itoa(stealthRL))
				}
			case "rustscan":
				ulim := "1000"
				if stealthActive {
					ulim = "100"
				}
				args = []string{"-a", cleanHost, "-p", ports, "--ulimit", ulim, "--greppable"}
			case "masscan":
				rate := "200"
				if stealthActive {
					rate = strconv.Itoa(stealthRL)
				}
				args = []string{cleanHost, "-p", ports, "--rate", rate, "-oJ", "-"}
			case "autorecon":
				args = []string{"--only-scans-dir", "--heartbeat", "30", cleanHost}
			case "nbtscan":
				args = []string{"-q", cleanHost}
			case "arp-scan":
				if !t.isLabAuthorized() {
					return toolError("【授权限制】arp-scan 仅允许在 AllowPrivateLab=true 内网靶场启用"), nil
				}
				args = []string{"-q", cleanHost}
			}
			args = append(args, safeExtra...)

			prof := opsec.ActiveProfileForTarget(t.taskID, cleanHost)
			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnvForProfile(prof),
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 90*time.Second),
			})
			outText := ""
			exitCode := 0
			if res != nil {
				outText = res.Output
				exitCode = res.ExitCode
			}
			if execErr != nil && outText == "" {
				return jsonResult(map[string]any{"status": "error", "tool": toolName, "error": execErr.Error(), "fallback": alts})
			}
			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"host":      cleanHost,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeCredAudit runs offline password auditing (john/hashcat) under PathPolicy
// or strictly Lab-gated online service authentication checks (hydra/medusa/patator).
func (t *ToolSet) hexstrikeCredAudit() actool.CoreTool {
	return writeTool(
		"hexstrike_cred_audit",
		"【口令强度与认证审计（HexStrike CLI 适配）】受 PathPolicy 约束执行 john / hashcat 离线口令审计，以及仅限 AllowPrivateLab 且非 dry_run 的 hydra / medusa / patator 认证测试。",
		obj(map[string]any{
			"tool":       str("工具名：john | hashcat | hydra | medusa | patator"),
			"hash_file":  str("离线工具（john/hashcat）所需哈希文件路径（工作区内）"),
			"target":     str("在线工具（hydra/medusa/patator）目标主机/URL"),
			"service":    str("可选：服务协议名如 ssh / http-post-form"),
			"username":   str("可选：单个测试用户名（hydra -l / medusa -u / patator）"),
			"user_file":  str("可选：工作区内用户名列表路径（hydra -L / medusa -U）"),
			"password":   str("可选：单个测试口令（hydra -p / medusa -p）"),
			"wordlist":   str("可选：工作区内字典文件路径（-P）"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"asset_id":   intp("可选：关联资产 ID"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool      string   `json:"tool"`
				HashFile  string   `json:"hash_file"`
				Target    string   `json:"target"`
				Service   string   `json:"service"`
				Username  string   `json:"username"`
				UserFile  string   `json:"user_file"`
				Password  string   `json:"password"`
				Wordlist  string   `json:"wordlist"`
				ExtraArgs []string `json:"extra_args"`
				AssetID   int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeCredAudit[toolName] {
				return toolErrorf("不支持的工具 %q", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}

			var safeWordlist, safeUserFile string
			if strings.TrimSpace(in.Wordlist) != "" {
				w, wErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.Wordlist)
				if wErr != nil {
					return toolError("【路径安全拦截】" + wErr.Error()), nil
				}
				safeWordlist = w
			}
			if strings.TrimSpace(in.UserFile) != "" {
				uf, uErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.UserFile)
				if uErr != nil {
					return toolError("【路径安全拦截】" + uErr.Error()), nil
				}
				safeUserFile = uf
			}
			cleanUser := strings.TrimSpace(in.Username)
			if strings.ContainsAny(cleanUser, "\r\n\x00;`$&|><") {
				return toolError("【参数安全拦截】username 含非法字符"), nil
			}
			cleanPass := strings.TrimSpace(in.Password)
			if strings.ContainsAny(cleanPass, "\r\n\x00;`$&|><") {
				return toolError("【参数安全拦截】password 含非法字符"), nil
			}

			var args []string
			var credRel func()
			if toolName == "john" || toolName == "hashcat" {
				safeHash, hErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.HashFile)
				if hErr != nil {
					return toolError("【路径安全拦截】" + hErr.Error()), nil
				}
				if toolName == "john" {
					if safeWordlist != "" {
						args = append(args, "--wordlist="+safeWordlist)
					}
					args = append(args, safeHash)
				} else {
					args = []string{"-a", "0", safeHash}
					if safeWordlist != "" {
						args = append(args, safeWordlist)
					}
				}
			} else {
				isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
				if isDryRun || !t.isLabAuthorized() {
					return toolError("【安全拦截】hydra/medusa/patator 仅允许在 AllowPrivateLab=true 且非 dry_run 模式下运行"), nil
				}
				cleanHost, rel, pErr := preflightNetworkHost(ctx, t, in.Target)
				if pErr != nil {
					return toolError("【范围安全拦截】" + pErr.Error()), nil
				}
				credRel = rel
				defer func() {
					if credRel != nil {
						credRel()
					}
				}()
				svc := strings.TrimSpace(in.Service)
				if svc == "" {
					svc = "ssh"
				}
				switch toolName {
				case "medusa":
					args = []string{"-h", cleanHost, "-M", svc}
					if cleanUser != "" {
						args = append(args, "-u", cleanUser)
					}
					if safeUserFile != "" {
						args = append(args, "-U", safeUserFile)
					}
					if cleanPass != "" {
						args = append(args, "-p", cleanPass)
					}
					if safeWordlist != "" {
						args = append(args, "-P", safeWordlist)
					}
				case "patator":
					args = []string{svc + "_login", "host=" + cleanHost}
					if cleanUser != "" {
						args = append(args, "user="+cleanUser)
					} else if safeUserFile != "" {
						args = append(args, "user=FILE1", "1="+safeUserFile)
					}
					if cleanPass != "" {
						args = append(args, "password="+cleanPass)
					} else if safeWordlist != "" {
						args = append(args, "password=FILE0", "0="+safeWordlist)
					}
				default:
					if cleanUser != "" {
						args = append(args, "-l", cleanUser)
					} else if safeUserFile != "" {
						args = append(args, "-L", safeUserFile)
					}
					if cleanPass != "" {
						args = append(args, "-p", cleanPass)
					} else if safeWordlist != "" {
						args = append(args, "-P", safeWordlist)
					}
					args = append(args, cleanHost, svc)
				}
			}
			args = append(args, safeExtra...)

			binPath, found := lookupRunnerBinary(ctx, toolName)
			alts := []string{"burp_intruder_run", "auth_request"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}
			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnv(),
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
			})
			outText := ""
			exitCode := 0
			if res != nil {
				outText = res.Output
				exitCode = res.ExitCode
			}
			if execErr != nil && outText == "" {
				return jsonResult(map[string]any{"status": "error", "tool": toolName, "error": execErr.Error(), "fallback": alts})
			}
			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeC2MSF runs strictly AllowPrivateLab && !dryRun gated msfvenom/msfconsole checks.
func (t *ToolSet) hexstrikeC2MSF() actool.CoreTool {
	return writeTool(
		"hexstrike_c2_msf",
		"【靶场 PoV/载荷生成（HexStrike MSF 适配）】严格仅限 AllowPrivateLab 且非 dry_run 模式下运行 msfvenom（输出隔离至任务目录）或只读 msfconsole 漏洞模块检查。",
		obj(map[string]any{
			"tool":     str("工具名：msfvenom | msfconsole"),
			"payload":  str("msfvenom payload，如 linux/x64/exec"),
			"module":   str("msfconsole 辅助验证模块路径（如 auxiliary/scanner/...）"),
			"target":   str("目标 RHOSTS（须通过作用域与靶场授权）"),
			"lhost":    str("可选：LHOST"),
			"lport":    intp("可选：LPORT"),
			"format":   str("可选：msfvenom 格式如 elf / raw / python"),
			"out_file": str("可选：输出文件名（写到任务工作目录内）"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool    string `json:"tool"`
				Payload string `json:"payload"`
				Module  string `json:"module"`
				Target  string `json:"target"`
				LHost   string `json:"lhost"`
				LPort   int    `json:"lport"`
				Format  string `json:"format"`
				OutFile string `json:"out_file"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeC2MSF[toolName] {
				return toolErrorf("不支持的工具 %q（仅允许 msfvenom / msfconsole）", in.Tool), nil
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if isDryRun || !t.isLabAuthorized() {
				return toolError("【授权拦截】hexstrike_c2_msf 仅允许在 AllowPrivateLab=true 且非 dry_run 模式使用"), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeNameRE := regexp.MustCompile(`^[A-Za-z0-9_./-]{1,100}$`)
			binPath, found := lookupRunnerBinary(ctx, toolName)
			alts := []string{"c2_payload", "forge_synthesize_pov"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}

			var args []string
			if toolName == "msfvenom" {
				pName := strings.TrimSpace(in.Payload)
				if !safeNameRE.MatchString(pName) {
					return toolError("payload 格式非法"), nil
				}
				fmtStr := strings.TrimSpace(in.Format)
				if fmtStr == "" {
					fmtStr = "raw"
				}
				if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,20}$`).MatchString(fmtStr) {
					return toolError("format 格式非法"), nil
				}
				baseName := filepath.Base(strings.TrimSpace(in.OutFile))
				if baseName == "" || baseName == "." {
					baseName = "msf_payload.bin"
				}
				outPath, pErr := resolveConfinedHexStrikeWritePath(ctx, t.runDir, filepath.Join(t.runDir, baseName))
				if pErr != nil {
					return toolError("【路径安全拦截】" + pErr.Error()), nil
				}
				args = []string{"-p", pName, "-f", fmtStr, "-o", outPath}
				if in.LHost != "" && safeNameRE.MatchString(in.LHost) {
					args = append(args, "LHOST="+in.LHost)
				}
				if in.LPort > 0 && in.LPort <= 65535 {
					args = append(args, "LPORT="+strconv.Itoa(in.LPort))
				}
			} else {
				mod := strings.TrimSpace(in.Module)
				if !safeNameRE.MatchString(mod) || strings.Contains(mod, "..") {
					return toolError("module 路径非法"), nil
				}
				scopeURL := normalizeHexStrikeScopeURL(in.Target)
				rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, scopeURL)
				if err != nil {
					return toolError("【范围安全拦截】" + err.Error()), nil
				}
				defer rel()
				if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
					return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
				}
				cleanHost := extractHostFromRawURL(scopeURL)
				args = []string{"-q", "-x", fmt.Sprintf("use %s; set RHOSTS %s; check; exit", mod, cleanHost)}
			}

			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnv(),
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
			})
			outText := ""
			exitCode := 0
			if res != nil {
				outText = res.Output
				exitCode = res.ExitCode
			}
			if execErr != nil && outText == "" {
				return jsonResult(map[string]any{"status": "error", "tool": toolName, "error": execErr.Error(), "fallback": alts})
			}
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"exit_code": exitCode,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

var reUploadSoftReject = regexp.MustCompile(`(?i)\"(?:ok|success|uploaded|valid|accepted)\"\s*:\s*false|\b(?:invalid|rejected|disallowed|not allowed|unsupported|blocked|forbidden|unauthorized|denied|failed|error)\b`)

func extractUploadedReadbackURL(baseScopeURL, body string, locHdr string) string {
	candidates := []string{strings.TrimSpace(locHdr)}
	var doc map[string]any
	if json.Unmarshal([]byte(body), &doc) == nil && doc != nil {
		for _, k := range []string{"url", "file_url", "download_url", "path", "location", "uri"} {
			if s, _ := doc[k].(string); strings.TrimSpace(s) != "" {
				candidates = append(candidates, strings.TrimSpace(s))
			}
		}
		if data, ok := doc["data"].(map[string]any); ok {
			for _, k := range []string{"url", "file_url", "path", "location"} {
				if s, _ := data[k].(string); strings.TrimSpace(s) != "" {
					candidates = append(candidates, strings.TrimSpace(s))
				}
			}
		}
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if strings.HasPrefix(c, "http://") || strings.HasPrefix(c, "https://") {
			return c
		}
		if strings.HasPrefix(c, "/") {
			if resolved := resolveEndpointURL(baseScopeURL, c); resolved != "" {
				return resolved
			}
		}
	}
	return ""
}

// runHexStrikeFileUploadProbes ports FileUploadTestingFramework logic natively in Go
// under authorizeWebTargets + !dryRun + ProgramProfile controls.
func (t *ToolSet) runHexStrikeFileUploadProbes(ctx context.Context, rawTarget string, assetID int64) (actool.Result, error) {
	if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun) {
		return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行文件上传主动探测"), nil
	}
	scopeURL := normalizeHexStrikeScopeURL(rawTarget)
	rel, err := t.preflightProgramHTTP(ctx, http.MethodPost, scopeURL)
	if err != nil {
		return toolError("【范围安全拦截】" + err.Error()), nil
	}
	defer rel()
	if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
		return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
	}
	client, err := t.buildHTTPClient(nil, false, true, 12*time.Second)
	if err != nil {
		return toolError(err.Error()), nil
	}
	canary := "ARTEX_UPLOAD_" + randomHexSmall(4)
	type uploadProbe struct {
		Name        string
		Filename    string
		ContentType string
		Content     string
	}
	probes := []uploadProbe{
		{Name: "svg_xss", Filename: "artex.svg", ContentType: "image/svg+xml", Content: fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg"><text>%s</text></svg>`, canary)},
		{Name: "polyglot_gif_php", Filename: "artex.gif", ContentType: "image/gif", Content: "GIF89a;" + canary},
		{Name: "double_ext", Filename: "artex.php.jpg", ContentType: "image/jpeg", Content: canary},
		{Name: "path_traversal_filename", Filename: "../artex_test.txt", ContentType: "text/plain", Content: canary},
	}
	results := make([]map[string]any, 0, len(probes))
	accepted := 0
	verifiedCount := 0
	host := extractHostFromRawURL(scopeURL)
	for _, p := range probes {
		if t.taskID > 0 {
			if wErr := WaitTargetGuard(ctx, t.taskID, scopeURL); wErr != nil {
				results = append(results, map[string]any{"probe": p.Name, "error": wErr.Error()})
				break
			}
		}
		boundary := "----ArtexUploadBoundary" + randomHexSmall(6)
		body := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n%s\r\n--%s--\r\n",
			boundary, p.Filename, p.ContentType, p.Content, boundary)
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, scopeURL, strings.NewReader(body))
		if rErr != nil {
			continue
		}
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		req.Header.Set("User-Agent", opsec.ActiveProfileForTarget(t.taskID, host).UserAgent)
		resp, dErr := client.Do(req)
		if dErr != nil {
			results = append(results, map[string]any{"probe": p.Name, "error": dErr.Error()})
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		bodyStr := string(b)
		flatHdrs := make(map[string]string, len(resp.Header))
		for k, vals := range resp.Header {
			if len(vals) > 0 {
				flatHdrs[k] = strings.Join(vals, ", ")
			}
		}
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && hasHTTPWAFContext(resp.StatusCode, ClassifyFailureCatchAll(resp.StatusCode, flatHdrs, bodyStr, true), bodyStr)) {
			RecordTargetGuardSignal(t.taskID, scopeURL, resp.StatusCode, FailWAFBlock, 0, bodyStr)
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			RecordTargetGuardSuccess(t.taskID, scopeURL)
		}

		is2xx := resp.StatusCode >= 200 && resp.StatusCode < 300
		softRejected := reUploadSoftReject.MatchString(bodyStr)
		readbackURL := extractUploadedReadbackURL(scopeURL, bodyStr, resp.Header.Get("Location"))
		readbackVerified := false
		if is2xx && !softRejected && readbackURL != "" {
			if rbRel, rbErr := t.preflightProgramHTTP(WithProgramSlotHeld(ctx), http.MethodGet, readbackURL); rbErr == nil {
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, readbackURL); vErr == nil {
					_ = WaitTargetGuard(ctx, t.taskID, readbackURL)
					if rbReq, gErr := http.NewRequestWithContext(ctx, http.MethodGet, readbackURL, nil); gErr == nil {
						rbReq.Header.Set("User-Agent", opsec.ActiveProfileForTarget(t.taskID, extractHostFromRawURL(readbackURL)).UserAgent)
						if rbResp, doErr := client.Do(rbReq); doErr == nil {
							rbBytes, _ := io.ReadAll(io.LimitReader(rbResp.Body, 8192))
							_ = rbResp.Body.Close()
							if rbResp.StatusCode >= 200 && rbResp.StatusCode < 300 && strings.Contains(string(rbBytes), canary) {
								readbackVerified = true
							}
						}
					}
				}
				rbRel()
			}
		}
		proofEcho := readbackVerified || (readbackURL != "" && strings.Contains(bodyStr, p.Filename))
		isAccepted := is2xx && !softRejected && proofEcho
		if isAccepted {
			accepted++
			if readbackVerified {
				verifiedCount++
			}
		}
		results = append(results, map[string]any{
			"probe":             p.Name,
			"filename":          p.Filename,
			"status_code":       resp.StatusCode,
			"soft_rejected":     softRejected,
			"readback_url":      readbackURL,
			"readback_verified": readbackVerified,
			"accepted":          isAccepted,
			"snippet":           previewToolOutput(bodyStr, 300),
		})
	}
	if accepted > 0 {
		conf := "observed"
		if verifiedCount > 0 {
			conf = "verified"
		}
		t.persistPrimitive(assetID, Primitive{
			Class:      ClassArbitraryWrite,
			Name:       "Permissive File Upload Probe Accepted",
			Confidence: conf,
			AssetID:    assetID,
			Yields:     []Capability{{Type: "UPLOAD", Key: "FILE_UPLOAD_SURFACE", Value: scopeURL}},
			Context:    map[string]any{"url": scopeURL, "accepted_probes": accepted, "readback_verified": verifiedCount, "source": "hexstrike_file_upload_probe"},
		}, verifiedCount > 0)
	}
	return jsonResult(map[string]any{
		"status":            "completed",
		"tool":              "file_upload_probe",
		"target":            scopeURL,
		"accepted_probes":   accepted,
		"readback_verified": verifiedCount,
		"results":           results,
	})
}

// analyzeCryptoRSAXOR executes pure-Go small RSA / single-byte XOR cryptographic checks natively.
func analyzeCryptoRSAXOR(ctx context.Context, runDir, filePath string) (actool.Result, error) {
	safeFile, err := resolveConfinedHexStrikePath(ctx, runDir, filePath)
	if err != nil {
		return toolError("【路径安全拦截】" + err.Error()), nil
	}
	rawBytes, rErr := os.ReadFile(safeFile)
	if rErr != nil {
		return toolErrorf("读取文件失败: %v", rErr), nil
	}
	maxRead := EffectiveMaxFieldBytes()
	if maxRead <= 0 {
		maxRead = 262144
	}
	if len(rawBytes) > maxRead {
		rawBytes = rawBytes[:maxRead]
	}
	text := strings.TrimSpace(string(rawBytes))
	report := map[string]any{
		"status":     "completed",
		"tool":       "crypto_rsa_xor",
		"file":       safeFile,
		"byte_count": len(rawBytes),
	}
	// Parse decimal (up to 2048-bit) or hex (0x...) RSA modulus N=...
	nBig := (*big.Int)(nil)
	hexRE := regexp.MustCompile(`(?i)\bn\s*[:=]\s*0x([0-9a-f]{4,1024})\b`)
	decRE := regexp.MustCompile(`(?i)\bn\s*[:=]\s*([0-9]{4,700})\b`)
	if m := hexRE.FindStringSubmatch(text); len(m) == 2 {
		if v, ok := new(big.Int).SetString(m[1], 16); ok && v.Sign() > 0 {
			nBig = v
		}
	} else if m := decRE.FindStringSubmatch(text); len(m) == 2 {
		if v, ok := new(big.Int).SetString(m[1], 10); ok && v.Sign() > 0 {
			nBig = v
		}
	}
	if nBig != nil {
		report["rsa_bit_length"] = nBig.BitLen()
		if nBig.Bit(0) == 0 && nBig.Cmp(big.NewInt(2)) > 0 {
			half := new(big.Int).Rsh(nBig, 1)
			report["rsa_small_factor_found"] = []string{"2", half.String()}
		} else {
			factored := false
			if nBig.BitLen() <= 64 {
				nVal := nBig.Uint64()
				for f := uint64(3); f*f <= nVal && f < 1000000; f += 2 {
					if nVal%f == 0 {
						report["rsa_small_factor_found"] = []uint64{f, nVal / f}
						factored = true
						break
					}
				}
			}
			if !factored && nBig.Bit(0) == 1 {
				// Bounded Fermat factorization check for dangerously close RSA primes (|p - q| small).
				a := new(big.Int).Sqrt(nBig)
				one := big.NewInt(1)
				if new(big.Int).Mul(a, a).Cmp(nBig) < 0 {
					a.Add(a, one)
				}
				b2 := new(big.Int)
				b := new(big.Int)
				for step := 0; step < 5000; step++ {
					b2.Mul(a, a)
					b2.Sub(b2, nBig)
					if b2.Sign() >= 0 {
						b.Sqrt(b2)
						if new(big.Int).Mul(b, b).Cmp(b2) == 0 {
							p := new(big.Int).Sub(a, b)
							q := new(big.Int).Add(a, b)
							if p.Cmp(one) > 0 && q.Cmp(one) > 0 {
								report["rsa_fermat_close_primes"] = []string{p.String(), q.String()}
							}
							break
						}
					}
					a.Add(a, one)
				}
			}
		}
	}
	// Printable ASCII score for single-byte XOR keys
	var bestKey byte
	var bestScore int
	var bestPreview string
	for k := 1; k < 256; k++ {
		kb := byte(k)
		score := 0
		sampleLen := len(rawBytes)
		if sampleLen > 128 {
			sampleLen = 128
		}
		buf := make([]byte, sampleLen)
		for i := 0; i < sampleLen; i++ {
			c := rawBytes[i] ^ kb
			buf[i] = c
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ' ' {
				score++
			}
		}
		if score > bestScore {
			bestScore = score
			bestKey = kb
			bestPreview = string(buf)
		}
	}
	report["best_single_byte_xor_key"] = fmt.Sprintf("0x%02x", bestKey)
	report["best_single_byte_xor_preview"] = previewToolOutput(bestPreview, 200)
	return jsonResult(report)
}

func randomHexSmall(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
