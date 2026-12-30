package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	allowedHexStrikeWebSurface = map[string]bool{
		"katana": true, "gau": true, "arjun": true, "feroxbuster": true,
		"ffuf": true, "httpx": true, "gobuster": true, "dirb": true,
		"dirsearch": true, "waybackurls": true, "paramspider": true, "x8": true,
		"hakrawler": true, "wafw00f": true, "whatweb": true,
	}
	allowedHexStrikeActiveWeb = map[string]bool{
		"dalfox": true, "nikto": true, "wpscan": true, "jaeles": true,
		"dotdotpwn": true, "xsser": true, "wfuzz": true, "zaproxy": true,
		"zap-cli": true, "hashpump": true, "file_upload_probe": true,
		"nuclei": true, "sqlmap": true, "commix": true,
		"joomscan": true, "droopescan": true, "tplmap": true, "sstimap": true,
	}
	allowedHexStrikeNetAD = map[string]bool{
		"enum4linux-ng": true, "enum4linux": true, "ldapsearch": true, "smbmap": true, "rpcclient": true,
		"netexec": true, "nxc": true, "crackmapexec": true,
		"impacket-getnpusers": true, "impacket-getuserspns": true,
		"impacket-secretsdump": true, "impacket-smbclient": true,
		"bloodhound-python": true, "kerbrute": true,
		"responder": true, "evil-winrm": true,
	}
	allowedHexStrikeCloudIaC = map[string]bool{
		"trivy": true, "checkov": true, "prowler": true, "kubescape": true,
		"scout": true, "cloudmapper": true, "kube-hunter": true,
		"kube-bench": true, "docker-bench-security": true, "terrascan": true,
		"clair": true, "falco": true, "pacu": true,
	}
	allowedHexStrikeBinary = map[string]bool{
		"radare2": true, "r2": true, "binwalk": true, "checksec": true,
		"analyzeheadless": true, "gdb": true, "gdb-peda": true,
		"ropgadget": true, "ropper": true, "one_gadget": true,
		"libc-database": true, "pwninit": true, "xxd": true, "strings": true,
		"objdump": true, "readelf": true, "nm": true, "volatility3": true, "volatility": true,
		"vol": true, "foremost": true, "steghide": true, "zsteg": true,
		"outguess": true, "exiftool": true, "tshark": true, "crypto_rsa_xor": true,
	}
)

var hexstrikeInventoryCatalog = map[string][]string{
	"web_surface":       {"katana", "gau", "arjun", "feroxbuster", "ffuf", "httpx", "gobuster", "dirb", "dirsearch", "waybackurls", "paramspider", "x8", "hakrawler", "wafw00f", "whatweb"},
	"subdomain_osint":   {"subfinder", "amass", "assetfinder", "findomain", "fierce", "dnsenum", "dnsrecon", "theHarvester", "sherlock", "trufflehog", "gitleaks"},
	"active_web":        {"dalfox", "nikto", "wpscan", "nuclei", "sqlmap", "commix", "jaeles", "dotdotpwn", "xsser", "wfuzz", "zap-cli", "hashpump", "joomscan", "droopescan", "sstimap"},
	"network_fast_scan": {"nmap", "rustscan", "masscan", "autorecon", "nbtscan", "arp-scan"},
	"network_ad":        {"enum4linux", "enum4linux-ng", "ldapsearch", "smbmap", "rpcclient", "netexec", "nxc", "crackmapexec", "bloodhound-python", "kerbrute", "impacket-GetNPUsers", "impacket-GetUserSPNs", "impacket-secretsdump", "impacket-smbclient", "responder", "evil-winrm"},
	"cred_audit":        {"john", "hashcat", "hydra", "medusa", "patator"},
	"cloud_iac":         {"trivy", "checkov", "prowler", "kubescape", "scout", "cloudmapper", "kube-hunter", "kube-bench", "docker-bench-security", "terrascan", "clair", "falco", "pacu"},
	"binary_forensics":  {"radare2", "r2", "binwalk", "checksec", "analyzeHeadless", "gdb", "gdb-peda", "ROPgadget", "ropper", "one_gadget", "pwninit", "libc-database", "xxd", "strings", "objdump", "readelf", "nm", "volatility", "volatility3", "vol", "foremost", "steghide", "zsteg", "outguess", "exiftool", "tshark"},
	"c2_msf":            {"msfconsole", "msfvenom"},
}

func resolveConfinedHexStrikePath(ctx context.Context, runDir, rawPath string) (string, error) {
	return resolveConfinedHexStrikePathMode(ctx, runDir, rawPath, false)
}

func resolveConfinedHexStrikeWritePath(ctx context.Context, runDir, rawPath string) (string, error) {
	return resolveConfinedHexStrikePathMode(ctx, runDir, rawPath, true)
}

func resolveConfinedHexStrikePathMode(ctx context.Context, runDir, rawPath string, isWrite bool) (string, error) {
	cleaned := normalizeCrossOSPath(rawPath)
	if cleaned == "" {
		return "", fmt.Errorf("本地路径不能为空")
	}
	// Reject POSIX-rooted (/etc/passwd), Windows root-relative (\Windows\...), and drive-relative (C:foo)
	// paths BEFORE PathPolicyFromContext or filepath.Join.
	if guard.IsUnsafePartialOrRootedPath(cleaned) {
		return "", fmt.Errorf("路径 %q 超出工作目录隔离边界", rawPath)
	}
	if strings.TrimSpace(runDir) == "" {
		return "", fmt.Errorf("缺少 runDir，拒绝访问本地文件系统")
	}
	return resolveConfinedTaskPath(ctx, runDir, cleaned, isWrite)
}

// preflightNetworkHost validates host/IP/CIDR targets against CLI flag injection, scope, CIDR bounds, and SSRF.
func preflightNetworkHost(ctx context.Context, t *ToolSet, rawHost string) (string, func(), error) {
	target := strings.TrimSpace(rawHost)
	if target == "" {
		return "", func() {}, fmt.Errorf("host 必填")
	}
	if strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\r\n\x00;`$&|><") {
		return "", func() {}, fmt.Errorf("host 包含非法参数或控制字符: %q", rawHost)
	}
	if _, cidr, err := net.ParseCIDR(target); err == nil && cidr != nil {
		if gov := getOrInitTaskBountyGovernor(t.taskID); gov != nil {
			if ipErr := gov.CheckIPScope(cidr.IP); ipErr != nil {
				return "", func() {}, fmt.Errorf("CIDR 目标超出范围: %w", ipErr)
			}
		}
		target = cidr.IP.String()
	}
	scopeURL := normalizeHexStrikeScopeURL(target)
	rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, scopeURL)
	if err != nil {
		return "", func() {}, err
	}
	if vErr := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); vErr != nil {
		rel()
		return "", func() {}, vErr
	}
	cleanHost := extractHostFromRawURL(scopeURL)
	if cleanHost == "" {
		cleanHost = target
	}
	return cleanHost, rel, nil
}

func isLoopbackProbeURL(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", false
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	pClean := strings.TrimSpace(u.Path)
	if pClean != "" && pClean != "/" && pClean != "/health" && pClean != "/api/health" {
		return "", false
	}
	h := strings.ToLower(strings.TrimRight(strings.TrimSpace(u.Hostname()), "."))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return "", false
	}
	return u.String(), true
}

func (t *ToolSet) recordMissingHexStrikeTool(toolName, hint string) {
	if t == nil || t.taskID <= 0 {
		return
	}
	GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
		Class:     FailMissingDep,
		Pivots:    []string{"native_artex_tool_failover"},
		Directive: fmt.Sprintf("External CLI %s is not installed locally; failing over cleanly to ARTEX native capabilities (%s).", toolName, hint),
	})
}

func unavailableHexStrikeResult(toolName string, alternatives []string, detail string) actool.Result {
	res, _ := jsonResult(map[string]any{
		"status":              "unavailable",
		"tool":                toolName,
		"reason":              "binary_not_installed",
		"detail":              detail,
		"native_alternatives": alternatives,
	})
	return res
}

func normalizeHexStrikeScopeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		return "https://" + s
	}
	return s
}

func previewToolOutput(out string, limit int) string {
	if limit <= 0 {
		limit = EffectiveMaxFieldBytes()
	}
	if limit <= 0 {
		limit = 2500
	}
	if len(out) <= limit {
		return out
	}
	return truncateUTF8Bytes(out, limit) + "\n...[truncated]"
}

func extractURLsFromCLIOutput(raw string, max int) []string {
	if max <= 0 {
		max = 50
	}
	seen := map[string]bool{}
	var urls []string
	addURL := func(u string) {
		u = strings.TrimSpace(strings.Trim(u, "\"',"))
		if u == "" || seen[u] {
			return
		}
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() && len(urls) < max {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) == nil {
				for _, k := range []string{"url", "URL", "request_url", "matched-at", "endpoint"} {
					if v, ok := obj[k].(string); ok {
						addURL(v)
					}
				}
				if req, ok := obj["request"].(map[string]any); ok {
					if v, ok := req["endpoint"].(string); ok {
						addURL(v)
					}
				}
				continue
			}
		}
		for _, tok := range strings.Fields(line) {
			if len(urls) >= max {
				break
			}
			if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
				addURL(tok)
			}
		}
	}
	return urls
}

// hexstrikeStatus returns local availability of HexStrike-bridged CLI binaries
// and optionally probes a loopback-only MCP server (:8888).
func (t *ToolSet) hexstrikeStatus() actool.CoreTool {
	return readTool(
		"hexstrike_status",
		"【HexStrike CLI 适配清点与回环状态探测】检查本地已安装的 HexStrike 生态安全命令行工具（katana/gau/arjun/feroxbuster/dalfox/nikto/wpscan/enum4linux-ng/ldapsearch/smbmap/rpcclient/trivy/checkov/prowler/radare2/binwalk/checksec），并可选探测仅限 127.0.0.1/localhost 的 HexStrike 服务状态。",
		obj(map[string]any{
			"probe_server": boolp("可选：是否尝试只读访问本地回环 HexStrike MCP 健康检查端口（默认 false）"),
			"server_url":   str("可选：本地回环服务 URL（仅允许 http(s)://127.0.0.1|localhost|::1，默认 http://127.0.0.1:8888/health）"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProbeServer bool   `json:"probe_server"`
				ServerURL   string `json:"server_url"`
			}
			_ = json.Unmarshal(input, &in)

			groups := make(map[string]map[string]string, len(hexstrikeInventoryCatalog))
			var available, missing []string
			for grp, names := range hexstrikeInventoryCatalog {
				m := make(map[string]string, len(names))
				for _, name := range names {
					if p, ok := lookupRunnerBinary(ctx, name); ok && p != "" {
						m[name] = p
						available = append(available, name)
					} else {
						m[name] = ""
						missing = append(missing, name)
					}
				}
				groups[grp] = m
			}

			resp := map[string]any{
				"status":    "ready",
				"groups":    groups,
				"available": available,
				"missing":   missing,
				"security_controls": map[string]any{
					"argv_only":         true,
					"shell_exec":        false,
					"loopback_only_mcp": true,
					"scope_preflight":   true,
					"dry_run_enforced":  true,
				},
			}

			if in.ProbeServer {
				probeURL := strings.TrimSpace(in.ServerURL)
				if probeURL == "" {
					probeURL = "http://127.0.0.1:8888/health"
				}
				safeURL, ok := isLoopbackProbeURL(probeURL)
				if !ok {
					return toolError("【安全拦截】hexstrike_status 仅允许探测本地回环地址（127.0.0.1 / localhost / ::1）"), nil
				}
				client := &http.Client{
					Timeout: 2 * time.Second,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, safeURL, nil)
				if err != nil {
					resp["server_probe"] = map[string]any{"url": safeURL, "reachable": false, "error": err.Error()}
				} else if r, err := client.Do(req); err != nil {
					resp["server_probe"] = map[string]any{"url": safeURL, "reachable": false, "error": err.Error()}
				} else {
					bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 1024))
					_ = r.Body.Close()
					resp["server_probe"] = map[string]any{
						"url":         safeURL,
						"reachable":   true,
						"status_code": r.StatusCode,
						"snippet":     string(bodyBytes),
					}
				}
			}
			return jsonResult(resp)
		},
	)
}

// hexstrikeWebSurface executes katana, gau, arjun, or feroxbuster safely under ARTEX scope and proxy policy.
func (t *ToolSet) hexstrikeWebSurface() actool.CoreTool {
	return readTool(
		"hexstrike_web_surface",
		"【Web 攻击面与隐藏参数发现（HexStrike CLI 适配）】在任务授权作用域与 OPSEC 代理策略下执行 katana / gau / arjun / feroxbuster，将范围内新发现的端点自动入队至 CRSRuntime。若工具未安装则平稳返回 unavailable 与原生替代方案。",
		obj(map[string]any{
			"tool":       str("工具名：katana | gau | arjun | feroxbuster | ffuf | httpx | gobuster | dirb | dirsearch | waybackurls | paramspider | x8 | hakrawler | wafw00f | whatweb"),
			"target":     str("目标 URL 或域名（须通过授权作用域校验）"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加安全 CLI 参数"},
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
			if !allowedHexStrikeWebSurface[toolName] {
				return toolErrorf("不支持的工具 %q（支持 katana / gau / arjun / feroxbuster / ffuf / httpx / gobuster / dirb / dirsearch / waybackurls / paramspider / x8 / hakrawler / wafw00f / whatweb）", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			target := strings.TrimSpace(in.Target)
			if target == "" {
				return toolError("target 必填"), nil
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			preMethod := http.MethodGet
			switch toolName {
			case "feroxbuster", "ffuf", "gobuster", "dirb", "dirsearch", "arjun", "x8":
				if isDryRun {
					return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行目录爆破或主动参数探测工具: " + toolName), nil
				}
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
			if isDryRun && !isSafeHTTPMethod(preMethod) {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止非安全 HTTP 方法: " + preMethod), nil
			}
			scopeURL := normalizeHexStrikeScopeURL(target)
			rel, err := t.preflightProgramHTTP(ctx, preMethod, scopeURL)
			if err != nil {
				return toolError("【范围安全拦截】" + err.Error()), nil
			}
			defer rel()
			if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
				return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
			}

			binPath, found := lookupRunnerBinary(ctx, toolName)
			alts := []string{"web_crawl_spa", "web_crawl_state_graph", "api_recon_harvest_static", "http_probe"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}

			host := extractHostFromRawURL(scopeURL)
			capProf := EffectiveCapabilityProfile(t.taskID)
			if capProf.StealthSuppressBrute {
				switch toolName {
				case "feroxbuster", "ffuf", "gobuster", "dirb", "dirsearch":
					return jsonResult(map[string]any{
						"status": "stealth_suppressed",
						"tool":   toolName,
						"error":  "Stealth Mode 抑制高噪目录爆破；请优先使用 passive/gau/waybackurls/katana/JS 审计。",
					})
				}
			}
			prof := opsec.ActiveProfileForTarget(t.taskID, host)
			stealthActive := capProf.StealthMode != "" && capProf.StealthMode != "off"
			stealthConc := capProf.StealthMaxConcurrent
			if stealthConc <= 0 {
				stealthConc = 1
			}
			stealthRL := 1
			stealthDelaySec := 0
			if stealthActive && capProf.StealthMaxRPS > 0 {
				stealthRL = max(1, int(math.Ceil(capProf.StealthMaxRPS)))
				if capProf.StealthMaxRPS < 1.0 {
					stealthDelaySec = max(1, int(math.Ceil(1.0/capProf.StealthMaxRPS)))
				}
			}
			var args []string
			switch toolName {
			case "katana":
				args = []string{"-u", scopeURL, "-silent", "-jsonl", "-H", "User-Agent: " + prof.UserAgent}
				if stealthActive {
					args = append(args, "-c", strconv.Itoa(stealthConc), "-rl", strconv.Itoa(stealthRL))
					if stealthDelaySec > 0 {
						args = append(args, "-delay", strconv.Itoa(stealthDelaySec))
					}
				}
			case "gau":
				args = []string{host}
			case "arjun":
				threads := "5"
				if stealthActive {
					threads = strconv.Itoa(stealthConc)
				}
				args = []string{"-u", scopeURL, "-oJ", "-", "-t", threads}
			case "feroxbuster":
				args = []string{"-u", scopeURL, "--silent", "--json", "-A", "-H", "User-Agent: " + prof.UserAgent}
				if stealthActive {
					args = append(args, "-t", strconv.Itoa(stealthConc), "--rate-limit", strconv.Itoa(stealthRL))
				} else {
					args = append(args, "-t", "10")
				}
			case "ffuf":
				args = []string{"-u", strings.TrimRight(scopeURL, "/") + "/FUZZ", "-of", "json", "-s", "-H", "User-Agent: " + prof.UserAgent}
				if stealthActive {
					args = append(args, "-rate", strconv.Itoa(stealthRL), "-t", strconv.Itoa(stealthConc), "-p", "0.2")
				}
			case "httpx":
				args = []string{"-u", scopeURL, "-json", "-silent", "-H", "User-Agent: " + prof.UserAgent}
				if stealthActive {
					args = append(args, "-rl", strconv.Itoa(stealthRL), "-threads", strconv.Itoa(stealthConc))
				}
			case "gobuster":
				args = []string{"dir", "-u", scopeURL, "-q", "--no-error", "-a", prof.UserAgent}
				if stealthActive {
					args = append(args, "-t", strconv.Itoa(stealthConc), "--delay", strconv.Itoa(max(200, stealthDelaySec*1000))+"ms")
				}
			case "dirb":
				args = []string{scopeURL, "-S", "-a", prof.UserAgent}
			case "dirsearch":
				args = []string{"-u", scopeURL, "--format=json", "-q", "--user-agent", prof.UserAgent}
				if stealthActive {
					args = append(args, "-t", strconv.Itoa(stealthConc), "--delay", strconv.Itoa(max(1, stealthDelaySec)))
				}
			case "waybackurls":
				args = []string{host}
			case "paramspider":
				args = []string{"-d", host, "-s"}
			case "x8":
				args = []string{"-u", scopeURL, "-O", "json"}
				if stealthActive {
					args = append(args, "-c", strconv.Itoa(stealthConc))
				}
			case "hakrawler":
				args = []string{"-u", scopeURL, "-d", "2", "-insecure"}
				if stealthActive {
					args = append(args, "-t", strconv.Itoa(stealthConc))
				}
			case "wafw00f":
				args = []string{scopeURL, "-o", "-", "-f", "json", "-H", "User-Agent: " + prof.UserAgent}
			case "whatweb":
				args = []string{scopeURL, "--log-json=-", "-q", "--user-agent", prof.UserAgent}
			}
			args = append(args, safeExtra...)

			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnvForProfile(prof),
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
				return jsonResult(map[string]any{
					"status":   "error",
					"tool":     toolName,
					"error":    execErr.Error(),
					"fallback": alts,
				})
			}

			discovered := extractURLsFromCLIOutput(outText, 60)
			var inScope []string
			rt := t.CRSRuntime()
			for _, u := range discovered {
				if ok, _ := t.authorizeWebTarget(ctx, u); ok {
					inScope = append(inScope, u)
					if rt != nil {
						rt.QueueEndpoint(CRSSeedEndpoint{URL: u, Method: http.MethodGet, Source: "hexstrike_" + toolName})
					}
				}
			}
			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)

			return jsonResult(map[string]any{
				"status":             "completed",
				"tool":               toolName,
				"binary":             binPath,
				"target":             scopeURL,
				"exit_code":          exitCode,
				"discovered_inscope": len(inScope),
				"sample_endpoints":   inScope,
				"ingested":           ingested,
				"output":             previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeActiveWeb runs dalfox, nikto, or wpscan with dry-run protection, scope checks, and 403/429 backoff.
func (t *ToolSet) hexstrikeActiveWeb() actool.CoreTool {
	return writeTool(
		"hexstrike_active_web",
		"【主动 Web 扫描适配（HexStrike CLI 适配）】在作用域、非 Dry-Run 门控及代理策略下执行 dalfox / nikto / wpscan，命中 403/429 WAF 时自动记录 FailureIntelligence、轮换出口/UA 并降速重试；缺失二进制时平稳返回 unavailable。",
		obj(map[string]any{
			"tool":       str("工具名：dalfox | nikto | wpscan | nuclei | sqlmap | commix | jaeles | dotdotpwn | xsser | wfuzz | zap-cli | hashpump | file_upload_probe | joomscan | droopescan | tplmap | sstimap"),
			"target":     str("目标 URL（须通过授权作用域校验）"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加安全 CLI 参数"},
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
			if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun) {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行主动 Web 漏洞扫描工具（hexstrike_active_web）"), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeActiveWeb[toolName] {
				return toolErrorf("不支持的工具 %q（支持 dalfox / nikto / wpscan / nuclei / sqlmap / commix / jaeles / dotdotpwn / xsser / wfuzz / zaproxy / zap-cli / hashpump / file_upload_probe / joomscan / droopescan / tplmap / sstimap）", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			scopeURL := normalizeHexStrikeScopeURL(in.Target)
			if scopeURL == "" {
				return toolError("target 必填"), nil
			}
			rel, err := t.preflightProgramHTTP(ctx, http.MethodPost, scopeURL)
			if err != nil {
				return toolError("【范围安全拦截】" + err.Error()), nil
			}
			released := false
			releaseOnce := func() {
				if !released {
					released = true
					rel()
				}
			}
			defer releaseOnce()
			if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
				return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
			}

			if toolName == "file_upload_probe" {
				// Release the outer slot so runHexStrikeFileUploadProbes acquires & releases its own slot cleanly at MaxConcurrent=1.
				releaseOnce()
				return t.runHexStrikeFileUploadProbes(ctx, in.Target, in.AssetID)
			}
			binPath, found := lookupRunnerBinary(ctx, toolName)
			alts := []string{"validate_finding", "web_rscan", "cli_run_adapted"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}

			host := extractHostFromRawURL(scopeURL)
			tb := GetTaskBlackboard(t.taskID)
			hostIntel := tb.QueryHostIntelligence(host, scopeURL)
			capProf := EffectiveCapabilityProfile(t.taskID)
			stealthActive := capProf.StealthMode != "" && capProf.StealthMode != "off"
			evasive := hostIntel.KnownWAF != "" || hostIntel.ConsecutiveBlocks >= 2 || stealthActive
			prof := opsec.ActiveProfileForTarget(t.taskID, host)
			cliEnv := t.buildCLIProxyEnvForProfile(prof)

			stealthConc := max(1, capProf.StealthMaxConcurrent)
			stealthRL := "5"
			stealthDelayMs := "250"
			stealthDelaySec := "1"
			if stealthActive && capProf.StealthMaxRPS > 0 {
				stealthRL = strconv.Itoa(max(1, int(math.Ceil(capProf.StealthMaxRPS))))
				stealthDelayMs = strconv.Itoa(max(250, int(math.Ceil(1000.0/capProf.StealthMaxRPS))))
				stealthDelaySec = strconv.Itoa(max(1, int(math.Ceil(1.0/capProf.StealthMaxRPS))))
			}

			buildArgs := func(ua string, slow bool) []string {
				var a []string
				switch toolName {
				case "dalfox":
					a = []string{"url", scopeURL, "--format", "json", "--user-agent", ua}
					if slow {
						a = append(a, "--delay", stealthDelayMs, "--worker", strconv.Itoa(stealthConc), "--waf-evasion")
					}
				case "nikto":
					a = []string{"-h", scopeURL, "-Format", "json", "-useragent", ua}
					if slow {
						a = append(a, "-Pause", stealthDelaySec)
					}
				case "wpscan":
					a = []string{"--url", scopeURL, "--format", "json", "--no-banner", "--user-agent", ua}
					if slow {
						a = append(a, "--throttle", stealthDelayMs)
					}
				case "nuclei":
					a = []string{"-u", scopeURL, "-jsonl", "-silent", "-H", "User-Agent: " + ua}
					if slow {
						a = append(a, "-rate-limit", stealthRL, "-c", strconv.Itoa(stealthConc), "-timeout", "10")
					}
				case "sqlmap":
					a = []string{"-u", scopeURL, "--batch", "--user-agent=" + ua}
					if slow {
						a = append(a, "--random-agent", "--tamper=space2comment,between", "--delay="+stealthDelaySec, "--threads="+strconv.Itoa(stealthConc))
					}
				case "commix":
					a = []string{"--url=" + scopeURL, "--batch", "--user-agent=" + ua}
				case "jaeles":
					a = []string{"scan", "-u", scopeURL, "--no-background"}
				case "dotdotpwn":
					a = []string{"-m", "http-url", "-u", scopeURL, "-b", "-q"}
				case "xsser":
					a = []string{"-u", scopeURL, "--auto"}
				case "wfuzz":
					a = []string{"-u", strings.TrimRight(scopeURL, "/") + "/FUZZ", "--hc", "404"}
				case "zaproxy", "zap-cli":
					a = []string{"quick-scan", "--self-contained", scopeURL}
				case "joomscan":
					a = []string{"-u", scopeURL}
				case "droopescan":
					a = []string{"scan", "-u", scopeURL}
				case "tplmap", "sstimap":
					a = []string{"-u", scopeURL}
				case "hashpump":
					if len(safeExtra) == 0 {
						a = []string{"--help"}
					} else {
						a = []string{}
					}
				}
				return append(a, safeExtra...)
			}

			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       buildArgs(prof.UserAgent, evasive),
				Env:        cliEnv,
				WorkingDir: t.runDir,
				Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
			})
			outText := ""
			exitCode := 0
			if res != nil {
				outText = res.Output
				exitCode = res.ExitCode
			}
			lowOut := strings.ToLower(outText)
			adapted := false
			hasHexBlock := func(lo string) bool {
				return strings.Contains(lo, "429") || strings.Contains(lo, "too many requests") || strings.Contains(lo, "403 forbidden")
			}
			if hasHexBlock(lowOut) {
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
					fc := ClassifyFailure(0, nil, outText)
					if fc.Class == FailNone {
						cls := FailWAFBlock
						if strings.Contains(lowOut, "429") || strings.Contains(lowOut, "too many requests") {
							cls = FailRateLimited
						}
						fc = FailureClassification{
							Class:     cls,
							WAFVendor: hostIntel.KnownWAF,
							Pivots:    []string{"rotate_egress", "evasive_rate_limit"},
							Directive: "HexStrike active scanner " + toolName + " hit WAF/429; rotating egress & retrying throttled.",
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
						ToolName:        "hexstrike_" + toolName,
						Class:           fc.Class,
						Success:         false,
						Technique:       fmt.Sprintf("evasive_wave_%d", attempt),
						IdentityProfile: prof.ID,
						ErrorSample:     previewToolOutput(outText, 400),
					})
					_ = WaitTargetGuard(ctx, t.taskID, scopeURL)
					_ = triggerEgressRotate(t.taskID, host, "hexstrike_"+toolName+"_blocked")
					rotProf := opsec.RotateTargetProfile(t.taskID, host)
					rRes, rErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
						Program:    binPath,
						Args:       buildArgs(rotProf.UserAgent, true),
						Env:        t.buildCLIProxyEnvForProfile(rotProf),
						WorkingDir: t.runDir,
						Timeout:    t.scaledExecTimeout(ctx, 60*time.Second),
					})
					if rErr != nil || rRes == nil {
						zeroProgressStreak++
						if unlimitedCLI && zeroProgressStreak >= stallCutoff {
							break
						}
						continue
					}
					outText = rRes.Output
					exitCode = rRes.ExitCode
					execErr = nil
					lowOut = strings.ToLower(outText)
					if !hasHexBlock(lowOut) {
						RecordTargetGuardSuccess(t.taskID, host)
						tb.RecordBreakthrough(host, fc.WAFVendor, scopeURL, "hexstrike_"+toolName, "evasive_retry", "", "", "", t.egressProxy, rotProf.ID)
						break
					}
					sigSample := truncateUTF8Bytes(lowOut, 256)
					curSig := fmt.Sprintf("%d:%d:%s", exitCode, len(lowOut), sigSample)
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
			} else if execErr == nil {
				RecordTargetGuardSuccess(t.taskID, host)
			}
			if execErr != nil && outText == "" {
				return jsonResult(map[string]any{
					"status":   "error",
					"tool":     toolName,
					"error":    execErr.Error(),
					"fallback": alts,
				})
			}

			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)
			return jsonResult(map[string]any{
				"status":    "completed",
				"tool":      toolName,
				"binary":    binPath,
				"target":    scopeURL,
				"adapted":   adapted,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeNetworkADAudit runs read-only SMB/LDAP/AD service enumeration via enum4linux-ng, ldapsearch, smbmap, or rpcclient.
func (t *ToolSet) hexstrikeNetworkADAudit() actool.CoreTool {
	return readTool(
		"hexstrike_network_ad_audit",
		"【内网服务与 AD 只读枚举（HexStrike CLI 适配）】在任务作用域允许下执行 enum4linux-ng / ldapsearch / smbmap / rpcclient 对授权主机执行只读目录/共享/策略审计；二进制缺失时自动返回 unavailable 与原生替代方案。",
		obj(map[string]any{
			"tool":       str("工具名：enum4linux-ng | enum4linux | ldapsearch | smbmap | rpcclient | netexec | nxc | crackmapexec | impacket-getnpusers | impacket-getuserspns | impacket-secretsdump | impacket-smbclient | bloodhound-python | kerbrute | responder | evil-winrm"),
			"host":       str("目标主机名或 IP（须在任务授权作用域内）"),
			"base_dn":    str("可选：LDAP 查询 Base DN（用于 ldapsearch）"),
			"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加安全 CLI 参数"},
			"asset_id":   intp("可选：关联资产 ID"),
		}, "tool", "host"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool      string   `json:"tool"`
				Host      string   `json:"host"`
				BaseDN    string   `json:"base_dn"`
				ExtraArgs []string `json:"extra_args"`
				AssetID   int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeNetAD[toolName] {
				return toolErrorf("不支持的工具 %q（支持 enum4linux-ng / enum4linux / ldapsearch / smbmap / rpcclient / netexec / nxc / crackmapexec / impacket-* / bloodhound-python / kerbrute / responder / evil-winrm）", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if (toolName == "responder" || toolName == "evil-winrm" || toolName == "impacket-secretsdump") && (isDryRun || !t.isLabAuthorized()) {
				return toolError("【授权拦截】" + toolName + " 仅允许在 AllowPrivateLab=true 且非 dry_run 模式下执行"), nil
			}
			if isDryRun {
				switch toolName {
				case "netexec", "nxc", "crackmapexec", "bloodhound-python", "kerbrute", "impacket-getnpusers", "impacket-getuserspns":
					return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行主动 AD/SMB 枚举与认证测试工具: " + toolName), nil
				}
			}
			cleanHost, rel, pErr := preflightNetworkHost(ctx, t, in.Host)
			if pErr != nil {
				return toolError("【范围/网络安全拦截】" + pErr.Error()), nil
			}
			defer rel()

			execName := toolName
			binPath, found := lookupRunnerBinary(ctx, execName)
			if !found && strings.HasPrefix(toolName, "impacket-") {
				altPy := strings.TrimPrefix(toolName, "impacket-") + ".py"
				if p2, ok2 := lookupRunnerBinary(ctx, altPy); ok2 {
					binPath, found = p2, true
				}
			}
			alts := []string{"infra_middleware_audit", "service_fingerprint", "tls_inspect"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}

			var args []string
			switch toolName {
			case "enum4linux-ng":
				args = []string{"-A", cleanHost, "-oJ", "-"}
			case "enum4linux":
				args = []string{"-a", cleanHost}
			case "ldapsearch":
				baseDN := strings.TrimSpace(in.BaseDN)
				if baseDN == "" {
					args = []string{"-x", "-H", "ldap://" + cleanHost, "-s", "base", "namingContexts"}
				} else {
					args = []string{"-x", "-H", "ldap://" + cleanHost, "-b", baseDN, "(objectClass=*)"}
				}
			case "smbmap":
				args = []string{"-H", cleanHost}
			case "rpcclient":
				args = []string{"-U", "", "-N", cleanHost, "-c", "srvinfo"}
			case "netexec", "nxc", "crackmapexec":
				args = []string{"smb", cleanHost, "--shares"}
			case "impacket-getnpusers", "impacket-getuserspns", "impacket-secretsdump":
				args = []string{"-no-pass", cleanHost}
			case "impacket-smbclient":
				args = []string{cleanHost}
			case "bloodhound-python":
				args = []string{"-d", cleanHost, "-c", "All", "--zip"}
			case "kerbrute":
				args = []string{"userenum", "-d", cleanHost}
			case "responder":
				args = []string{"-I", "eth0", "-A"}
			case "evil-winrm":
				args = []string{"-i", cleanHost}
			}
			args = append(args, safeExtra...)

			prof := opsec.ActiveProfileForTarget(t.taskID, cleanHost)
			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnvForProfile(prof),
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
				"host":      cleanHost,
				"exit_code": exitCode,
				"ingested":  ingested,
				"output":    previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeCloudIaCTrivy executes trivy, checkov, or prowler under PathPolicy & scope guards.
func (t *ToolSet) hexstrikeCloudIaCTrivy() actool.CoreTool {
	return readTool(
		"hexstrike_cloud_iac_trivy",
		"【云/容器/IaC 配置与镜像审计（HexStrike CLI 适配）】受控执行 trivy / checkov / prowler 扫描工作区内 IaC 目录或云环境配置，提取高危配置缺陷写入 PrimitiveGraph；本地二进制缺失时平稳返回 unavailable。",
		obj(map[string]any{
			"tool":        str("工具名：trivy | checkov | prowler | kubescape | scout | cloudmapper | kube-hunter | kube-bench | docker-bench-security | terrascan | clair | falco | pacu"),
			"target_path": str("可选：工作区内的本地目录或镜像 tar/Dockerfile 路径（受 PathPolicy 隔离校验）"),
			"target":      str("可选：目标地址/云服务标识（当扫描远端目标时校验作用域）"),
			"provider":    str("可选：prowler 云厂商标识（aws | azure | gcp）"),
			"extra_args":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加安全 CLI 参数"},
			"asset_id":    intp("可选：关联资产 ID"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool       string   `json:"tool"`
				TargetPath string   `json:"target_path"`
				Target     string   `json:"target"`
				Provider   string   `json:"provider"`
				ExtraArgs  []string `json:"extra_args"`
				AssetID    int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			if !allowedHexStrikeCloudIaC[toolName] {
				return toolErrorf("不支持的工具 %q（支持 trivy / checkov / prowler / kubescape / scout / cloudmapper / kube-hunter / kube-bench / docker-bench-security / terrascan / clair / falco / pacu）", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(toolName); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, toolName, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}

			var safePath string
			if strings.TrimSpace(in.TargetPath) != "" {
				resolved, pErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.TargetPath)
				if pErr != nil {
					return toolError("【路径安全拦截】" + pErr.Error()), nil
				}
				safePath = resolved
			}
			if strings.TrimSpace(in.Target) != "" {
				scopeURL := normalizeHexStrikeScopeURL(in.Target)
				rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, scopeURL)
				if err != nil {
					return toolError("【范围安全拦截】" + err.Error()), nil
				}
				defer rel()
				if err := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); err != nil {
					return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
				}
			}
			if safePath == "" && strings.TrimSpace(in.Target) == "" && strings.TrimSpace(in.Provider) == "" {
				return toolError("必须提供 target_path、target 或 provider 之一"), nil
			}
			if toolName == "checkov" && safePath == "" {
				return toolError("checkov 必须提供 target_path 指向工作区内受控目录（不允许回退至 target）"), nil
			}
			if toolName == "terrascan" && safePath == "" {
				return toolError("terrascan 需要 target_path 指向 confined 目录"), nil
			}

			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if toolName == "pacu" && (isDryRun || !t.isLabAuthorized()) {
				return toolError("【授权拦截】pacu 仅允许在 AllowPrivateLab=true 且非 dry_run 模式下运行"), nil
			}
			if toolName == "kube-hunter" && isDryRun {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行主动远端集群探测 kube-hunter"), nil
			}
			binPath, found := lookupRunnerBinary(ctx, toolName)
			alts := []string{"cloud_audit_surface", "k8s_surface_audit", "sast_scan"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(toolName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(toolName, alts, "binary not found in PATH"), nil
			}

			var args []string
			switch toolName {
			case "trivy":
				if safePath != "" {
					args = []string{"config", "--format", "json", "--quiet", safePath}
				} else {
					args = []string{"image", "--format", "json", "--quiet", strings.TrimSpace(in.Target)}
				}
			case "checkov":
				if safePath == "" {
					return toolError("checkov 必须提供 target_path 指向工作区内受控目录（不允许回退至 target）"), nil
				}
				args = []string{"-d", safePath, "-o", "json", "--quiet"}
			case "prowler":
				prov := strings.TrimSpace(in.Provider)
				if prov == "" {
					prov = "aws"
				}
				args = []string{prov, "--output-formats", "json-ocsf"}
			case "kubescape":
				scanDir := safePath
				if scanDir == "" {
					args = []string{"scan", "--format", "json"}
				} else {
					args = []string{"scan", scanDir, "--format", "json"}
				}
			case "scout":
				prov := strings.TrimSpace(in.Provider)
				if prov == "" {
					prov = "aws"
				}
				args = []string{prov, "--no-browser"}
			case "cloudmapper":
				args = []string{"report"}
			case "kube-hunter":
				args = []string{"--remote", extractHostFromRawURL(normalizeHexStrikeScopeURL(in.Target)), "--report", "json"}
			case "kube-bench":
				args = []string{"run", "--json"}
			case "docker-bench-security":
				args = []string{"-l", "/dev/null"}
			case "terrascan":
				if safePath == "" {
					return toolError("terrascan 需要 target_path 指向 confined 目录"), nil
				}
				args = []string{"scan", "-d", safePath, "-o", "json"}
			case "clair":
				args = []string{"report", strings.TrimSpace(in.Target)}
			case "falco":
				args = []string{"--dry-run"}
			case "pacu":
				args = []string{"--help"}
			}
			args = append(args, safeExtra...)

			prof := opsec.ActiveProfileForTarget(t.taskID, extractHostFromRawURL(normalizeHexStrikeScopeURL(in.Target)))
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

			primsCreated := 0
			for _, parsed := range decodeCLIJSONObjects(outText) {
				findingCount := 0
				if results, ok := parsed["Results"].([]any); ok && len(results) > 0 {
					findingCount += len(results)
				}
				if resObj, ok := parsed["results"].(map[string]any); ok {
					for _, k := range []string{"failed_checks", "violations"} {
						if arr, ok2 := resObj[k].([]any); ok2 && len(arr) > 0 {
							findingCount += len(arr)
						}
					}
				}
				for _, k := range []string{"vulnerabilities", "failed_checks", "findings", "Controls", "controls", "tests"} {
					if arr, ok := parsed[k].([]any); ok && len(arr) > 0 {
						findingCount += len(arr)
					}
				}
				if statusCode, _ := parsed["status_code"].(string); strings.EqualFold(statusCode, "FAIL") {
					findingCount++
				}
				if statusStr, _ := parsed["Status"].(string); strings.EqualFold(statusStr, "FAIL") {
					findingCount++
				}
				if findingCount > 0 {
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassInfoLeak,
						Name:       fmt.Sprintf("%s IaC/Image Audit Findings (%d)", toolName, findingCount),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "CLOUD_IAM", Key: "IAC_AUDIT", Value: toolName}},
						Context:    map[string]any{"finding_count": findingCount, "source": "hexstrike_" + toolName},
					}, false)
					primsCreated++
					break
				}
			}
			ingested, _ := t.processCLIScanOutput(ctx, toolName, outText, in.AssetID)

			return jsonResult(map[string]any{
				"status":             "completed",
				"tool":               toolName,
				"binary":             binPath,
				"exit_code":          exitCode,
				"primitives_created": primsCreated,
				"ingested":           ingested,
				"output":             previewToolOutput(outText, 0),
			})
		},
	)
}

// hexstrikeBinaryForensics executes radare2/r2, binwalk, checksec, or analyzeHeadless on confined binaries.
func (t *ToolSet) hexstrikeBinaryForensics() actool.CoreTool {
	return readTool(
		"hexstrike_binary_forensics",
		"【二进制与固件只读取证（HexStrike CLI 适配）】在 PathPolicy 路径隔离下执行 radare2 / r2 / binwalk / checksec / analyzeHeadless 提取缓解机制与反汇编元数据；缺失二进制时平稳返回 unavailable 与原生替代方案。",
		obj(map[string]any{
			"tool":        str("工具名：radare2 | r2 | binwalk | checksec | analyzeHeadless | gdb | gdb-peda | ropgadget | ropper | one_gadget | libc-database | pwninit | xxd | strings | objdump | readelf | nm | volatility3 | volatility | vol | foremost | steghide | zsteg | outguess | exiftool | tshark | crypto_rsa_xor"),
			"binary_path": str("工作区内待分析的二进制/固件文件路径（受 PathPolicy 隔离校验）"),
			"extra_args":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：附加安全 CLI 参数"},
		}, "tool", "binary_path"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool       string   `json:"tool"`
				BinaryPath string   `json:"binary_path"`
				ExtraArgs  []string `json:"extra_args"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			rawTool := strings.TrimSpace(in.Tool)
			lowTool := strings.ToLower(rawTool)
			if !allowedHexStrikeBinary[lowTool] {
				return toolErrorf("不支持的二进制/取证工具 %q", in.Tool), nil
			}
			if sErr := t.checkProgramScannerAllowed(lowTool); sErr != nil {
				return toolError("【Program Profile 扫描器限制】" + sErr.Error()), nil
			}
			safeExtra, argErr := sanitizeCLIExtraArgsForTool(ctx, lowTool, t.runDir, in.ExtraArgs)
			if argErr != nil {
				return toolError("【参数安全拦截】" + argErr.Error()), nil
			}
			safeBin, pErr := resolveConfinedHexStrikePath(ctx, t.runDir, in.BinaryPath)
			if pErr != nil {
				return toolError("【路径安全拦截】" + pErr.Error()), nil
			}

			if lowTool == "crypto_rsa_xor" {
				return analyzeCryptoRSAXOR(ctx, t.runDir, in.BinaryPath)
			}
			execName := lowTool
			switch lowTool {
			case "analyzeheadless":
				execName = "analyzeHeadless"
			case "ropgadget":
				execName = "ROPgadget"
			}
			binPath, found := lookupRunnerBinary(ctx, execName)
			alts := []string{"debugger_triage_binary", "forge_find_gadgets", "cpg_build_whole_program_graph", "build_extract_api_signatures"}
			if !found || binPath == "" {
				t.recordMissingHexStrikeTool(execName, strings.Join(alts, ", "))
				return unavailableHexStrikeResult(execName, alts, "binary not found in PATH"), nil
			}

			resolveConfinedSiblingWrite := func(name string) (string, error) {
				cand := filepath.Join(filepath.Dir(safeBin), name)
				if p, err := resolveConfinedHexStrikeWritePath(ctx, t.runDir, cand); err == nil {
					return p, nil
				}
				return resolveConfinedHexStrikeWritePath(ctx, t.runDir, name)
			}

			var args []string
			switch lowTool {
			case "radare2", "r2":
				args = []string{"-q", "-c", "iI;aflj", safeBin}
			case "binwalk":
				args = []string{"-q", safeBin}
			case "checksec":
				args = []string{"--format=json", "--file=" + safeBin}
			case "analyzeheadless":
				outDir, wErr := resolveConfinedSiblingWrite("ghidra_proj")
				if wErr != nil {
					return toolError("【路径安全拦截】" + wErr.Error()), nil
				}
				args = []string{outDir, "artex_proj", "-import", safeBin, "-readOnly"}
			case "gdb", "gdb-peda":
				args = []string{"-batch", "-ex", "info file", "-ex", "info functions", safeBin}
			case "ropgadget":
				args = []string{"--binary", safeBin, "--only", "pop|ret|syscall"}
			case "ropper":
				args = []string{"--file", safeBin, "--nocolor"}
			case "one_gadget":
				args = []string{safeBin}
			case "xxd":
				args = []string{"-l", "512", safeBin}
			case "strings":
				args = []string{"-n", "6", safeBin}
			case "objdump":
				args = []string{"-d", "-M", "intel", safeBin}
			case "readelf":
				args = []string{"-h", "-S", "-s", safeBin}
			case "nm":
				args = []string{"-C", safeBin}
			case "volatility3", "vol":
				args = []string{"-f", safeBin, "windows.info"}
			case "volatility":
				args = []string{"-f", safeBin, "imageinfo"}
			case "pwninit":
				args = []string{"--bin", safeBin, "--no-template"}
			case "libc-database":
				args = []string{"identify", safeBin}
			case "steghide":
				args = []string{"info", safeBin, "-p", ""}
			case "zsteg":
				args = []string{"-a", safeBin}
			case "outguess":
				outFile, wErr := resolveConfinedSiblingWrite("outguess_extracted.bin")
				if wErr != nil {
					return toolError("【路径安全拦截】" + wErr.Error()), nil
				}
				args = []string{"-r", safeBin, outFile}
			case "foremost":
				outDir, wErr := resolveConfinedSiblingWrite("foremost_out")
				if wErr != nil {
					return toolError("【路径安全拦截】" + wErr.Error()), nil
				}
				args = []string{"-t", "all", "-i", safeBin, "-o", outDir}
			case "exiftool":
				args = []string{"-j", safeBin}
			case "tshark":
				args = []string{"-r", safeBin, "-c", "100", "-T", "json"}
			default:
				args = []string{safeBin}
			}
			args = append(args, safeExtra...)

			res, execErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    binPath,
				Args:       args,
				Env:        t.buildCLIProxyEnv(),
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
				return jsonResult(map[string]any{"status": "error", "tool": execName, "error": execErr.Error(), "fallback": alts})
			}
			return jsonResult(map[string]any{
				"status":      "completed",
				"tool":        execName,
				"binary":      binPath,
				"binary_path": safeBin,
				"exit_code":   exitCode,
				"output":      previewToolOutput(outText, 0),
			})
		},
	)
}
