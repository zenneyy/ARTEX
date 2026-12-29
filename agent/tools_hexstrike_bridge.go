package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Hard-blocked dangerous / broken / simulated HEXStrike server endpoints (Phase 4 firewall bridge).
var blockedHexStrikeRemotePrefixes = []string{
	"/api/command",
	"/api/files",
	"/api/python",
	"/api/tools/burpsuite",
	"/api/vuln-intel/threat-feeds",
	"/api/intelligence/zero_day_research",
	"/api/intelligence/dashboard",
	"/api/error-recovery/test",
}

var blockedHexStrikeToolTokens = map[string]bool{
	"burpsuite_scan":                       true,
	"zero_day_research":                    true,
	"vulnerability_intelligence_dashboard": true,
	"create_scan_summary":                  true,
	"test_error_recovery":                  true,
	"_find_vulnerabilities_by_pattern":     true,
	"_execute_parallel_step":               true,
	"threat-feeds":                         true,
}

var allowedHexStrikeIntelligenceRoutes = map[string]bool{
	"/health":                                true,
	"/api/health":                            true,
	"/api/intelligence/technology-detection": true,
	"/api/intelligence/select-tools":         true,
	"/api/intelligence/optimize-parameters":  true,
	"/api/vuln-intel/cve-monitor":            true,
	"/api/error-handling/classify-error":     true,
}

// Read-only passive / intelligence routes permitted during dry-run mode.
var dryRunSafeHexStrikeBridgeSuffixes = map[string]bool{
	"/health":                                true,
	"/api/health":                            true,
	"/api/intelligence/technology-detection": true,
	"/api/intelligence/select-tools":         true,
	"/api/intelligence/optimize-parameters":  true,
	"/api/vuln-intel/cve-monitor":            true,
	"/api/error-handling/classify-error":     true,
	"/api/tools/subfinder":                   true,
	"/api/tools/amass":                       true,
	"/api/tools/assetfinder":                 true,
	"/api/tools/waybackurls":                 true,
	"/api/tools/gau":                         true,
	"/api/tools/dnsenum":                     true,
	"/api/tools/fierce":                      true,
	"/api/tools/theharvester":                true,
	"/api/tools/whois":                       true,
	"/api/tools/dig":                         true,
	"/api/tools/checksec":                    true,
	"/api/tools/strings":                     true,
	"/api/tools/readelf":                     true,
	"/api/tools/objdump":                     true,
	"/api/tools/exiftool":                    true,
	"/api/tools/binwalk":                     true,
}

func validateHexStrikeBridgeRoute(rawEndpoint string) (string, error) {
	ep := strings.TrimSpace(rawEndpoint)
	if ep == "" {
		return "", fmt.Errorf("endpoint 必填")
	}
	// Reject query strings, fragments, backslashes, NUL/control bytes, and raw traversal markers.
	if strings.ContainsAny(ep, "?#\\\x00\r\n") {
		return "", fmt.Errorf("安全拦截：HEXStrike 桥接路径含非法字符或查询/片段注入 %q", rawEndpoint)
	}
	// Fixed-point percent-decode (rejecting >3 rounds or any residual '%' smuggling).
	decoded := ep
	for i := 0; i < 6; i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接路径包含非法 URL 编码 %q", rawEndpoint)
		}
		if next == decoded {
			break
		}
		decoded = next
	}
	if strings.Contains(decoded, "%") || strings.ContainsAny(decoded, "?#\\\x00\r\n") {
		return "", fmt.Errorf("安全拦截：HEXStrike 桥接解码后路径仍含编码/非法字符 %q", rawEndpoint)
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." || seg == "." {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接禁止路径穿越段 %q", rawEndpoint)
		}
	}
	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	cleaned := path.Clean(decoded)
	if !strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("安全拦截：HEXStrike 桥接规范化路径非法 %q", rawEndpoint)
	}
	low := strings.ToLower(cleaned)
	for _, blk := range blockedHexStrikeRemotePrefixes {
		if (low == blk || strings.HasPrefix(low, blk+"/")) && !strings.HasPrefix(low, "/api/tools/burpsuite-alternative") {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接禁止调用危险/未硬化或模拟端点 %q", cleaned)
		}
	}
	for tok := range blockedHexStrikeToolTokens {
		if strings.Contains(low, tok) {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接拒绝已知模拟桩或失效接口 %q", tok)
		}
	}
	if !strings.HasPrefix(low, "/api/tools/") && !allowedHexStrikeIntelligenceRoutes[low] {
		return "", fmt.Errorf("仅允许桥接作用域受控的 /api/tools/*、安全智能诊断端点或 /health 端点 (got %q)", cleaned)
	}
	return cleaned, nil
}

// hexstrikeRemoteBridge provides a strict scoped loopback-only firewall proxy
// to an optional running hexstrike_server.py (:8888), blocking raw shell/file endpoints and simulated stubs.
func (t *ToolSet) hexstrikeRemoteBridge() actool.CoreTool {
	return writeTool(
		"hexstrike_remote_bridge",
		"【HEXStrike 受控回环防火墙桥接】仅通过本地回环（127.0.0.1/localhost/::1）安全转发经过 ARTEX 作用域、SSRF 与 ProgramProfile 校验的 /api/tools/* 请求至可选 HexStrike MCP 服务；自动硬拦截 /api/command、/api/files/*、/api/python/*、失效 burpsuite_scan 与全部已知模拟桩。",
		obj(map[string]any{
			"endpoint":   str("HexStrike API 路径，例如 /api/tools/katana 或 /api/tools/nuclei"),
			"server_url": str("可选：回环基础 URL（默认 http://127.0.0.1:8888）"),
			"payload":    map[string]any{"type": "object", "description": "请求 JSON 负载（其中的 target/url/domain/host 将经过授权范围校验）"},
			"ingest_as":  str("可选：将输出喂给 cli_ingest_scan_output 解析的工具名，如 nuclei/katana/httpx/nmap"),
			"asset_id":   intp("可选：关联资产 ID"),
		}, "endpoint"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Endpoint  string         `json:"endpoint"`
				ServerURL string         `json:"server_url"`
				Payload   map[string]any `json:"payload"`
				IngestAs  string         `json:"ingest_as"`
				AssetID   int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			ep, err := validateHexStrikeBridgeRoute(in.Endpoint)
			if err != nil {
				return toolError("【HEXStrike 防火墙拦截】" + err.Error()), nil
			}
			base := strings.TrimRight(strings.TrimSpace(in.ServerURL), "/")
			if base == "" {
				base = "http://127.0.0.1:8888"
			}
			safeBase, ok := isLoopbackProbeURL(base)
			if !ok {
				return toolError("【安全拦截】hexstrike_remote_bridge 仅允许连接本地回环地址 (127.0.0.1 / localhost / ::1)"), nil
			}

			// Recursively enforce ARTEX RoE + ProgramProfile + SSRF checks on all target fields/arrays inside payload.
			var targets []string
			collectHexStrikePayloadTargets(in.Payload, "", &targets)
			for _, target := range targets {
				rawHost := extractHostFromRawURL(target)
				if _, cidr, cErr := net.ParseCIDR(rawHost); cErr == nil && cidr != nil {
					if gov := getOrInitTaskBountyGovernor(t.taskID); gov != nil {
						if ipErr := gov.CheckIPScope(cidr.IP); ipErr != nil {
							return toolError("【CIDR/范围安全拦截】" + ipErr.Error()), nil
						}
					}
					if ok, reason := t.checkTaskScope(target); !ok {
						return toolError("【范围/ProgramProfile 拦截】" + reason), nil
					}
					continue
				}
				if rel, pErr := t.preflightProgramHTTP(ctx, http.MethodPost, target); pErr != nil {
					return toolError("【范围/ProgramProfile 拦截】" + pErr.Error()), nil
				} else {
					rel()
				}
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, target); vErr != nil {
					return toolError("【SSRF 拦截】" + vErr.Error()), nil
				}
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if isDryRun && !dryRunSafeHexStrikeBridgeSuffixes[strings.ToLower(ep)] {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止通过桥接调用主动扫描、模糊测试或利用端点: " + ep), nil
			}

			method := http.MethodPost
			var bodyReader io.Reader
			if ep == "/health" || ep == "/api/health" {
				method = http.MethodGet
			} else {
				rawBody, _ := json.Marshal(in.Payload)
				bodyReader = bytes.NewReader(rawBody)
			}
			req, rErr := http.NewRequestWithContext(ctx, method, strings.TrimRight(safeBase, "/")+ep, bodyReader)
			if rErr != nil {
				return toolErrorf("构造请求失败: %v", rErr), nil
			}
			req.Header.Set("Content-Type", "application/json")
			client := &http.Client{
				Timeout: 60 * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, dErr := client.Do(req)
			if dErr != nil {
				return unavailableHexStrikeResult("hexstrike_remote_bridge", []string{"hexstrike_web_surface", "hexstrike_active_web", "hexstrike_subdomain_osint"}, dErr.Error()), nil
			}
			defer resp.Body.Close()
			maxRead := int64(EffectiveMaxFieldBytes())
			if maxRead < 262144 {
				maxRead = 262144
			}
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
			respText := string(respBytes)

			var parsed map[string]any
			_ = json.Unmarshal(respBytes, &parsed)
			var ingested map[string]any
			ingestTool := strings.TrimSpace(in.IngestAs)
			if ingestTool == "" && strings.HasPrefix(strings.ToLower(ep), "/api/tools/") {
				cand := strings.ToLower(strings.TrimPrefix(ep, "/api/tools/"))
				if idx := strings.IndexByte(cand, '/'); idx > 0 {
					cand = cand[:idx]
				}
				switch cand {
				case "katana", "gau", "nuclei", "httpx", "nmap", "nmap_advanced", "rustscan", "masscan",
					"whatweb", "wafw00f", "arjun", "ffuf", "dalfox", "sqlmap", "http_probe",
					"subfinder", "amass", "feroxbuster", "dirsearch", "gobuster", "nikto", "wpscan",
					"trivy", "checkov", "prowler", "kubescape", "terrascan", "kube-hunter",
					"theharvester", "fierce", "dnsenum", "dnsrecon", "sherlock",
					"netexec", "nxc", "crackmapexec", "bloodhound", "bloodhound-python", "enum4linux", "enum4linux-ng",
					"ldapsearch", "smbmap", "rpcclient", "hydra", "medusa", "patator", "john", "hashcat":
					ingestTool = cand
				}
			}
			if ingestTool != "" {
				ingestRaw := respText
				for _, k := range []string{"stdout", "output", "raw_output", "result"} {
					if s, ok := parsed[k].(string); ok && strings.TrimSpace(s) != "" {
						ingestRaw = s
						break
					}
				}
				ingested, _ = t.processCLIScanOutput(ctx, ingestTool, ingestRaw, in.AssetID)
			}
			return jsonResult(map[string]any{
				"status":      "completed",
				"endpoint":    ep,
				"http_status": resp.StatusCode,
				"ingested":    ingested,
				"result":      parsed,
				"output":      previewToolOutput(respText, 0),
			})
		},
	)
}

func collectHexStrikePayloadTargets(v any, keyHint string, out *[]string) {
	isTargetKey := func(k string) bool {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "url", "urls", "target", "targets", "target_url", "target_urls",
			"domain", "domains", "host", "hosts", "ip", "ips", "endpoint", "endpoints",
			"rhost", "rhosts", "cidr", "cidrs", "callback", "callbacks", "callback_url",
			"webhook", "webhooks", "webhook_url", "oob_url", "oob":
			return true
		}
		return false
	}
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			collectHexStrikePayloadTargets(val, k, out)
		}
	case []any:
		for _, item := range tv {
			collectHexStrikePayloadTargets(item, keyHint, out)
		}
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return
		}
		if isTargetKey(keyHint) || strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
			*out = append(*out, normalizeHexStrikeScopeURL(s))
		}
	}
}
