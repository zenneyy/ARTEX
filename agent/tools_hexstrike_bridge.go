package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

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
	"burpsuite_scan":                     true,
	"zero_day_research":                  true,
	"vulnerability_intelligence_dashboard": true,
	"create_scan_summary":                true,
	"test_error_recovery":                true,
	"_find_vulnerabilities_by_pattern":   true,
	"_execute_parallel_step":             true,
	"threat-feeds":                       true,
}

var allowedHexStrikeIntelligenceRoutes = map[string]bool{
	"/health":                              true,
	"/api/health":                          true,
	"/api/intelligence/technology-detection": true,
	"/api/intelligence/select-tools":       true,
	"/api/intelligence/optimize-parameters": true,
	"/api/vuln-intel/cve-monitor":          true,
	"/api/error-handling/classify-error":   true,
}

func validateHexStrikeBridgeRoute(rawEndpoint string) (string, error) {
	ep := strings.TrimSpace(rawEndpoint)
	if ep == "" {
		return "", fmt.Errorf("endpoint 必填")
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	low := strings.ToLower(ep)
	for _, blk := range blockedHexStrikeRemotePrefixes {
		if strings.HasPrefix(low, blk) && !strings.HasPrefix(low, "/api/tools/burpsuite-alternative") {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接禁止调用危险/未硬化或模拟端点 %q", ep)
		}
	}
	for tok := range blockedHexStrikeToolTokens {
		if strings.Contains(low, tok) {
			return "", fmt.Errorf("安全拦截：HEXStrike 桥接拒绝已知模拟桩或失效接口 %q", tok)
		}
	}
	if !strings.HasPrefix(low, "/api/tools/") && !allowedHexStrikeIntelligenceRoutes[low] {
		return "", fmt.Errorf("仅允许桥接作用域受控的 /api/tools/*、安全智能诊断端点或 /health 端点 (got %q)", ep)
	}
	return ep, nil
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

			// Enforce ARTEX RoE + ProgramProfile + SSRF checks on all target fields inside payload.
			var targets []string
			for _, k := range []string{"url", "target", "target_url", "domain", "host", "ip"} {
				if v, _ := in.Payload[k].(string); strings.TrimSpace(v) != "" {
					targets = append(targets, normalizeHexStrikeScopeURL(v))
				}
			}
			for _, target := range targets {
				if rel, pErr := t.preflightProgramHTTP(ctx, http.MethodPost, target); pErr != nil {
					return toolError("【范围/ProgramProfile 拦截】" + pErr.Error()), nil
				} else {
					rel()
				}
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, target); vErr != nil {
					return toolError("【SSRF 拦截】" + vErr.Error()), nil
				}
			}
			if t.dryRun && (strings.Contains(ep, "sqlmap") || strings.Contains(ep, "dalfox") || strings.Contains(ep, "nuclei") || strings.Contains(ep, "hydra") || strings.Contains(ep, "nikto")) {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止通过桥接调用主动漏洞扫描或爆破工具"), nil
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
			client := &http.Client{Timeout: 60 * time.Second}
			resp, dErr := client.Do(req)
			if dErr != nil {
				return unavailableHexStrikeResult("hexstrike_remote_bridge", []string{"hexstrike_web_surface", "hexstrike_active_web", "hexstrike_subdomain_osint"}, dErr.Error()), nil
			}
			defer resp.Body.Close()
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
			respText := string(respBytes)

			var parsed map[string]any
			_ = json.Unmarshal(respBytes, &parsed)
			var ingested map[string]any
			if strings.TrimSpace(in.IngestAs) != "" {
				ingested, _ = t.processCLIScanOutput(ctx, in.IngestAs, respText, in.AssetID)
			}
			return jsonResult(map[string]any{
				"status":      "completed",
				"endpoint":    ep,
				"http_status": resp.StatusCode,
				"ingested":    ingested,
				"result":      parsed,
				"output":      previewToolOutput(respText, 2500),
			})
		},
	)
}
