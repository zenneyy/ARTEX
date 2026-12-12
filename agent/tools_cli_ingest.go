package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// cliIngestScanOutput parses structured JSON/JSONL/text output from external diagnostic CLI tools
// (nuclei, ffuf, httpx, subfinder, dalfox, sqlmap, nmap, netexec, bloodhound) into AssetStore, CRSRuntime, and PrimitiveGraph.
func (t *ToolSet) cliIngestScanOutput() actool.CoreTool {
	return writeTool(
		"cli_ingest_scan_output",
		"Ingest structured JSON/JSONL output from external security assessment CLI tools (nuclei, ffuf, httpx, subfinder, dalfox, sqlmap, nmap, netexec, bloodhound) into ARTEX AssetStore, CRSRuntime, active APIFuzzManager, and PrimitiveGraph.",
		obj(map[string]any{
			"tool":        str("Source CLI tool name: nuclei | ffuf | httpx | subfinder | dalfox | sqlmap | nmap | netexec | bloodhound"),
			"output_text": str("Raw JSON/JSONL or tool output content (optional if file_path supplied)"),
			"file_path":   str("Path to saved JSON/JSONL output file inside workspace (optional)"),
			"asset_id":    intp("Optional associated AssetStore asset ID"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool       string `json:"tool"`
				OutputText string `json:"output_text"`
				FilePath   string `json:"file_path"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid input: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			raw := strings.TrimSpace(in.OutputText)
			if raw == "" && strings.TrimSpace(in.FilePath) != "" {
				b, rerr := os.ReadFile(strings.TrimSpace(in.FilePath))
				if rerr != nil {
					return toolErrorf("failed to read %s: %v", in.FilePath, rerr), nil
				}
				raw = strings.TrimSpace(string(b))
			}
			if raw == "" {
				return toolError("output_text or readable file_path is required"), nil
			}
			summary, err := t.processCLIScanOutput(ctx, toolName, raw, in.AssetID)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			return jsonResult(summary)
		},
	)
}

func (t *ToolSet) processCLIScanOutput(ctx context.Context, toolName, raw string, assetID int64) (map[string]any, error) {
	toolName = strings.ToLower(strings.TrimSpace(toolName))
	ingestedEndpoints := 0
	ingestedSubdomains := 0
	registeredPrimitives := 0
	techCount := 0

	switch toolName {
	case "subfinder", "amass", "assetfinder", "findomain", "waybackurls":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, line, "GET", "cli_"+toolName, nil, false, ""); added {
					ingestedEndpoints++
				}
				continue
			}
			host := line
			if strings.HasPrefix(line, "{") {
				var obj map[string]any
				if json.Unmarshal([]byte(line), &obj) == nil {
					if h, _ := obj["host"].(string); h != "" {
						host = h
					} else if h, _ := obj["name"].(string); h != "" {
						host = h
					}
				}
			}
			if ok, _ := t.checkTaskScope("https://" + host); !ok {
				continue
			}
			if t.as != nil {
				if _, err := t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, RecordType: "CLI_" + strings.ToUpper(toolName), TaskID: t.taskID}); err == nil {
					ingestedSubdomains++
				}
			}
		}
	case "katana", "gobuster", "dirsearch", "feroxbuster", "hakrawler":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "{") {
				var obj map[string]any
				if json.Unmarshal([]byte(line), &obj) == nil {
					for _, k := range []string{"url", "endpoint", "request_url"} {
						if uStr, _ := obj[k].(string); uStr != "" {
							if _, added, _ := t.ingestDiscoveredEndpoint(ctx, uStr, "GET", "cli_"+toolName, nil, false, ""); added {
								ingestedEndpoints++
							}
						}
					}
					if reqObj, ok := obj["request"].(map[string]any); ok {
						if uStr, _ := reqObj["endpoint"].(string); uStr != "" {
							if _, added, _ := t.ingestDiscoveredEndpoint(ctx, uStr, "GET", "cli_"+toolName, nil, false, ""); added {
								ingestedEndpoints++
							}
						}
					}
				}
			} else if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, line, "GET", "cli_"+toolName, nil, false, ""); added {
					ingestedEndpoints++
				}
			}
		}
	case "trufflehog", "gitleaks":
		low := strings.ToLower(raw)
		if strings.Contains(low, "detectorname") || strings.Contains(low, "ruleid") || strings.Contains(low, "secret") {
			t.persistPrimitive(assetID, Primitive{
				Class:      ClassInfoLeak,
				Name:       fmt.Sprintf("Secret Leak Detected (%s)", toolName),
				Confidence: "verified",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
			registeredPrimitives++
		}
	case "trivy", "checkov", "prowler", "kube-hunter", "nikto", "wpscan":
		low := strings.ToLower(raw)
		if strings.Contains(low, "critical") || strings.Contains(low, "high") || strings.Contains(low, "vulnerable") || strings.Contains(low, "vulnerabilities") {
			t.persistPrimitive(assetID, Primitive{
				Class:      ClassInfoLeak,
				Name:       fmt.Sprintf("Scanner Finding (%s)", toolName),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(toolName), Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
			registeredPrimitives++
		}
	case "httpx":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) != nil {
				continue
			}
			uStr, _ := obj["url"].(string)
			if uStr == "" {
				continue
			}
			if _, added, _ := t.ingestDiscoveredEndpoint(ctx, uStr, "GET", "cli_httpx", nil, false, ""); added {
				ingestedEndpoints++
			}
			if rt := t.CRSRuntime(); rt != nil {
				if techs, ok := obj["tech"].([]any); ok {
					for _, tw := range techs {
						if ts, _ := tw.(string); ts != "" {
							rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: ts})
							techCount++
						}
					}
				}
			}
		}
	case "ffuf":
		var doc struct {
			Results []struct {
				URL    string         `json:"url"`
				Status int            `json:"status"`
				Input  map[string]any `json:"input"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			return nil, fmt.Errorf("invalid ffuf json: %w", err)
		}
		for _, r := range doc.Results {
			if r.URL == "" {
				continue
			}
			if _, added, _ := t.ingestDiscoveredEndpoint(ctx, r.URL, "GET", "cli_ffuf", nil, false, ""); added {
				ingestedEndpoints++
			}
		}
	case "nuclei":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var item struct {
				TemplateID string `json:"template-id"`
				MatchedAt  string `json:"matched-at"`
				Host       string `json:"host"`
				Info       struct {
					Name     string   `json:"name"`
					Severity string   `json:"severity"`
					Tags     []string `json:"tags"`
				} `json:"info"`
			}
			if json.Unmarshal([]byte(line), &item) != nil {
				continue
			}
			targetURL := item.MatchedAt
			if targetURL == "" {
				targetURL = item.Host
			}
			if targetURL != "" {
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, targetURL, "GET", "cli_nuclei", nil, false, ""); added {
					ingestedEndpoints++
				}
			}
			pClass, _, _ := classifyBurpIssueForGraph(item.Info.Name+" "+strings.Join(item.Info.Tags, " "), targetURL)
			t.persistPrimitive(assetID, Primitive{
				Class:      pClass,
				Name:       fmt.Sprintf("Nuclei [%s]: %s", item.TemplateID, item.Info.Name),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(item.TemplateID), Value: targetURL}},
				Context:    map[string]any{"url": targetURL, "severity": item.Info.Severity, "template": item.TemplateID, "source": "cli_nuclei"},
			}, true)
			registeredPrimitives++
		}
	case "dalfox":
		var items []struct {
			Type  string `json:"type"`
			PoC   string `json:"data"`
			Param string `json:"param"`
		}
		if strings.HasPrefix(raw, "[") {
			_ = json.Unmarshal([]byte(raw), &items)
		} else {
			for _, l := range strings.Split(raw, "\n") {
				var it struct {
					Type  string `json:"type"`
					PoC   string `json:"data"`
					Param string `json:"param"`
				}
				if json.Unmarshal([]byte(strings.TrimSpace(l)), &it) == nil && it.PoC != "" {
					items = append(items, it)
				}
			}
		}
		for _, it := range items {
			if it.PoC == "" {
				continue
			}
			var pNames []string
			if it.Param != "" {
				pNames = []string{it.Param}
			}
			if _, added, _ := t.ingestDiscoveredEndpoint(ctx, it.PoC, "GET", "cli_dalfox", pNames, false, ""); added {
				ingestedEndpoints++
			}
			t.persistPrimitive(assetID, Primitive{
				Class:      ClassXSS,
				Name:       fmt.Sprintf("Dalfox XSS [%s] on %s", it.Param, it.PoC),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "XSS_VECTOR", Key: it.Param, Value: it.PoC}},
				Context:    map[string]any{"poc": it.PoC, "param": it.Param, "source": "cli_dalfox"},
			}, true)
			registeredPrimitives++
		}
	case "sqlmap":
		low := strings.ToLower(raw)
		if strings.Contains(low, "parameter:") && (strings.Contains(low, "type:") || strings.Contains(low, "payload:")) {
			t.persistPrimitive(assetID, Primitive{
				Class:      ClassArbitraryRead,
				Name:       "SQLMap Confirmed SQL Injection Vector",
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "SQLI_VECTOR", Key: "DB_READ", Value: "sqlmap confirmed parameter"}},
				Context:    map[string]any{"source": "cli_sqlmap"},
			}, true)
			registeredPrimitives++
		}
	case "nmap", "nmap_advanced", "rustscan", "masscan":
		svcs := parseNmapXMLServices([]byte(raw))
		for _, s := range svcs {
			portInt, _ := s["port"].(int)
			prod, _ := s["product"].(string)
			ver, _ := s["version"].(string)
			svcName, _ := s["service"].(string)
			if prod == "" {
				prod = svcName
			}
			if rt := t.CRSRuntime(); rt != nil && prod != "" {
				rt.RecordTechFingerprint(CRSTechFingerprint{Tech: prod, Version: ver, Port: portInt, Proto: svcName})
				techCount++
			}
		}
	case "netexec", "crackmapexec", "bloodhound":
		low := strings.ToLower(raw)
		if strings.Contains(low, "pwn3d") || strings.Contains(low, "admin_to") || strings.Contains(low, "genericall") {
			t.persistPrimitive(assetID, Primitive{
				Class:      ClassPrivEsc,
				Name:       fmt.Sprintf("Directory Security Path (%s)", toolName),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "AD_PATH", Key: "PRIVILEGE_ESCALATION", Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
			registeredPrimitives++
		}
	default:
		return nil, fmt.Errorf("unsupported cli tool %q", toolName)
	}

	return map[string]any{
		"status":                "success",
		"tool":                  toolName,
		"ingested_endpoints":    ingestedEndpoints,
		"ingested_subdomains":   ingestedSubdomains,
		"registered_primitives": registeredPrimitives,
		"recorded_techs":        techCount,
	}, nil
}
