package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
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
				fp := strings.TrimSpace(in.FilePath)
				baseDir := strings.TrimSpace(t.runDir)
				if !filepath.IsAbs(fp) && baseDir != "" {
					fp = filepath.Join(baseDir, fp)
				}
				if pp, hasPP := guard.PathPolicyFromContext(ctx); hasPP {
					if reason, blocked := pp.ValidatePath(fp, baseDir, false); blocked {
						return toolError("【路径策略拦截】" + reason), nil
					}
				}
				if baseDir != "" {
					confined, cErr := sandbox.ResolveConfinedPath(baseDir, fp, false)
					if cErr != nil {
						return toolError("【路径隔离拦截】" + cErr.Error()), nil
					}
					fp = confined
				}
				b, rerr := os.ReadFile(fp)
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
	pwStore := getPatchWatchStore(t)
	recordSBOM := func(targetURL, prod, ver, probe, eco string) {
		if pwStore == nil || strings.TrimSpace(prod) == "" {
			return
		}
		dom := extractHostFromRawURL(targetURL)
		if dom == "" {
			dom = strings.TrimSpace(targetURL)
		}
		aid := assetID
		if aid <= 0 && t.as != nil && t.taskID > 0 {
			if ids, err := t.as.ResolveHostAssets(t.taskID, []string{dom}, []string{targetURL}, 1); err == nil && len(ids) > 0 {
				aid = ids[0]
			}
		}
		_ = pwStore.UpsertTechSBOM(ctx, db.AssetTechSBOM{
			TaskID:      t.taskID,
			AssetID:     aid,
			Domain:      dom,
			Ecosystem:   eco,
			Product:     prod,
			Version:     ver,
			SourceProbe: probe,
			PatchStatus: "unknown",
		})
	}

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
	case "katana", "gau", "gobuster", "dirsearch", "feroxbuster", "hakrawler", "dirb":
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
		isEmptySummary := strings.Contains(low, "no leaks found") || strings.Contains(low, "0 leaks found") || strings.Contains(low, "0 secrets") || strings.TrimSpace(raw) == "[]"
		if !isEmptySummary && (strings.Contains(low, `"detectorname":`) || strings.Contains(low, `"ruleid":`) || strings.Contains(low, `"raw":`) || strings.Contains(low, `"verified": true`)) {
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
	case "prowler", "kube-hunter", "kubescape", "terrascan":
		low := strings.ToLower(raw)
		for _, line := range strings.Split(raw, "\n") {
			for _, u := range reURL.FindAllString(line, 4) {
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, u, "GET", "cli_"+toolName, nil, false, ""); added {
					ingestedEndpoints++
				}
			}
		}
		if hasActionableVulnSignal(low) {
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
			var techs []string
			if techRaw, ok := obj["tech"].([]any); ok {
				for _, tw := range techRaw {
					if ts, _ := tw.(string); strings.TrimSpace(ts) != "" {
						ts = strings.TrimSpace(ts)
						techs = append(techs, ts)
						if rt := t.CRSRuntime(); rt != nil {
							prod, ver := splitTechAndVersion(ts)
							rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
							recordSBOM(uStr, prod, ver, "cli_httpx", "web")
							techCount++
						} else {
							prod, ver := splitTechAndVersion(ts)
							recordSBOM(uStr, prod, ver, "cli_httpx", "web")
						}
					}
				}
			}
			if ws, _ := obj["webserver"].(string); strings.TrimSpace(ws) != "" {
				ws = strings.TrimSpace(ws)
				techs = append(techs, ws)
				if rt := t.CRSRuntime(); rt != nil {
					prod, ver := splitTechAndVersion(ws)
					rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
					recordSBOM(uStr, prod, ver, "cli_httpx", "web")
					techCount++
				} else {
					prod, ver := splitTechAndVersion(ws)
					recordSBOM(uStr, prod, ver, "cli_httpx", "web")
				}
			}
			if t.as != nil {
				var stPtr *int
				if sc, ok := obj["status_code"].(float64); ok && sc > 0 {
					v := int(sc)
					stPtr = &v
				}
				var clPtr *int64
				if cl, ok := obj["content_length"].(float64); ok && cl >= 0 {
					v := int64(cl)
					clPtr = &v
				}
				title, _ := obj["title"].(string)
				favicon, _ := obj["favicon"].(string)
				_, _ = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL:           uStr,
					Technologies:  techs,
					StatusCode:    stPtr,
					ContentLength: clPtr,
					PageTitle:     title,
					FaviconMMH3:   favicon,
					TaskID:        t.taskID,
				})
			}
		}
	case "whatweb":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || (!strings.HasPrefix(line, "{") && !strings.HasPrefix(line, "[")) {
				continue
			}
			var arr []map[string]any
			if strings.HasPrefix(line, "[") {
				_ = json.Unmarshal([]byte(line), &arr)
			} else {
				var one map[string]any
				if json.Unmarshal([]byte(line), &one) == nil {
					arr = append(arr, one)
				}
			}
			for _, item := range arr {
				uStr, _ := item["target"].(string)
				if uStr == "" {
					continue
				}
				var techs []string
				if plugins, ok := item["plugins"].(map[string]any); ok {
					for pname, pval := range plugins {
						ver := ""
						if pm, ok := pval.(map[string]any); ok {
							if vs, ok := pm["version"].([]any); ok && len(vs) > 0 {
								ver, _ = vs[0].(string)
							}
						}
						label := pname
						if ver != "" {
							label = pname + " " + ver
						}
						techs = append(techs, label)
						if rt := t.CRSRuntime(); rt != nil {
							rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: pname, Version: ver})
							techCount++
						}
						recordSBOM(uStr, pname, ver, "cli_whatweb", "web")
					}
				}
				if t.as != nil && (strings.HasPrefix(uStr, "http://") || strings.HasPrefix(uStr, "https://")) {
					_, _ = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
						URL:          uStr,
						Technologies: techs,
						TaskID:       t.taskID,
					})
				}
			}
		}
	case "wafw00f":
		low := strings.ToLower(raw)
		for _, waf := range []string{"cloudflare", "akamai", "imperva", "aws", "modsecurity", "safeline", "f5", "sucuri", "barracuda", "wordfence"} {
			if strings.Contains(low, waf) && t.taskID > 0 {
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					ToolName:  "cli_wafw00f",
					WAFVendor: waf,
					Class:     FailWAFBlock,
					Directive: "WAF vendor fingerprinted by wafw00f: " + waf,
				})
				techCount++
				break
			}
		}
	case "arjun", "x8", "paramspider":
		var doc map[string]any
		if json.Unmarshal([]byte(raw), &doc) == nil {
			for epURL, pv := range doc {
				if !strings.HasPrefix(epURL, "http://") && !strings.HasPrefix(epURL, "https://") {
					continue
				}
				var pNames []string
				switch x := pv.(type) {
				case []any:
					for _, item := range x {
						if ps, _ := item.(string); ps != "" {
							pNames = append(pNames, ps)
						}
					}
				case map[string]any:
					if arr, ok := x["params"].([]any); ok {
						for _, item := range arr {
							if ps, _ := item.(string); ps != "" {
								pNames = append(pNames, ps)
							}
						}
					}
				}
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, epURL, "GET", "cli_"+toolName, pNames, false, ""); added {
					ingestedEndpoints++
				}
			}
		} else {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
					if _, added, _ := t.ingestDiscoveredEndpoint(ctx, line, "GET", "cli_"+toolName, nil, false, ""); added {
						ingestedEndpoints++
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
	case "http_probe":
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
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
			if _, added, _ := t.ingestDiscoveredEndpoint(ctx, uStr, "GET", "http_probe", nil, false, ""); added {
				ingestedEndpoints++
			}
			var techs []string
			if srv, _ := obj["server"].(string); strings.TrimSpace(srv) != "" {
				srv = strings.TrimSpace(srv)
				techs = append(techs, srv)
				prod, ver := splitTechAndVersion(srv)
				if rt := t.CRSRuntime(); rt != nil && prod != "" {
					rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
					techCount++
				}
				recordSBOM(uStr, prod, ver, "http_probe", "web")
			}
			if t.as != nil {
				var stPtr *int
				if sc, ok := obj["status"].(float64); ok && sc > 0 {
					v := int(sc)
					stPtr = &v
				}
				var clPtr *int64
				if cl, ok := obj["bytes"].(float64); ok && cl >= 0 {
					v := int64(cl)
					clPtr = &v
				}
				title, _ := obj["title"].(string)
				_, _ = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
					URL:           uStr,
					Technologies:  techs,
					StatusCode:    stPtr,
					ContentLength: clPtr,
					PageTitle:     title,
					TaskID:        t.taskID,
				})
			}
		}
	case "nmap", "nmap_advanced", "rustscan", "masscan":
		var svcs []map[string]any
		switch toolName {
		case "rustscan":
			svcs = parseRustscanGreppable(raw)
			if len(svcs) == 0 {
				svcs = parseNmapXMLServices([]byte(raw))
			}
		case "masscan":
			svcs = parseMasscanJSON(raw)
			if len(svcs) == 0 {
				svcs = parseNmapXMLServices([]byte(raw))
			}
		default:
			svcs = parseNmapXMLServices([]byte(raw))
		}
		for _, s := range svcs {
			portInt, _ := s["port"].(int)
			prod, _ := s["product"].(string)
			ver, _ := s["version"].(string)
			svcName, _ := s["service"].(string)
			hostStr, _ := s["host"].(string)
			if prod == "" {
				prod = svcName
			}
			if rt := t.CRSRuntime(); rt != nil && prod != "" {
				rt.RecordTechFingerprint(CRSTechFingerprint{Target: hostStr, Tech: prod, Version: ver, Port: portInt, Proto: svcName})
				techCount++
			}
			if prod != "" {
				recordSBOM(hostStr, prod, ver, "cli_"+toolName, "service")
			}
			if t.as != nil && portInt > 0 && hostStr != "" {
				svcLabel := strings.TrimSpace(prod + " " + ver)
				if svcLabel == "" {
					svcLabel = svcName
				}
				_, _ = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
					Domain:      hostStr,
					Port:        portInt,
					ServiceName: svcLabel,
					TaskID:      t.taskID,
				})
			}
		}
	case "nikto", "wpscan", "testssl", "sslscan", "trivy", "checkov", "jaeles", "dotdotpwn", "xsser", "wfuzz", "zap-cli", "zaproxy", "joomscan", "droopescan", "tplmap", "sstimap", "commix", "scout", "cloudmapper", "kube-bench", "docker-bench-security", "clair", "falco", "autorecon", "nbtscan":
		for _, line := range strings.Split(raw, "\n") {
			for _, u := range reURL.FindAllString(line, 4) {
				if _, added, _ := t.ingestDiscoveredEndpoint(ctx, u, "GET", "cli_"+toolName, nil, false, ""); added {
					ingestedEndpoints++
				}
			}
			low := strings.ToLower(line)
			if hasActionableVulnSignal(low) {
				pCls := ClassInfoLeak
				if toolName == "xsser" {
					pCls = ClassXSS
				} else if toolName == "commix" || toolName == "tplmap" || toolName == "sstimap" {
					pCls = ClassCodeExecution
				} else if toolName == "dotdotpwn" {
					pCls = ClassArbitraryRead
				}
				t.persistPrimitive(assetID, Primitive{
					Class:      pCls,
					Name:       fmt.Sprintf("%s Finding: %s", strings.ToUpper(toolName), strings.TrimSpace(line[:min(len(line), 120)])),
					Confidence: "observed",
					AssetID:    assetID,
					Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(toolName), Value: strings.TrimSpace(line[:min(len(line), 160)])}},
					Context:    map[string]any{"source": "cli_" + toolName, "line": strings.TrimSpace(line[:min(len(line), 300)])},
				}, false)
				registeredPrimitives++
			}
		}
	case "netexec", "nxc", "crackmapexec", "bloodhound", "bloodhound-python", "enum4linux", "enum4linux-ng", "ldapsearch", "smbmap", "rpcclient", "kerbrute", "impacket-getnpusers", "impacket-getuserspns", "impacket-secretsdump", "impacket-smbclient":
		low := strings.ToLower(raw)
		if strings.Contains(low, "pwn3d") || strings.Contains(low, "admin_to") || strings.Contains(low, "genericall") || strings.Contains(low, "$krb5") {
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

var reNegativeVulnCount = regexp.MustCompile(`(?i)(?:no\s+(?:vulnerabilit|finding|issue|leak|secret)|(?:critical|high|medium|low|vulnerabilities|findings|leaks|secrets|failed)\s*[:=]\s*0\b|\b0\s+(?:vulnerabilit|finding|issue|leak|secret|critical|high))`)

func hasActionableVulnSignal(lowLine string) bool {
	if strings.TrimSpace(lowLine) == "" || reNegativeVulnCount.MatchString(lowLine) {
		return false
	}
	return strings.Contains(lowLine, "critical") || strings.Contains(lowLine, "high") ||
		strings.Contains(lowLine, "vulnerable") || strings.Contains(lowLine, "vulnerabilities") ||
		strings.Contains(lowLine, "cve-")
}

func splitTechAndVersion(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if i := strings.IndexAny(s, ":/@ "); i > 0 {
		prod := strings.TrimSpace(s[:i])
		ver := strings.TrimSpace(strings.TrimLeft(s[i+1:], "vV/ "))
		if prod != "" && ver != "" && (ver[0] >= '0' && ver[0] <= '9') {
			return prod, ver
		}
	}
	return s, ""
}

var (
	reRustscanHost = regexp.MustCompile(`(?i)Host:\s*([^\s(]+).*?Ports:\s*([^\r\n]+)`)
	rePortEntry    = regexp.MustCompile(`(\d+)/open/([^/]*)/[^/]*/([^/]*)/`)
	reURL          = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

func parseRustscanGreppable(raw string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(raw, "\n") {
		if m := reRustscanHost.FindStringSubmatch(line); len(m) == 3 {
			host := strings.TrimSpace(m[1])
			for _, pm := range rePortEntry.FindAllStringSubmatch(m[2], -1) {
				pnum, _ := strconv.Atoi(pm[1])
				if pnum > 0 {
					out = append(out, map[string]any{
						"host":    host,
						"port":    pnum,
						"proto":   strings.TrimSpace(pm[2]),
						"service": strings.TrimSpace(pm[3]),
					})
				}
			}
		}
	}
	return out
}

func parseMasscanJSON(raw string) []map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var docs []struct {
		IP    string `json:"ip"`
		Ports []struct {
			Port    int    `json:"port"`
			Proto   string `json:"proto"`
			Status  string `json:"status"`
			Service struct {
				Name   string `json:"name"`
				Banner string `json:"banner"`
			} `json:"service"`
		} `json:"ports"`
	}
	if !strings.HasPrefix(trimmed, "[") {
		trimmed = "[" + strings.TrimSuffix(strings.TrimSpace(trimmed), ",") + "]"
	}
	if json.Unmarshal([]byte(trimmed), &docs) != nil {
		return nil
	}
	var out []map[string]any
	for _, d := range docs {
		for _, p := range d.Ports {
			if p.Port <= 0 || (p.Status != "" && p.Status != "open") {
				continue
			}
			out = append(out, map[string]any{
				"host":    strings.TrimSpace(d.IP),
				"port":    p.Port,
				"proto":   p.Proto,
				"service": p.Service.Name,
				"product": p.Service.Banner,
			})
		}
	}
	return out
}
