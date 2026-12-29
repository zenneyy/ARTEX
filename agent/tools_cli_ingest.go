package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	reWSLDriveMount = regexp.MustCompile(`^/mnt/([a-zA-Z])(/.*)?$`)
	reWinDriveAbs   = regexp.MustCompile(`^([a-zA-Z]):[\\/](.*)$`)
)

// normalizeCrossOSPath translates /mnt/<d>/... <-> <D>:\... when running across Windows/WSL boundaries.
func normalizeCrossOSPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		if m := reWSLDriveMount.FindStringSubmatch(s); len(m) >= 2 {
			drive := strings.ToUpper(m[1])
			rest := ""
			if len(m) >= 3 {
				rest = strings.TrimLeft(m[2], "/")
			}
			if rest == "" {
				return drive + `:\`
			}
			return drive + `:\` + filepath.FromSlash(rest)
		}
		return s
	}
	if m := reWinDriveAbs.FindStringSubmatch(s); len(m) == 3 {
		drive := strings.ToLower(m[1])
		rest := strings.ReplaceAll(m[2], `\`, "/")
		return "/mnt/" + drive + "/" + strings.TrimLeft(rest, "/")
	}
	return s
}

// resolveConfinedTaskPath validates rawPath against PathPolicy, unsafe rooted/drive-relative forms,
// and EvalSymlinks-backed sandbox.ResolveConfinedPath inside rootDir.
func resolveConfinedTaskPath(ctx context.Context, rootDir, rawPath string, isWrite bool) (string, error) {
	cleaned := normalizeCrossOSPath(rawPath)
	if cleaned == "" {
		return "", fmt.Errorf("本地路径不能为空")
	}
	if guard.IsUnsafePartialOrRootedPath(cleaned) {
		return "", fmt.Errorf("路径 %q 超出工作目录隔离边界", rawPath)
	}
	root := normalizeCrossOSPath(rootDir)
	if strings.TrimSpace(root) == "" {
		return "", fmt.Errorf("缺少工作目录 rootDir，拒绝访问本地文件系统")
	}
	if pp, ok := guard.PathPolicyFromContext(ctx); ok {
		if reason, blocked := pp.ValidatePath(cleaned, root, isWrite); blocked {
			return "", fmt.Errorf("路径 %q 超出任务 PathPolicy 隔离边界: %s", rawPath, reason)
		}
	}
	return sandbox.ResolveConfinedPath(root, cleaned, false)
}

type sbomPendingItem struct {
	targetURL string
	row       db.AssetTechSBOM
}

// upsertTechSBOMBatch deduplicates and flushes SBOM rows outside parsing loops in bounded batches.
func upsertTechSBOMBatch(ctx context.Context, t *ToolSet, store *db.PatchWatchStore, items []sbomPendingItem) int {
	if store == nil || len(items) == 0 {
		return 0
	}
	type sbomKey struct {
		taskID  int64
		domain  string
		eco     string
		product string
		version string
	}
	dedup := make([]db.AssetTechSBOM, 0, len(items))
	idxByKey := make(map[sbomKey]int, len(items))
	hostAssetCache := make(map[string]int64)

	for _, it := range items {
		r := it.row
		r.Product = strings.TrimSpace(r.Product)
		if r.Product == "" {
			continue
		}
		if r.TaskID == 0 && t != nil {
			r.TaskID = t.taskID
		}
		dom := strings.ToLower(strings.TrimSpace(r.Domain))
		if dom == "" && it.targetURL != "" {
			dom = strings.ToLower(extractHostFromRawURL(it.targetURL))
			if dom == "" {
				dom = strings.ToLower(strings.TrimSpace(it.targetURL))
			}
		}
		r.Domain = dom
		r.Ecosystem = strings.ToLower(strings.TrimSpace(r.Ecosystem))
		r.Vendor = strings.ToLower(strings.TrimSpace(r.Vendor))
		r.Version = strings.TrimSpace(r.Version)
		r.SourceProbe = strings.TrimSpace(r.SourceProbe)
		if strings.TrimSpace(r.PatchStatus) == "" {
			r.PatchStatus = "unknown"
		}
		if r.AssetID <= 0 && t != nil && t.as != nil && r.TaskID > 0 && dom != "" {
			if cached, ok := hostAssetCache[dom]; ok {
				r.AssetID = cached
			} else {
				var urls []string
				if strings.HasPrefix(it.targetURL, "http://") || strings.HasPrefix(it.targetURL, "https://") {
					urls = []string{it.targetURL}
				}
				if ids, err := t.as.ResolveHostAssets(r.TaskID, []string{dom}, urls, 1); err == nil && len(ids) > 0 {
					r.AssetID = ids[0]
				}
				hostAssetCache[dom] = r.AssetID
			}
		}
		k := sbomKey{
			taskID:  r.TaskID,
			domain:  r.Domain,
			eco:     r.Ecosystem,
			product: r.Product,
			version: r.Version,
		}
		if pos, exists := idxByKey[k]; exists {
			if dedup[pos].AssetID <= 0 && r.AssetID > 0 {
				dedup[pos].AssetID = r.AssetID
			}
			if dedup[pos].Vendor == "" && r.Vendor != "" {
				dedup[pos].Vendor = r.Vendor
			}
			if dedup[pos].SourceProbe == "" && r.SourceProbe != "" {
				dedup[pos].SourceProbe = r.SourceProbe
			}
			continue
		}
		idxByKey[k] = len(dedup)
		dedup = append(dedup, r)
	}
	if len(dedup) == 0 {
		return 0
	}

	// Single multi-row SQL upsert per chunk when PostgreSQL handle is available via AssetStore.
	if t != nil && t.as != nil && t.as.DB() != nil {
		const chunkSize = 100
		upserted := 0
		for start := 0; start < len(dedup); start += chunkSize {
			end := start + chunkSize
			if end > len(dedup) {
				end = len(dedup)
			}
			chunk := dedup[start:end]
			var qb strings.Builder
			qb.WriteString(`INSERT INTO asset_tech_sbom(task_id, asset_id, domain, ecosystem, vendor, product, version, source_probe, patch_status, evidence_json) VALUES `)
			args := make([]any, 0, len(chunk)*10)
			for i, r := range chunk {
				if i > 0 {
					qb.WriteByte(',')
				}
				base := i * 10
				fmt.Fprintf(&qb, "($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d::jsonb)",
					base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10)
				evJSON := "{}"
				if len(r.Evidence) > 0 {
					if b, err := json.Marshal(r.Evidence); err == nil {
						evJSON = string(b)
					}
				}
				args = append(args, r.TaskID, r.AssetID, r.Domain, r.Ecosystem, r.Vendor, r.Product, r.Version, r.SourceProbe, r.PatchStatus, evJSON)
			}
			qb.WriteString(` ON CONFLICT (task_id, domain, ecosystem, product, version) DO UPDATE SET
				asset_id = CASE WHEN EXCLUDED.asset_id > 0 THEN EXCLUDED.asset_id ELSE asset_tech_sbom.asset_id END,
				vendor = COALESCE(NULLIF(EXCLUDED.vendor, ''), asset_tech_sbom.vendor),
				source_probe = COALESCE(NULLIF(EXCLUDED.source_probe, ''), asset_tech_sbom.source_probe),
				patch_status = EXCLUDED.patch_status,
				evidence_json = asset_tech_sbom.evidence_json || EXCLUDED.evidence_json,
				observed_at = now()`)
			if _, err := t.as.DB().ExecContext(ctx, qb.String(), args...); err == nil {
				upserted += len(chunk)
			} else {
				// Fall back per-row on store if dialect/mock differs
				for _, r := range chunk {
					if uerr := store.UpsertTechSBOM(ctx, r); uerr == nil {
						upserted++
					}
				}
			}
		}
		return upserted
	}

	upserted := 0
	for _, r := range dedup {
		if err := store.UpsertTechSBOM(ctx, r); err == nil {
			upserted++
		}
	}
	return upserted
}

// cliIngestScanOutput parses structured JSON/JSONL/text output from external diagnostic CLI tools
// into AssetStore, CRSRuntime, and PrimitiveGraph.
func (t *ToolSet) cliIngestScanOutput() actool.CoreTool {
	return writeTool(
		"cli_ingest_scan_output",
		"Ingest structured JSON/JSONL output from external security assessment CLI tools (nuclei, ffuf, httpx, subfinder, dalfox, sqlmap, nmap, netexec, bloodhound, etc.) into ARTEX AssetStore, CRSRuntime, active APIFuzzManager, and PrimitiveGraph.",
		obj(map[string]any{
			"tool":        str("Source CLI tool name: nuclei | ffuf | httpx | subfinder | dalfox | sqlmap | nmap | netexec | bloodhound"),
			"output_text": str("Raw JSON/JSONL or tool output content (optional if file_path supplied)"),
			"file_path":   str("Path to saved JSON/JSONL output file inside workspace (optional)"),
			"base_url":    str("Optional base URL for resolving relative discovered paths"),
			"asset_id":    intp("Optional associated AssetStore asset ID"),
		}, "tool"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Tool       string `json:"tool"`
				OutputText string `json:"output_text"`
				FilePath   string `json:"file_path"`
				BaseURL    string `json:"base_url"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid input: %v", err), nil
			}
			toolName := strings.ToLower(strings.TrimSpace(in.Tool))
			raw := strings.TrimSpace(in.OutputText)
			if raw == "" && strings.TrimSpace(in.FilePath) != "" {
				fp, pErr := resolveConfinedTaskPath(ctx, t.runDir, in.FilePath, false)
				if pErr != nil {
					return toolError("【路径安全拦截】" + pErr.Error()), nil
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
			summary, err := t.processCLIScanOutputWithBase(ctx, toolName, raw, in.AssetID, in.BaseURL)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			return jsonResult(summary)
		},
	)
}

func decodeCLIJSONObjects(raw string) []map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (!strings.Contains(trimmed, "{") && !strings.Contains(trimmed, "[")) {
		return nil
	}
	var objs []map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	for {
		var v any
		if err := dec.Decode(&v); err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		switch x := v.(type) {
		case map[string]any:
			objs = append(objs, x)
		case []any:
			for _, item := range x {
				if m, ok := item.(map[string]any); ok {
					objs = append(objs, m)
				}
			}
		}
	}
	if len(objs) > 0 {
		return objs
	}
	// Line-by-line JSON fallback for noisy mixed stdout+JSONL streams
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m != nil {
			objs = append(objs, m)
		}
	}
	return objs
}

func extractCLIHTTPMethod(obj map[string]any) string {
	if obj == nil {
		return "GET"
	}
	for _, k := range []string{"method", "http_method", "req_method"} {
		if m, _ := obj[k].(string); strings.TrimSpace(m) != "" {
			return normalizeHTTPMethodOrGET(m)
		}
	}
	if reqObj, ok := obj["request"].(map[string]any); ok {
		if m, _ := reqObj["method"].(string); strings.TrimSpace(m) != "" {
			return normalizeHTTPMethodOrGET(m)
		}
	}
	return "GET"
}

func normalizeHTTPMethodOrGET(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	switch m {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return m
	}
	return "GET"
}

var (
	reCLIMethodToken = regexp.MustCompile(`(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b`)
	reCLIRelPath     = regexp.MustCompile(`(?:^|\s)(/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]+)`)
	reCLIDomainToken = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
)

func extractRelativePathCandidate(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return ""
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		fields := strings.Fields(s)
		if len(fields) > 0 && !strings.ContainsAny(fields[0], "\r\n\x00<>\"'`") {
			return fields[0]
		}
	}
	if m := reCLIRelPath.FindStringSubmatch(s); len(m) == 2 {
		cand := strings.TrimSpace(m[1])
		if strings.HasPrefix(cand, "/") && !strings.HasPrefix(cand, "//") && !strings.ContainsAny(cand, "\r\n\x00<>\"'`") {
			return cand
		}
	}
	return ""
}

func (t *ToolSet) processCLIScanOutput(ctx context.Context, toolName, raw string, assetID int64) (map[string]any, error) {
	return t.processCLIScanOutputWithBase(ctx, toolName, raw, assetID, "")
}

func (t *ToolSet) processCLIScanOutputWithBase(ctx context.Context, toolName, raw string, assetID int64, baseURL string) (map[string]any, error) {
	toolName = strings.ToLower(strings.TrimSpace(toolName))
	baseURL = strings.TrimSpace(baseURL)

	type pendingEndpoint struct {
		url    string
		method string
		params []string
	}
	type pendingPrimitive struct {
		prim   Primitive
		notify bool
	}

	var (
		pendingEndpoints     []pendingEndpoint
		epSeen               = map[string]int{}
		pendingSubdomains    []string
		subSeen              = map[string]bool{}
		pendingHTTPServices  []db.UpsertHTTPServiceReq
		httpSvcSeen          = map[string]bool{}
		pendingOtherServices []db.UpsertOtherServiceReq
		otherSvcSeen         = map[string]bool{}
		pendingSBOM          []sbomPendingItem
		pendingPrimitives    []pendingPrimitive
		primSeen             = map[string]bool{}
		techCount            = 0
	)

	inferredBase := baseURL
	updateInferredBase := func(uStr string) {
		if inferredBase != "" {
			return
		}
		if u, err := url.Parse(strings.TrimSpace(uStr)); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			inferredBase = u.Scheme + "://" + u.Host
		}
	}
	queueEndpoint := func(rawTarget, method string, params []string) {
		rawTarget = strings.TrimSpace(rawTarget)
		if rawTarget == "" {
			return
		}
		m := normalizeHTTPMethodOrGET(method)
		if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") {
			updateInferredBase(rawTarget)
		} else if strings.HasPrefix(rawTarget, "/") && !strings.HasPrefix(rawTarget, "//") {
			if inferredBase != "" {
				if resolved := resolveEndpointURL(inferredBase, rawTarget); resolved != "" {
					rawTarget = resolved
				}
			}
		} else {
			return
		}
		k := m + " " + rawTarget
		if idx, exists := epSeen[k]; exists {
			if len(params) > 0 {
				pendingEndpoints[idx].params = append(pendingEndpoints[idx].params, params...)
			}
			return
		}
		epSeen[k] = len(pendingEndpoints)
		pendingEndpoints = append(pendingEndpoints, pendingEndpoint{url: rawTarget, method: m, params: params})
	}
	queueSubdomain := func(host string) {
		h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
		if h == "" || subSeen[h] {
			return
		}
		subSeen[h] = true
		pendingSubdomains = append(pendingSubdomains, h)
	}
	queueSBOM := func(targetURL, prod, ver, probe, eco string) {
		if strings.TrimSpace(prod) == "" {
			return
		}
		dom := extractHostFromRawURL(targetURL)
		if dom == "" {
			dom = strings.TrimSpace(targetURL)
		}
		pendingSBOM = append(pendingSBOM, sbomPendingItem{
			targetURL: targetURL,
			row: db.AssetTechSBOM{
				TaskID:      t.taskID,
				AssetID:     assetID,
				Domain:      dom,
				Ecosystem:   eco,
				Product:     prod,
				Version:     ver,
				SourceProbe: probe,
				PatchStatus: "unknown",
			},
		})
	}
	queuePrimitive := func(p Primitive, notify bool) {
		k := string(p.Class) + "|" + p.Name
		if primSeen[k] {
			return
		}
		primSeen[k] = true
		pendingPrimitives = append(pendingPrimitives, pendingPrimitive{prim: p, notify: notify})
	}

	switch toolName {
	case "subfinder", "amass", "assetfinder", "findomain", "waybackurls", "theharvester", "fierce", "dnsenum", "dnsrecon", "sherlock":
		for _, obj := range decodeCLIJSONObjects(raw) {
			if h, _ := obj["host"].(string); h != "" {
				queueSubdomain(h)
			}
			if h, _ := obj["name"].(string); h != "" {
				queueSubdomain(h)
			}
			if arr, ok := obj["hosts"].([]any); ok {
				for _, item := range arr {
					if hs, _ := item.(string); hs != "" {
						queueSubdomain(hs)
					}
				}
			}
			if uStr, _ := obj["url"].(string); uStr != "" {
				queueEndpoint(uStr, extractCLIHTTPMethod(obj), nil)
			}
		}
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
				continue
			}
			if urls := reURL.FindAllString(line, 4); len(urls) > 0 {
				for _, u := range urls {
					queueEndpoint(u, "GET", nil)
					if toolName == "sherlock" {
						queuePrimitive(Primitive{
							Class:      ClassInfoLeak,
							Name:       fmt.Sprintf("OSINT Profile Discovered (sherlock): %s", truncateUTF8Bytes(u, 140)),
							Confidence: "observed",
							AssetID:    assetID,
							Yields:     []Capability{{Type: "OSINT", Key: "SOCIAL_PROFILE", Value: u}},
							Context:    map[string]any{"url": u, "source": "cli_sherlock"},
						}, false)
					}
				}
				continue
			}
			if toolName == "theharvester" || toolName == "fierce" || toolName == "dnsenum" || toolName == "dnsrecon" {
				for _, m := range reCLIDomainToken.FindAllStringSubmatch(line, 4) {
					queueSubdomain(m[1])
				}
			} else if !strings.ContainsAny(line, " \t") && strings.Contains(line, ".") {
				queueSubdomain(line)
			}
		}

	case "katana", "gau", "gobuster", "dirsearch", "feroxbuster", "hakrawler", "dirb":
		for _, obj := range decodeCLIJSONObjects(raw) {
			m := extractCLIHTTPMethod(obj)
			for _, k := range []string{"url", "endpoint", "request_url", "path"} {
				if uStr, _ := obj[k].(string); uStr != "" {
					queueEndpoint(uStr, m, nil)
				}
			}
			if reqObj, ok := obj["request"].(map[string]any); ok {
				if rm, _ := reqObj["method"].(string); rm != "" {
					m = normalizeHTTPMethodOrGET(rm)
				}
				for _, k := range []string{"endpoint", "url", "path"} {
					if uStr, _ := reqObj[k].(string); uStr != "" {
						queueEndpoint(uStr, m, nil)
					}
				}
			}
		}
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
				continue
			}
			lineMethod := "GET"
			if mm := reCLIMethodToken.FindStringSubmatch(line); len(mm) == 2 {
				lineMethod = normalizeHTTPMethodOrGET(mm[1])
			}
			if urls := reURL.FindAllString(line, 4); len(urls) > 0 {
				for _, u := range urls {
					queueEndpoint(u, lineMethod, nil)
				}
				continue
			}
			if relPath := extractRelativePathCandidate(line); relPath != "" {
				queueEndpoint(relPath, lineMethod, nil)
			}
		}

	case "trufflehog", "gitleaks":
		low := strings.ToLower(raw)
		isEmptySummary := strings.Contains(low, "no leaks found") || strings.Contains(low, "0 leaks found") || strings.Contains(low, "0 secrets") || strings.TrimSpace(raw) == "[]"
		if !isEmptySummary && (strings.Contains(low, `"detectorname":`) || strings.Contains(low, `"ruleid":`) || strings.Contains(low, `"raw":`) || strings.Contains(low, `"verified": true`)) {
			queuePrimitive(Primitive{
				Class:      ClassInfoLeak,
				Name:       fmt.Sprintf("Secret Leak Detected (%s)", toolName),
				Confidence: "verified",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
		}

	case "prowler", "kube-hunter", "kubescape", "terrascan":
		low := strings.ToLower(raw)
		for _, line := range strings.Split(raw, "\n") {
			for _, u := range reURL.FindAllString(line, 4) {
				queueEndpoint(u, "GET", nil)
			}
		}
		if hasActionableVulnSignal(low) || strings.Contains(low, `"status": "fail"`) || strings.Contains(low, `"status_code": "fail"`) || strings.Contains(low, `"violations"`) {
			queuePrimitive(Primitive{
				Class:      ClassInfoLeak,
				Name:       fmt.Sprintf("Scanner Finding (%s)", toolName),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(toolName), Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
		}

	case "httpx":
		for _, obj := range decodeCLIJSONObjects(raw) {
			uStr, _ := obj["url"].(string)
			if uStr == "" {
				continue
			}
			queueEndpoint(uStr, extractCLIHTTPMethod(obj), nil)
			var techs []string
			if techRaw, ok := obj["tech"].([]any); ok {
				for _, tw := range techRaw {
					if ts, _ := tw.(string); strings.TrimSpace(ts) != "" {
						ts = strings.TrimSpace(ts)
						techs = append(techs, ts)
						prod, ver := splitTechAndVersion(ts)
						if rt := t.CRSRuntime(); rt != nil {
							rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
							techCount++
						}
						queueSBOM(uStr, prod, ver, "cli_httpx", "web")
					}
				}
			}
			if ws, _ := obj["webserver"].(string); strings.TrimSpace(ws) != "" {
				ws = strings.TrimSpace(ws)
				techs = append(techs, ws)
				prod, ver := splitTechAndVersion(ws)
				if rt := t.CRSRuntime(); rt != nil {
					rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
					techCount++
				}
				queueSBOM(uStr, prod, ver, "cli_httpx", "web")
			}
			if !httpSvcSeen[uStr] {
				httpSvcSeen[uStr] = true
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
				pendingHTTPServices = append(pendingHTTPServices, db.UpsertHTTPServiceReq{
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
		for _, item := range decodeCLIJSONObjects(raw) {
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
					queueSBOM(uStr, pname, ver, "cli_whatweb", "web")
				}
			}
			if (strings.HasPrefix(uStr, "http://") || strings.HasPrefix(uStr, "https://")) && !httpSvcSeen[uStr] {
				httpSvcSeen[uStr] = true
				pendingHTTPServices = append(pendingHTTPServices, db.UpsertHTTPServiceReq{
					URL:          uStr,
					Technologies: techs,
					TaskID:       t.taskID,
				})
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
		objs := decodeCLIJSONObjects(raw)
		if len(objs) > 0 {
			for _, doc := range objs {
				for epURL, pv := range doc {
					epMethod := "GET"
					var pNames []string
					switch x := pv.(type) {
					case []any:
						for _, item := range x {
							if ps, _ := item.(string); ps != "" {
								pNames = append(pNames, ps)
							}
						}
					case map[string]any:
						epMethod = extractCLIHTTPMethod(x)
						if arr, ok := x["params"].([]any); ok {
							for _, item := range arr {
								if ps, _ := item.(string); ps != "" {
									pNames = append(pNames, ps)
								}
							}
						}
					}
					if strings.HasPrefix(epURL, "http://") || strings.HasPrefix(epURL, "https://") || strings.HasPrefix(epURL, "/") {
						queueEndpoint(epURL, epMethod, pNames)
					}
				}
			}
		} else {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(line)
				if urls := reURL.FindAllString(line, 4); len(urls) > 0 {
					for _, u := range urls {
						queueEndpoint(u, "GET", nil)
					}
				} else if relPath := extractRelativePathCandidate(line); relPath != "" {
					queueEndpoint(relPath, "GET", nil)
				}
			}
		}

	case "ffuf":
		var doc struct {
			Config struct {
				URL    string `json:"url"`
				Method string `json:"method"`
			} `json:"config"`
			Results []struct {
				URL    string         `json:"url"`
				Method string         `json:"method"`
				Status int            `json:"status"`
				Input  map[string]any `json:"input"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			return nil, fmt.Errorf("invalid ffuf json: %w", err)
		}
		updateInferredBase(doc.Config.URL)
		defaultMethod := normalizeHTTPMethodOrGET(doc.Config.Method)
		for _, r := range doc.Results {
			if strings.TrimSpace(r.URL) == "" {
				continue
			}
			m := defaultMethod
			if strings.TrimSpace(r.Method) != "" {
				m = normalizeHTTPMethodOrGET(r.Method)
			}
			queueEndpoint(r.URL, m, nil)
		}

	case "nuclei":
		for _, obj := range decodeCLIJSONObjects(raw) {
			tplID, _ := obj["template-id"].(string)
			matchedAt, _ := obj["matched-at"].(string)
			host, _ := obj["host"].(string)
			targetURL := strings.TrimSpace(matchedAt)
			if targetURL == "" {
				targetURL = strings.TrimSpace(host)
			}
			method := extractCLIHTTPMethod(obj)
			if targetURL != "" {
				queueEndpoint(targetURL, method, nil)
			}
			var infoName, sev string
			var tags []string
			if info, ok := obj["info"].(map[string]any); ok {
				infoName, _ = info["name"].(string)
				sev, _ = info["severity"].(string)
				if tArr, ok := info["tags"].([]any); ok {
					for _, tv := range tArr {
						if ts, _ := tv.(string); ts != "" {
							tags = append(tags, ts)
						}
					}
				}
			}
			pClass, _, _ := classifyBurpIssueForGraph(infoName+" "+strings.Join(tags, " "), targetURL)
			queuePrimitive(Primitive{
				Class:      pClass,
				Name:       fmt.Sprintf("Nuclei [%s]: %s", tplID, infoName),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(tplID), Value: targetURL}},
				Context:    map[string]any{"url": targetURL, "method": method, "severity": sev, "template": tplID, "source": "cli_nuclei"},
			}, true)
		}

	case "dalfox":
		for _, obj := range decodeCLIJSONObjects(raw) {
			poc, _ := obj["data"].(string)
			if poc == "" {
				poc, _ = obj["poc"].(string)
			}
			param, _ := obj["param"].(string)
			if strings.TrimSpace(poc) == "" {
				continue
			}
			method := extractCLIHTTPMethod(obj)
			var pNames []string
			if param != "" {
				pNames = []string{param}
			}
			queueEndpoint(poc, method, pNames)
			queuePrimitive(Primitive{
				Class:      ClassXSS,
				Name:       fmt.Sprintf("Dalfox XSS [%s] on %s", param, poc),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "XSS_VECTOR", Key: param, Value: poc}},
				Context:    map[string]any{"poc": poc, "param": param, "method": method, "source": "cli_dalfox"},
			}, true)
		}

	case "sqlmap":
		low := strings.ToLower(raw)
		if strings.Contains(low, "parameter:") && (strings.Contains(low, "type:") || strings.Contains(low, "payload:")) {
			queuePrimitive(Primitive{
				Class:      ClassArbitraryRead,
				Name:       "SQLMap Confirmed SQL Injection Vector",
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "SQLI_VECTOR", Key: "DB_READ", Value: "sqlmap confirmed parameter"}},
				Context:    map[string]any{"source": "cli_sqlmap"},
			}, true)
		}

	case "http_probe":
		for _, obj := range decodeCLIJSONObjects(raw) {
			uStr, _ := obj["url"].(string)
			if uStr == "" {
				continue
			}
			queueEndpoint(uStr, extractCLIHTTPMethod(obj), nil)
			var techs []string
			if srv, _ := obj["server"].(string); strings.TrimSpace(srv) != "" {
				srv = strings.TrimSpace(srv)
				techs = append(techs, srv)
				prod, ver := splitTechAndVersion(srv)
				if rt := t.CRSRuntime(); rt != nil && prod != "" {
					rt.RecordTechFingerprint(CRSTechFingerprint{Target: uStr, Tech: prod, Version: ver})
					techCount++
				}
				queueSBOM(uStr, prod, ver, "http_probe", "web")
			}
			if !httpSvcSeen[uStr] {
				httpSvcSeen[uStr] = true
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
				pendingHTTPServices = append(pendingHTTPServices, db.UpsertHTTPServiceReq{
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
				queueSBOM(hostStr, prod, ver, "cli_"+toolName, "service")
			}
			if portInt > 0 && hostStr != "" {
				key := fmt.Sprintf("%s:%d", strings.ToLower(hostStr), portInt)
				if !otherSvcSeen[key] {
					otherSvcSeen[key] = true
					svcLabel := strings.TrimSpace(prod + " " + ver)
					if svcLabel == "" {
						svcLabel = svcName
					}
					pendingOtherServices = append(pendingOtherServices, db.UpsertOtherServiceReq{
						Domain:      hostStr,
						Port:        portInt,
						ServiceName: svcLabel,
						TaskID:      t.taskID,
					})
				}
			}
		}

	case "nikto", "wpscan", "testssl", "sslscan", "trivy", "checkov", "jaeles", "dotdotpwn", "xsser", "wfuzz", "zap-cli", "zaproxy", "joomscan", "droopescan", "tplmap", "sstimap", "commix", "scout", "cloudmapper", "kube-bench", "docker-bench-security", "clair", "falco", "autorecon", "nbtscan", "arp-scan", "pacu":
		for _, line := range strings.Split(raw, "\n") {
			trimmedLine := strings.TrimSpace(line)
			if trimmedLine == "" {
				continue
			}
			for _, u := range reURL.FindAllString(trimmedLine, 4) {
				queueEndpoint(u, "GET", nil)
			}
			low := strings.ToLower(trimmedLine)
			if hasActionableVulnSignal(low) {
				pCls := ClassInfoLeak
				if toolName == "xsser" {
					pCls = ClassXSS
				} else if toolName == "commix" || toolName == "tplmap" || toolName == "sstimap" {
					pCls = ClassCodeExecution
				} else if toolName == "dotdotpwn" {
					pCls = ClassArbitraryRead
				}
				safeTitle := truncateUTF8Bytes(trimmedLine, 120)
				safeYield := truncateUTF8Bytes(trimmedLine, 160)
				safeCtx := truncateUTF8Bytes(trimmedLine, 300)
				queuePrimitive(Primitive{
					Class:      pCls,
					Name:       fmt.Sprintf("%s Finding: %s", strings.ToUpper(toolName), safeTitle),
					Confidence: "observed",
					AssetID:    assetID,
					Yields:     []Capability{{Type: "VULN_SIGNAL", Key: strings.ToUpper(toolName), Value: safeYield}},
					Context:    map[string]any{"source": "cli_" + toolName, "line": safeCtx},
				}, false)
			}
		}

	case "netexec", "nxc", "crackmapexec", "bloodhound", "bloodhound-python", "enum4linux", "enum4linux-ng", "ldapsearch", "smbmap", "rpcclient", "kerbrute", "impacket-getnpusers", "impacket-getuserspns", "impacket-secretsdump", "impacket-smbclient", "responder", "evil-winrm":
		low := strings.ToLower(raw)
		if strings.Contains(low, "pwn3d") || strings.Contains(low, "admin_to") || strings.Contains(low, "genericall") || strings.Contains(low, "$krb5") || strings.Contains(low, "ntlm") || strings.Contains(low, "namingcontexts") {
			queuePrimitive(Primitive{
				Class:      ClassPrivEsc,
				Name:       fmt.Sprintf("Directory Security Path (%s)", toolName),
				Confidence: "observed",
				AssetID:    assetID,
				Yields:     []Capability{{Type: "AD_PATH", Key: "PRIVILEGE_ESCALATION", Value: toolName}},
				Context:    map[string]any{"source": "cli_" + toolName},
			}, true)
		}

	case "john", "hashcat", "hydra", "medusa", "patator":
		for _, line := range strings.Split(raw, "\n") {
			tl := strings.TrimSpace(line)
			if tl == "" {
				continue
			}
			low := strings.ToLower(tl)
			if strings.Contains(low, "login:") && strings.Contains(low, "password:") ||
				strings.Contains(low, "found:") ||
				strings.Contains(low, "account:") ||
				(toolName == "john" && strings.Contains(tl, ":") && !strings.HasPrefix(low, "loaded ") && !strings.HasPrefix(low, "using ") && !strings.HasPrefix(low, "0 password")) ||
				(toolName == "hashcat" && strings.Contains(tl, ":") && !strings.HasPrefix(low, "status") && !strings.HasPrefix(low, "session")) {
				queuePrimitive(Primitive{
					Class:      ClassCredentialReuse,
					Name:       fmt.Sprintf("Credential Recovered (%s): %s", toolName, truncateUTF8Bytes(tl, 80)),
					Confidence: "observed",
					AssetID:    assetID,
					Yields:     []Capability{{Type: "CREDENTIAL", Key: strings.ToUpper(toolName), Value: truncateUTF8Bytes(tl, 120)}},
					Context:    map[string]any{"source": "cli_" + toolName},
				}, true)
			}
		}

	default:
		return nil, fmt.Errorf("unsupported cli tool %q", toolName)
	}

	// ---- Batched DB & runtime flush outside parsing loops ----
	ingestedEndpoints := 0
	ingestedSubdomains := 0
	registeredPrimitives := 0

	rt := t.CRSRuntime()
	for _, ep := range pendingEndpoints {
		if strings.HasPrefix(ep.url, "http://") || strings.HasPrefix(ep.url, "https://") {
			if _, added, _ := t.ingestDiscoveredEndpoint(ctx, ep.url, ep.method, "cli_"+toolName, ep.params, false, ""); added {
				ingestedEndpoints++
			}
		} else if rt != nil && strings.HasPrefix(ep.url, "/") {
			if rt.QueueEndpoint(CRSSeedEndpoint{Method: ep.method, URL: ep.url, Params: ep.params, Source: "cli_" + toolName}) {
				ingestedEndpoints++
			}
		}
	}

	for _, host := range pendingSubdomains {
		if ok, _ := t.checkTaskScope("https://" + host); !ok {
			continue
		}
		if t.as != nil {
			if _, err := t.as.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain:     host,
				RecordType: "CLI_" + strings.ToUpper(toolName),
				TaskID:     t.taskID,
			}); err == nil {
				ingestedSubdomains++
			}
		}
	}

	if t.as != nil {
		for _, req := range pendingHTTPServices {
			_, _ = t.as.UpsertHTTPService(req)
		}
		for _, req := range pendingOtherServices {
			_, _ = t.as.UpsertOtherService(req)
		}
	}

	if pwStore := getPatchWatchStore(t); pwStore != nil && len(pendingSBOM) > 0 {
		upsertTechSBOMBatch(ctx, t, pwStore, pendingSBOM)
	}

	for _, pp := range pendingPrimitives {
		t.persistPrimitive(assetID, pp.prim, pp.notify)
		registeredPrimitives++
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

var (
	reNegativeVulnCount  = regexp.MustCompile(`(?i)(?:no\s+(?:vulnerabilit|finding|issue|leak|secret)|(?:critical|high|medium|low|vulnerabilities|findings|leaks|secrets|failed)\s*[:=]\s*0\b|\b0\s+(?:vulnerabilit|finding|issue|leak|secret|critical|high|medium))`)
	reActionableSeverity = regexp.MustCompile(`(?i)\b(?:critical|high|medium|vulnerable|vulnerabilities)\b|cve-`)
)

func hasActionableVulnSignal(lowLine string) bool {
	if strings.TrimSpace(lowLine) == "" || reNegativeVulnCount.MatchString(lowLine) {
		return false
	}
	return reActionableSeverity.MatchString(lowLine)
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
