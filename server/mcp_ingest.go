package server

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	mcpIngestURLRE    = regexp.MustCompile(`https?://[^\s"'<>\)\]]+`)
	mcpIngestAsyncSem = make(chan struct{}, 8)
)

type mcpIngestUpsertBatch struct {
	httpServices []db.UpsertHTTPServiceReq
	ips          []db.UpsertIPReq
	subdomains   []db.UpsertSubdomainReq
}

func flushMCPIngestBatchAsync(as *db.AssetStore, batch mcpIngestUpsertBatch) {
	if as == nil || (len(batch.httpServices) == 0 && len(batch.ips) == 0 && len(batch.subdomains) == 0) {
		return
	}
	select {
	case mcpIngestAsyncSem <- struct{}{}:
		go func() {
			defer func() { <-mcpIngestAsyncSem }()
			for _, req := range batch.httpServices {
				_, _ = as.UpsertHTTPService(req)
			}
			for _, req := range batch.ips {
				_, _ = as.UpsertIP(req)
			}
			for _, req := range batch.subdomains {
				_, _ = as.UpsertSubdomain(req)
			}
		}()
	default:
		// Bounded backpressure: avoid unbounded goroutine spawn if DB is stalled.
	}
}

func isAutoIngestMCP(mcpName string) bool {
	low := strings.ToLower(strings.TrimSpace(mcpName))
	for _, kw := range []string{
		"fofa", "quake", "censys", "zoomeye", "scopesentry", "scope-sentry",
		"fetch", "playwright", "browser", "chrome-devtools", "devtools",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

type mcpIngestTool struct {
	actool.CoreTool
	taskID  int64
	mcpName string
	as      *db.AssetStore
	ps      *db.PrimitiveStore
}

func (m *mcpIngestTool) AcceptsRawInput() bool {
	if r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (m *mcpIngestTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := m.CoreTool.Call(ctx, in, tc)
	txt := ""
	if err == nil {
		txt = res.Flatten()
	}
	isErrOutcome := err != nil || res.IsError || strings.TrimSpace(txt) == ""
	if isErrOutcome && m.taskID > 0 {
		errText := txt
		if err != nil {
			errText = err.Error()
		}
		fc := agent.ClassifyFailureCatchAll(0, nil, errText, true)
		tb := agent.GetTaskBlackboard(m.taskID)
		tb.RecordFailure(fc)
		tb.RecordAttemptOutcome(agent.AttemptOutcome{
			Host:        "mcp:" + m.mcpName,
			ToolName:    m.CoreTool.Name(),
			Class:       fc.Class,
			Success:     false,
			Directive:   fc.Directive,
			ErrorSample: errText,
		})
		return res, err
	}
	if err == nil && !res.IsError && txt != "" && isAutoIngestMCP(m.mcpName) {
		ingestMCPResultText(m.taskID, m.mcpName, txt, m.as, m.ps)
	}
	return res, err
}

func wrapMCPIngestTool(taskID int64, mcpName string, t actool.CoreTool, as *db.AssetStore, ps *db.PrimitiveStore) actool.CoreTool {
	if t == nil {
		return nil
	}
	return &mcpIngestTool{
		CoreTool: t,
		taskID:   taskID,
		mcpName:  mcpName,
		as:       as,
		ps:       ps,
	}
}

func ingestMCPResultText(taskID int64, mcpName, raw string, as *db.AssetStore, ps *db.PrimitiveStore) {
	var rt *agent.CRSRuntime
	if taskID > 0 {
		rt = agent.PeekTaskCRSRuntime(taskID)
		if rt == nil {
			rt = agent.GetTaskCRSRuntime(taskID, ps)
		}
	}

	seenURLs := map[string]bool{}
	seenIPs := map[string]bool{}
	seenSubs := map[string]bool{}
	ingested := 0
	var batch mcpIngestUpsertBatch

	recordURL := func(rawURL, tech string) {
		if ingested >= 200 {
			return
		}
		uStr := strings.TrimRight(strings.TrimSpace(rawURL), ".,;\"'")
		if uStr == "" || seenURLs[uStr] {
			return
		}
		seenURLs[uStr] = true
		if taskID > 0 {
			if ok, _ := agent.ValidateTaskTargetURL(taskID, uStr); !ok {
				return
			}
		} else {
			if _, perr := url.Parse(uStr); perr != nil {
				return
			}
		}
		ingested++
		if rt != nil {
			rt.QueueEndpoint(agent.CRSSeedEndpoint{
				Method: "GET",
				URL:    uStr,
				Source: "mcp_" + strings.ToLower(strings.TrimSpace(mcpName)),
			})
			if tech != "" {
				rt.RecordTechFingerprint(agent.CRSTechFingerprint{Target: uStr, Tech: tech})
			}
		}
		if as != nil {
			var techs []string
			if tech != "" {
				techs = []string{tech}
			}
			batch.httpServices = append(batch.httpServices, db.UpsertHTTPServiceReq{
				URL:          uStr,
				Technologies: techs,
				TaskID:       taskID,
			})
		}
	}

	// Parse structured JSON objects/arrays first so structured fields (and tech
	// fingerprints like server/product) are preserved before fallback URL regex scanning.
	var doc any
	if json.Unmarshal([]byte(raw), &doc) == nil {
		var walk func(v any, depth int)
		walk = func(v any, depth int) {
			if depth > 6 || v == nil || ingested >= 200 {
				return
			}
			switch val := v.(type) {
			case []any:
				for _, item := range val {
					walk(item, depth+1)
				}
			case map[string]any:
				tech, _ := val["server"].(string)
				if tech == "" {
					tech, _ = val["product"].(string)
				}
				for _, k := range []string{"url", "link", "request_url", "final_url"} {
					if u, _ := val[k].(string); u != "" {
						recordURL(u, tech)
					}
				}
				ipStr, _ := val["ip"].(string)
				hostStr, _ := val["host"].(string)
				if hostStr == "" {
					hostStr, _ = val["domain"].(string)
				}
				proto, _ := val["protocol"].(string)
				portInt := 0
				switch pv := val["port"].(type) {
				case float64:
					portInt = int(pv)
				case string:
					portInt, _ = strconv.Atoi(pv)
				}
				if strings.HasPrefix(hostStr, "http://") || strings.HasPrefix(hostStr, "https://") {
					recordURL(hostStr, tech)
				} else if (proto == "http" || proto == "https" || portInt == 80 || portInt == 443) && (hostStr != "" || ipStr != "") {
					h := hostStr
					if h == "" {
						h = ipStr
					}
					sch := "http"
					if proto == "https" || portInt == 443 {
						sch = "https"
					}
					if portInt > 0 && portInt != 80 && portInt != 443 {
						recordURL(sch+"://"+h+":"+strconv.Itoa(portInt), tech)
					} else {
						recordURL(sch+"://"+h, tech)
					}
				}
				if ipStr != "" && as != nil && !seenIPs[ipStr] && (taskID <= 0 || func() bool {
					ok, _ := agent.ValidateTaskTargetURL(taskID, "http://"+ipStr)
					return ok
				}()) {
					seenIPs[ipStr] = true
					var bounds []string
					if hostStr != "" && hostStr != ipStr {
						bounds = []string{hostStr}
					}
					batch.ips = append(batch.ips, db.UpsertIPReq{IP: ipStr, BoundDomains: bounds, TaskID: taskID})
				}
				if hostStr != "" && !strings.Contains(hostStr, "/") && as != nil && !seenSubs[hostStr] && (taskID <= 0 || func() bool {
					ok, _ := agent.ValidateTaskTargetURL(taskID, "https://"+hostStr)
					return ok
				}()) {
					seenSubs[hostStr] = true
					batch.subdomains = append(batch.subdomains, db.UpsertSubdomainReq{
						Domain:     hostStr,
						RecordType: "MCP_" + strings.ToUpper(strings.TrimSpace(mcpName)),
						TaskID:     taskID,
					})
				}
				keys := make([]string, 0, len(val))
				for k := range val {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					walk(val[k], depth+1)
				}
			}
		}
		walk(doc, 0)
	}

	if ingested < 200 {
		for _, u := range mcpIngestURLRE.FindAllString(raw, 200) {
			if ingested >= 200 {
				break
			}
			recordURL(u, "")
		}
	}

	_ = time.Millisecond // keep time import clean if future batch timeouts are added
	flushMCPIngestBatchAsync(as, batch)
}
