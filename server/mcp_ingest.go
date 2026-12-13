package server

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	mcpIngestURLRE = regexp.MustCompile(`https?://[^\s"'<>\)\]]+`)
)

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
	taskID    int64
	mcpName   string
	as        *db.AssetStore
	ps        *db.PrimitiveStore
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
	ingested := 0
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
			_, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:          uStr,
				Technologies: techs,
				TaskID:       taskID,
			})
		}
	}

	for _, u := range mcpIngestURLRE.FindAllString(raw, 200) {
		recordURL(u, "")
	}

	// Parse structured JSON objects/arrays returned by OSINT/ScopeSentry/DevTools MCPs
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
				if ipStr != "" && as != nil && (taskID <= 0 || func() bool {
					ok, _ := agent.ValidateTaskTargetURL(taskID, "http://"+ipStr)
					return ok
				}()) {
					var bounds []string
					if hostStr != "" && hostStr != ipStr {
						bounds = []string{hostStr}
					}
					_, _ = as.UpsertIP(db.UpsertIPReq{IP: ipStr, BoundDomains: bounds, TaskID: taskID})
				}
				if hostStr != "" && !strings.Contains(hostStr, "/") && as != nil && (taskID <= 0 || func() bool {
					ok, _ := agent.ValidateTaskTargetURL(taskID, "https://"+hostStr)
					return ok
				}()) {
					_, _ = as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:     hostStr,
						RecordType: "MCP_" + strings.ToUpper(strings.TrimSpace(mcpName)),
						TaskID:     taskID,
					})
				}
				for _, sub := range val {
					walk(sub, depth+1)
				}
			}
		}
		walk(doc, 0)
	}
}
