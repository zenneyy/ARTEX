package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/mcphttp"
)

// 资产同步（ScopeSentry 数据源）。
//
// ScopeSentry 是一个 ASM 资产测绘平台，通过其 MCP 接口按【项目】/【任务】两个维度
// 拉取子域名、Web 应用、服务等资产，映射为 ARTEX 的公司 + 资产模型。数据源本身是
// 一个名为 "ScopeSentry" 的 http 传输 MCP 行（url + X-API-Key 头保存在 mcp_servers）。
//
// 与 agent 工具层不同，这里用 mcphttp.Client.Call 直接调用 MCP 工具、拿原始 JSON，
// 不触发 AskUser 权限弹窗（后台批量同步）。

const (
	scopeSentryMCPName    = "ScopeSentry"
	syncMaxPerType        = 100000 // Raised ceiling so large ScopeSentry projects never silently truncate at 5,000
	syncDefaultPage       = 100
	settingSSSyncSchedule = "scopesentry_sync_schedule"
)

// findMCPByName returns the MCP server row with the given name, or nil.
func (s *Server) findMCPByName(name string) (*db.MCPServer, error) {
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return nil, nil
}

// scopeSentryClient dials the configured ScopeSentry MCP (http transport). The env
// map doubles as HTTP headers (X-API-Key). Callers must Close the client.
func (s *Server) scopeSentryClient(ctx context.Context) (*mcphttp.Client, error) {
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("数据源 %s 不存在，请先创建", scopeSentryMCPName)
	}
	if m.URL == "" {
		return nil, fmt.Errorf("数据源 %s 未配置 URL，请先配置", scopeSentryMCPName)
	}
	return mcphttp.NewWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, mcphttp.ClientOptions{
		AllowPrivateNetwork: true,
		BlockedPorts:        s.activeControlPorts(),
	})
}

// envHasValue reports whether the env/header map has any non-empty value
// (i.e. an API key / Authorization header was filled in).
func envHasValue(raw json.RawMessage) bool {
	for _, v := range jsonStrMap(raw) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// ---------- GET /api/sync/scopesentry/status ----------

func (s *Server) syncSSStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"exists":     m != nil,
		"configured": false,
		"enabled":    false,
		"reachable":  false,
		"tools":      []string{},
	}
	if m == nil {
		writeJSON(w, 200, resp)
		return
	}
	configured := m.URL != "" && envHasValue(m.Env)
	resp["configured"] = configured
	resp["enabled"] = m.Enabled
	resp["url"] = m.URL
	if m.Tools != nil {
		resp["tools"] = m.Tools
	}
	// Light reachability probe only when it can actually connect.
	if configured && m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if cl, cerr := mcphttp.NewWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, mcphttp.ClientOptions{
			AllowPrivateNetwork: true,
			BlockedPorts:        s.activeControlPorts(),
		}); cerr == nil {
			if _, terr := cl.Tools(ctx); terr == nil {
				resp["reachable"] = true
			}
			_ = cl.Close()
		}
	}
	writeJSON(w, 200, resp)
}

// ---------- POST /api/sync/scopesentry/datasource ----------
// Creates the placeholder row if missing, and/or sets URL + API key and enables it.

func (s *Server) syncSSDatasource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL    string `json:"url"`
		APIKey string `json:"api_key"`
	}
	_ = decode(r, &body) // empty body = just create the placeholder
	body.URL = strings.TrimSpace(body.URL)
	body.APIKey = strings.TrimSpace(body.APIKey)

	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		m = &db.MCPServer{Name: scopeSentryMCPName, Transport: "http", Env: json.RawMessage(`{"X-API-Key":""}`)}
	}
	if body.URL != "" {
		m.URL = body.URL
	}
	if body.APIKey != "" {
		env, _ := json.Marshal(map[string]string{"X-API-Key": body.APIKey})
		m.Env = env
	}
	// Enable only once it can actually be used.
	m.Enabled = m.URL != "" && envHasValue(m.Env)
	if err := validateMCPServerConfig(r.Context(), m, s.skillDir, s.activeControlPorts()...); err != nil {
		guard.RecordSecurityEvent("mcp", "high", fmt.Sprintf("rejected ScopeSentry MCP config url=%q err=%v", m.URL, err))
		writeErr(w, 400, err.Error())
		return
	}

	id, err := pg.SaveMCP(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	clearMCPFailure(m.Name)
	m.ID = id
	// Best-effort tool discovery so the status card shows tools right away.
	if m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		_ = s.discoverAndCacheMCP(ctx, m)
		cancel()
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": m.Enabled})
}

// ---------- GET /api/sync/scopesentry/projects ----------

func (s *Server) syncSSProjects(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	args := map[string]any{
		"pageIndex": queryInt(r, "page", 1),
		"pageSize":  queryInt(r, "size", 50),
	}
	if q := r.URL.Query().Get("search"); q != "" {
		args["search"] = q
	}
	text, err := cl.Call(ctx, "list_projects_data", args)
	if err != nil {
		writeErr(w, 502, "list_projects_data 失败: "+err.Error())
		return
	}
	// {result:{All:[{id,name,logo,AssetCount,tag}], <tag>:[...]}, tag:{...}}
	var env struct {
		Result map[string]json.RawMessage `json:"result"`
		Tag    map[string]int             `json:"tag"`
	}
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		writeErr(w, 502, "解析项目列表失败: "+err.Error())
		return
	}
	projects := json.RawMessage("[]")
	if raw, ok := env.Result["All"]; ok && len(raw) > 0 {
		projects = raw
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "tag": env.Tag})
}

// ---------- GET /api/sync/scopesentry/tasks ----------

func (s *Server) syncSSTasks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	args := map[string]any{
		"pageIndex": queryInt(r, "page", 1),
		"pageSize":  queryInt(r, "size", 50),
	}
	if q := r.URL.Query().Get("search"); q != "" {
		args["search"] = q
	}
	text, err := cl.Call(ctx, "list_tasks", args)
	if err != nil {
		writeErr(w, 502, "list_tasks 失败: "+err.Error())
		return
	}
	var env struct {
		List json.RawMessage `json:"list"`
	}
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		writeErr(w, 502, "解析任务列表失败: "+err.Error())
		return
	}
	tasks := env.List
	if len(tasks) == 0 {
		tasks = json.RawMessage("[]")
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks})
}

// ---------- POST /api/sync/scopesentry/sync ----------

type ssSyncReq struct {
	Dimension     string   `json:"dimension"`   // "project" | "task"
	Targets       []string `json:"targets"`     // project ObjectIDs, or task names
	AssetTypes    []string `json:"asset_types"` // root_domain | subdomain | app | service | vuln
	CreateCompany bool     `json:"create_company"`
	PageSize      int      `json:"page_size"`
	MaxPerType    int      `json:"max_per_type"` // 0 = default syncMaxPerType (100,000)
}

func (s *Server) executeScopeSentrySync(ctx context.Context, req ssSyncReq) (map[string]any, int, error) {
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		return nil, 503, fmt.Errorf("database unavailable")
	}
	if req.Dimension != "project" && req.Dimension != "task" {
		return nil, 400, fmt.Errorf("dimension 必须是 project 或 task")
	}
	if len(req.Targets) == 0 {
		return nil, 400, fmt.Errorf("targets 不能为空")
	}
	if len(req.AssetTypes) == 0 {
		req.AssetTypes = []string{"root_domain", "subdomain", "service", "app", "vuln"}
	}
	pageSize := req.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = syncDefaultPage
	}
	maxCap := req.MaxPerType
	if maxCap <= 0 {
		maxCap = syncMaxPerType
	}

	cl, err := s.scopeSentryClient(ctx)
	if err != nil {
		return nil, 502, err
	}
	defer cl.Close()

	synced := map[string]int{"root_domain": 0, "subdomain": 0, "app": 0, "service": 0, "ip": 0, "vuln": 0}
	var companies []string
	var warnings, errs []string
	madeCompany := false

	for _, target := range req.Targets {
		filter := map[string]any{}
		switch req.Dimension {
		case "project":
			filter["project"] = []string{target}
			name, roots, perr := s.ssProjectMeta(ctx, cl, target)
			if perr != nil {
				warnings = append(warnings, fmt.Sprintf("项目 %s 详情获取失败: %v", target, perr))
			} else {
				for _, rd := range roots {
					if _, uErr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: rd}); uErr == nil {
						synced["root_domain"]++
					}
				}
				if req.CreateCompany && name != "" {
					cid, cerr := cs.UpsertByName(name)
					if cerr != nil {
						warnings = append(warnings, fmt.Sprintf("公司 %s 创建失败: %v", name, cerr))
					} else {
						companies = append(companies, name)
						madeCompany = true
						if len(roots) > 0 {
							cs.AddScope(cid, roots, "scopesentry:"+name)
						}
					}
				}
			}
		case "task":
			filter["task"] = []string{target}
		}

		for _, at := range req.AssetTypes {
			normType := strings.ToLower(strings.TrimSpace(at))
			if normType == "root_domain" {
				// Also extract root domains from subdomain list
				items, truncated, ferr := s.ssPageAll(ctx, cl, "subdomain", filter, pageSize, maxCap)
				if ferr == nil {
					if truncated {
						warnings = append(warnings, fmt.Sprintf("%s(%s) 达到 %d 条上限，已截断", at, target, maxCap))
					}
					for _, raw := range items {
						var sub struct {
							Host string `json:"host"`
						}
						if json.Unmarshal(raw, &sub) == nil && sub.Host != "" {
							if rootDom := db.DomainKey(sub.Host); rootDom != "" {
								if _, uErr := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: rootDom}); uErr == nil {
									synced["root_domain"]++
								}
							}
						}
					}
				}
				continue
			}
			if normType == "vuln" || normType == "vulnerability" || normType == "vulns" {
				vItems, _, verr := s.ssPageVulns(ctx, cl, filter, pageSize, maxCap)
				if verr != nil {
					warnings = append(warnings, fmt.Sprintf("vuln(%s) 拉取跳过: %v", target, verr))
					continue
				}
				for _, raw := range vItems {
					if e := s.ssIngestVuln(as, raw, synced); e != "" {
						errs = append(errs, e)
					}
				}
				continue
			}
			ssType, ok := map[string]string{"subdomain": "subdomain", "service": "asset", "app": "app"}[normType]
			if !ok {
				warnings = append(warnings, "未知资产类型，已跳过: "+at)
				continue
			}
			items, truncated, ferr := s.ssPageAll(ctx, cl, ssType, filter, pageSize, maxCap)
			if ferr != nil {
				errs = append(errs, fmt.Sprintf("%s(%s) 拉取失败: %v", at, target, ferr))
				continue
			}
			if truncated {
				warnings = append(warnings, fmt.Sprintf("%s(%s) 达到 %d 条上限，已截断", at, target, maxCap))
			}
			for _, raw := range items {
				if e := s.ssIngest(as, normType, raw, synced); e != "" {
					errs = append(errs, e)
				}
			}
		}
	}

	if madeCompany {
		_ = cs.RecomputeAttribution()
	}

	return map[string]any{
		"synced":    synced,
		"companies": companies,
		"warnings":  warnings,
		"errors":    errs,
	}, 200, nil
}

func (s *Server) syncSSRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req ssSyncReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	res, status, err := s.executeScopeSentrySync(ctx, req)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, status, res)
}

// ssProjectMeta fetches a project's display name and its target root domains
// (get_project.target is a newline-separated list) for company + scope creation.
func (s *Server) ssProjectMeta(ctx context.Context, cl *mcphttp.Client, projectID string) (name string, roots []string, err error) {
	text, err := cl.Call(ctx, "get_project", map[string]any{"id": projectID})
	if err != nil {
		return "", nil, err
	}
	var p struct {
		Name   string `json:"name"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return "", nil, err
	}
	for _, line := range strings.Split(p.Target, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			roots = append(roots, t)
		}
	}
	return p.Name, roots, nil
}

// ssPageAll pages through list_assets for one asset_type + filter until a short/empty
// page or maxCap. The {list:[...]} envelope has no total, so we stop when
// a page returns fewer than pageSize items.
func (s *Server) ssPageAll(ctx context.Context, cl *mcphttp.Client, ssType string, filter map[string]any, pageSize, maxCap int) (items []json.RawMessage, truncated bool, err error) {
	if maxCap <= 0 {
		maxCap = syncMaxPerType
	}
	for page := 1; ; page++ {
		args := map[string]any{"asset_type": ssType, "pageIndex": page, "pageSize": pageSize}
		if len(filter) > 0 {
			args["filter"] = filter
		}
		text, cerr := cl.Call(ctx, "list_assets", args)
		if cerr != nil {
			return items, truncated, cerr
		}
		var env struct {
			List []json.RawMessage `json:"list"`
		}
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return items, truncated, uerr
		}
		if len(env.List) == 0 {
			break
		}
		items = append(items, env.List...)
		if len(items) >= maxCap {
			items = items[:maxCap]
			truncated = true
			break
		}
		if len(env.List) < pageSize {
			break
		}
	}
	return items, truncated, nil
}

func (s *Server) ssPageVulns(ctx context.Context, cl *mcphttp.Client, filter map[string]any, pageSize, maxCap int) ([]json.RawMessage, bool, error) {
	if maxCap <= 0 {
		maxCap = syncMaxPerType
	}
	var items []json.RawMessage
	truncated := false
	for page := 1; ; page++ {
		args := map[string]any{"pageIndex": page, "pageSize": pageSize}
		if len(filter) > 0 {
			args["filter"] = filter
		}
		text, cerr := cl.Call(ctx, "list_vuls", args)
		if cerr != nil {
			return items, truncated, cerr
		}
		var env struct {
			List []json.RawMessage `json:"list"`
		}
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return items, truncated, uerr
		}
		if len(env.List) == 0 {
			break
		}
		items = append(items, env.List...)
		if len(items) >= maxCap {
			items = items[:maxCap]
			truncated = true
			break
		}
		if len(env.List) < pageSize {
			break
		}
	}
	return items, truncated, nil
}

func (s *Server) ssIngestVuln(as *db.AssetStore, raw json.RawMessage, synced map[string]int) string {
	var v struct {
		URL     string `json:"url"`
		Host    string `json:"host"`
		VulName string `json:"vulname"`
		VulURL  string `json:"vulurl"`
		Level   string `json:"level"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return "vuln 解析失败: " + err.Error()
	}
	targetURL := strings.TrimSpace(v.URL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(v.VulURL)
	}
	if targetURL == "" && v.Host != "" {
		targetURL = "https://" + v.Host
	}
	if targetURL != "" && (strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://")) {
		_, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:       targetURL,
			PageTitle: strings.TrimSpace(v.VulName + " [" + v.Level + "]"),
		})
		synced["vuln"]++
	}
	return ""
}

type ssSyncSchedule struct {
	Enabled         bool     `json:"enabled"`
	IntervalMinutes int      `json:"interval_minutes"`
	Dimension       string   `json:"dimension"`
	Targets         []string `json:"targets"`
	AssetTypes      []string `json:"asset_types"`
	CreateCompany   bool     `json:"create_company"`
	LastRunAt       string   `json:"last_run_at,omitempty"`
	LastStatus      string   `json:"last_status,omitempty"`
}

func (s *Server) getSSSyncSchedule(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var cfg ssSyncSchedule
	if raw, ok, _ := s.m.pg.GetSetting(settingSSSyncSchedule); ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.IntervalMinutes <= 0 {
		cfg.IntervalMinutes = 60
	}
	if cfg.Dimension == "" {
		cfg.Dimension = "project"
	}
	writeJSON(w, 200, cfg)
}

func (s *Server) putSSSyncSchedule(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var cfg ssSyncSchedule
	if err := decode(r, &cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if cfg.IntervalMinutes < 5 {
		cfg.IntervalMinutes = 5
	}
	if cfg.Dimension != "project" && cfg.Dimension != "task" {
		cfg.Dimension = "project"
	}
	b, _ := json.Marshal(cfg)
	_ = s.m.pg.SetSetting(settingSSSyncSchedule, string(b))
	writeJSON(w, 200, cfg)
}

func (s *Server) startScopeSentryScheduler() {
	if s == nil || s.m == nil || s.m.pg == nil || s.ctx == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				raw, ok, _ := s.m.pg.GetSetting(settingSSSyncSchedule)
				if !ok || strings.TrimSpace(raw) == "" {
					continue
				}
				var cfg ssSyncSchedule
				if json.Unmarshal([]byte(raw), &cfg) != nil || !cfg.Enabled || len(cfg.Targets) == 0 {
					continue
				}
				interval := time.Duration(cfg.IntervalMinutes) * time.Minute
				if interval < 5*time.Minute {
					interval = 5 * time.Minute
				}
				if cfg.LastRunAt != "" {
					if tLast, err := time.Parse(time.RFC3339, cfg.LastRunAt); err == nil && time.Since(tLast) < interval {
						continue
					}
				}
				cCtx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
				_, _, err := s.executeScopeSentrySync(cCtx, ssSyncReq{
					Dimension:     cfg.Dimension,
					Targets:       cfg.Targets,
					AssetTypes:    cfg.AssetTypes,
					CreateCompany: cfg.CreateCompany,
				})
				cancel()
				cfg.LastRunAt = time.Now().UTC().Format(time.RFC3339)
				if err != nil {
					cfg.LastStatus = "error: " + err.Error()
				} else {
					cfg.LastStatus = "ok"
				}
				b, _ := json.Marshal(cfg)
				_ = s.m.pg.SetSetting(settingSSSyncSchedule, string(b))
			}
		}
	}()
}

// ssIngest maps one ScopeSentry asset JSON to the ARTEX asset store and upserts it.
// Returns a non-empty error string on failure. synced is incremented per kind.
func (s *Server) ssIngest(as *db.AssetStore, assetType string, raw json.RawMessage, synced map[string]int) string {
	switch assetType {
	case "subdomain":
		var it struct {
			Host  string   `json:"host"`
			Type  string   `json:"type"`
			Value []string `json:"value"`
			IP    []string `json:"ip"`
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return "subdomain 解析失败: " + err.Error()
		}
		if it.Host == "" {
			return ""
		}
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: it.Host, RecordType: it.Type, RecordValue: it.Value}); err != nil {
			return "subdomain " + it.Host + ": " + err.Error()
		}
		synced["subdomain"]++
		for _, ip := range it.IP {
			if ip != "" {
				if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: []string{it.Host}}); err == nil {
					synced["ip"]++
				}
			}
		}
	case "app":
		var it struct {
			Name        string `json:"name"`
			Category    string `json:"category"`
			Description string `json:"description"`
			ICP         string `json:"icp"`
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return "app 解析失败: " + err.Error()
		}
		if it.Name == "" {
			return ""
		}
		if _, err := as.UpsertApp(db.UpsertAppReq{Name: it.Name, Category: it.Category, Description: it.Description, ICP: it.ICP}); err != nil {
			return "app " + it.Name + ": " + err.Error()
		}
		synced["app"]++
	case "service":
		var it struct {
			Domain   string   `json:"domain"`
			IP       string   `json:"ip"`
			Port     string   `json:"port"`
			Service  string   `json:"service"`
			URL      string   `json:"url"`
			Title    string   `json:"title"`
			Status   *int     `json:"status"`
			Products []string `json:"products"`
			Icon     string   `json:"icon"`
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return "service 解析失败: " + err.Error()
		}
		if it.Service == "http" || it.URL != "" {
			if it.URL == "" {
				return ""
			}
			if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: it.URL, Technologies: it.Products, StatusCode: it.Status,
				PageTitle: it.Title, FaviconMMH3: it.Icon, IP: it.IP,
			}); err != nil {
				return "service " + it.URL + ": " + err.Error()
			}
		} else {
			port, _ := strconv.Atoi(it.Port)
			if _, err := as.UpsertOtherService(db.UpsertOtherServiceReq{
				Domain: it.Domain, IP: it.IP, Port: port, ServiceName: it.Service,
			}); err != nil {
				return "service " + it.IP + ":" + it.Port + ": " + err.Error()
			}
		}
		synced["service"]++
	}
	return ""
}

// queryInt reads an int query param with a default fallback.
func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}
