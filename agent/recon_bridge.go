package agent

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// taskWorkRoot resolves the task-level workspace directory (parent of i<N> or shared/).
func (t *ToolSet) taskWorkRoot() string {
	if t == nil || strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	dir := filepath.Clean(strings.TrimSpace(t.runDir))
	base := strings.ToLower(filepath.Base(dir))
	if base == "shared" {
		return filepath.Dir(dir)
	}
	if len(base) > 1 && base[0] == 'i' {
		allDigits := true
		for _, c := range base[1:] {
			if c < '0' || c > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return filepath.Dir(dir)
		}
	}
	return dir
}

// resolveEndpointURL combines a base URL with a possibly-relative path into an absolute HTTP URL.
func resolveEndpointURL(baseURL, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return ""
	}
	if strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://") {
		return rawPath
	}
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return ""
	}
	ref, err := url.Parse(rawPath)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

// ingestDiscoveredEndpoint validates scope, upserts into AssetStore, queues into CRSRuntime,
// and hot-injects the endpoint into any currently running APIFuzzManager sessions.
// IngestDiscoveredEndpoint registers a validated, in-scope endpoint into AssetStore,
// CRSRuntime, and running APIFuzzManager daemons cleanly.
func (t *ToolSet) IngestDiscoveredEndpoint(ctx context.Context, rawURL, method, source string, params []string, authReq bool, baseURL string, opts ...CRSSeedEndpoint) (assetUpserted bool, queuedCRS bool, forwardedFuzz int) {
	return t.ingestDiscoveredEndpoint(ctx, rawURL, method, source, params, authReq, baseURL, opts...)
}

// ingestDiscoveredEndpoint validates rawURL against Task RoE scope, upserts it into db.AssetStore,
// queues it onto CRSRuntime, and feeds running APIFuzzManager daemons immediately.
func (t *ToolSet) ingestDiscoveredEndpoint(ctx context.Context, rawURL, method, source string, params []string, authReq bool, baseURL string, opts ...CRSSeedEndpoint) (assetUpserted bool, queuedCRS bool, forwardedFuzz int) {
	if t == nil {
		return false, false, 0
	}
	absURL := resolveEndpointURL(baseURL, rawURL)
	if absURL == "" {
		absURL = strings.TrimSpace(rawURL)
	}
	if absURL == "" || (!strings.HasPrefix(absURL, "http://") && !strings.HasPrefix(absURL, "https://")) {
		return false, false, 0
	}
	if allowed, _ := t.checkTaskScope(absURL); !allowed {
		return false, false, 0
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}

	var meta CRSSeedEndpoint
	if len(opts) > 0 {
		meta = opts[0]
	}

	if t.as != nil {
		var paramObjs []map[string]any
		for _, p := range params {
			if p = strings.TrimSpace(p); p != "" {
				paramObjs = append(paramObjs, map[string]any{"name": p, "location": "inferred"})
			}
		}
		if len(meta.ContentTypes) > 0 {
			paramObjs = append(paramObjs, map[string]any{"name": "_content_types", "location": "meta", "values": meta.ContentTypes})
		}
		if len(meta.AuthSchemes) > 0 {
			paramObjs = append(paramObjs, map[string]any{"name": "_auth_schemes", "location": "meta", "values": meta.AuthSchemes})
		}
		if _, err := t.as.UpsertEndpoint(db.UpsertEndpointReq{
			URL:    absURL,
			Method: m,
			Params: paramObjs,
			TaskID: t.taskID,
		}); err == nil {
			assetUpserted = true
		}
	}

	if rt := t.CRSRuntime(); rt != nil {
		queuedCRS = rt.QueueEndpoint(CRSSeedEndpoint{
			Method:       m,
			URL:          absURL,
			Params:       params,
			ContentTypes: meta.ContentTypes,
			AuthSchemes:  meta.AuthSchemes,
			Headers:      meta.Headers,
			Cookies:      meta.Cookies,
			BodyFields:   meta.BodyFields,
			AuthRequired: authReq,
			Source:       source,
		})
	}

	if mgr := t.APIFuzzMgr(); mgr != nil {
		for _, sess := range mgr.ListSessions() {
			if !sess.IsRunning {
				continue
			}
			seed := map[string]any{
				"method": m,
				"url":    absURL,
				"source": source,
			}
			if len(params) > 0 {
				seed["params"] = params
			}
			hdrs := make(map[string]string)
			for _, h := range meta.Headers {
				h = strings.TrimSpace(h)
				if h == "" {
					continue
				}
				if k, v, has := strings.Cut(h, ":"); has {
					if k = strings.TrimSpace(k); k != "" {
						hdrs[k] = strings.TrimSpace(v)
					}
				} else {
					hdrs[h] = "1"
				}
			}
			if len(meta.ContentTypes) > 0 {
				if _, ok := hdrs["Content-Type"]; !ok {
					hdrs["Content-Type"] = meta.ContentTypes[0]
				}
				seed["content_type"] = meta.ContentTypes[0]
				seed["content_types"] = meta.ContentTypes
			}
			if len(hdrs) > 0 {
				seed["headers"] = hdrs
			}
			if len(meta.Cookies) > 0 {
				seed["cookies"] = meta.Cookies
			}
			if len(meta.AuthSchemes) > 0 {
				seed["auth_schemes"] = meta.AuthSchemes
			}
			if len(meta.BodyFields) > 0 {
				seed["body_fields"] = meta.BodyFields
				bodyTmpl := make(map[string]any, len(meta.BodyFields))
				for _, bf := range meta.BodyFields {
					if bf = strings.TrimSpace(bf); bf != "" {
						bodyTmpl[bf] = ""
					}
				}
				if len(bodyTmpl) > 0 {
					seed["body"] = bodyTmpl
				}
			}
			if authReq {
				seed["auth_required"] = true
			}
			if mgr.InjectSeed(sess.SessionID, seed) == nil {
				forwardedFuzz++
			}
		}
	}
	return assetUpserted, queuedCRS, forwardedFuzz
}

// correlateTechPriorities turns recorded technologies/non-HTTP service banners into prioritized
// offensive & CVE cues for graph_overview and Planner decision-making, automatically querying
// vulnintelStore when loaded to surface KEV/EPSS CVEs cleanly.
func correlateTechPriorities(fps []CRSTechFingerprint) []string {
	if len(fps) == 0 {
		return nil
	}
	var hints []string
	seen := make(map[string]bool)
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			hints = append(hints, s)
		}
	}
	for _, fp := range fps {
		low := strings.ToLower(fp.Tech + " " + fp.Version + " " + fp.Proto)
		switch {
		case fp.Port == 6379 || strings.Contains(low, "redis"):
			add("Redis 暴露（6379）：优先测无认证 INFO/KEYS/RDB 写入与 SSRF 协议走私")
		case fp.Port == 2375 || fp.Port == 2376 || strings.Contains(low, "docker"):
			add("Docker API（2375/2376）：优先测 /containers/json 与无认证容器逃逸执行")
		case fp.Port == 6443 || fp.Port == 10250 || strings.Contains(low, "kubernetes") || strings.Contains(low, "kubelet"):
			add("K8s/Kubelet 暴露：优先测 /pods、/metrics、匿名 ServiceAccount Token 读取")
		case fp.Port == 9200 || strings.Contains(low, "elasticsearch"):
			add("Elasticsearch（9200）：优先测 /_cat/indices 未授权索引敏感数据检索")
		case strings.Contains(low, "spring") || strings.Contains(low, "actuator"):
			add("Java/Spring 栈：优先检测 /actuator/env|heapdump、SpEL/SSTI 与 search_vulns(Spring CVE)")
		case strings.Contains(low, "thinkphp"):
			add("ThinkPHP 指纹：优先关联 search_vulns/scan_with_nuclei 验证经典路由 RCE")
		case strings.Contains(low, "shiro"):
			add("Apache Shiro 指纹：优先测 RememberMe 反序列化与路径规整化（..;/）鉴权绕过")
		case strings.Contains(low, "next.js") || strings.Contains(low, "nextjs"):
			add("Next.js 指纹：优先测 middleware x-middleware-subrequest 绕过与 /_next/static sourcemap")
		case strings.Contains(low, "liferay"):
			add("Liferay Portal/DXP 指纹：优先关联 CVE（/o/blogs-web, /api/jsonws）与模板/反序列化检查")
		case strings.Contains(low, "asp.net") || strings.Contains(low, "iis") || strings.Contains(low, "kestrel"):
			add("ASP.NET / IIS 指纹：优先测 __VIEWSTATE/MachineKey、Antiforgery 与路由大小写/路径规整差异")
		case strings.Contains(low, "fastapi") || strings.Contains(low, "django") || strings.Contains(low, "flask"):
			add("Python Web 栈（FastAPI/Django/Flask）：优先检测 /openapi.json|/docs、SSTI 与 ORM 过滤注入")
		case strings.Contains(low, "laravel") || strings.Contains(low, "symfony"):
			add("PHP 现代框架：优先测 _ignition/debug、APP_KEY/Signed URL 与 Mass Assignment")
		case strings.Contains(low, "graphql"):
			add("GraphQL 接口：优先使用 web_burp_audit_graphql_ws 与 api_contract 检查 Introspection/CSWSH")
		case strings.Contains(low, "grpc"):
			add("gRPC 服务：优先检测 Server Reflection 与 Protobuf 越权/字段混淆")
		}

		// Automatic Tech/Version -> CVE correlation against vulnintelStore (KEV/CVSS + tri-state patch status)
		if vulnintelStore != nil && strings.TrimSpace(fp.Tech) != "" && len(hints) < 12 {
			prod := strings.TrimSpace(fp.Tech)
			ver := strings.TrimSpace(fp.Version)
			qCtx, qCancel := context.WithTimeout(context.Background(), 2*time.Second)
			hits, err := vulnintelStore.SearchVulns(qCtx, "", prod, ver, 3)
			qCancel()
			if err == nil {
				for _, h := range hits {
					kevTag := ""
					if h.KEV {
						kevTag = "[KEV]"
					}
					patchTag := "unknown"
					if ver != "" && h.VersionInRange != nil {
						if *h.VersionInRange {
							patchTag = "unpatched"
						} else {
							patchTag = "patched"
						}
					}
					cvss, epss := 0.0, 0.0
					if h.Score != nil {
						cvss = *h.Score
					}
					if h.EPSS != nil {
						epss = *h.EPSS
					}
					add(fmt.Sprintf("自动关联 CVE(%s [%s]): %s%s CVSS=%.1f EPSS=%.3f — 建议 get_vuln(%s)+nuclei/patch_execute 验证",
						strings.TrimSpace(prod+" "+ver), patchTag, h.CVEID, kevTag, cvss, epss, h.CVEID))
					if len(hints) >= 12 {
						break
					}
				}
			}
		}
		if len(hints) >= 12 {
			break
		}
	}
	if len(hints) > 12 {
		hints = hints[:12]
	}
	return hints
}

var reStaticRouteCandidate = regexp.MustCompile(`["'](/[a-zA-Z0-9_{}:./-]{2,80})["']`)

// extractCandidateRoutesFromTexts scans source/taint/diff snippets for HTTP route literals
// to seed APIFuzzMgr and parser-differential probes cleanly.
func extractCandidateRoutesFromTexts(groups ...[]string) []string {
	const maxCandidateRoutes = 256
	var routes []string
	seen := make(map[string]bool)
	for _, g := range groups {
		for _, text := range g {
			for _, m := range reStaticRouteCandidate.FindAllStringSubmatch(text, 8) {
				if len(m) < 2 {
					continue
				}
				r := strings.TrimSpace(m[1])
				if !utf8.ValidString(r) {
					r = strings.ToValidUTF8(r, "")
				}
				if r == "/" || strings.HasPrefix(r, "//") || strings.Contains(r, "..") {
					continue
				}
				low := strings.ToLower(r)
				if strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".svg") ||
					strings.HasSuffix(low, ".woff") || strings.HasSuffix(low, ".woff2") || strings.HasSuffix(low, ".ttf") ||
					strings.HasSuffix(low, ".eot") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".jpeg") ||
					strings.HasSuffix(low, ".gif") || strings.HasSuffix(low, ".ico") {
					continue
				}
				if !seen[r] {
					seen[r] = true
					routes = append(routes, r)
					if len(routes) >= maxCandidateRoutes {
						return routes
					}
				}
			}
		}
	}
	return routes
}
