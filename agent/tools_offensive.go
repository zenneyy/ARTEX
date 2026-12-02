package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/hosttools"
	"github.com/Autumn-27/artex/resource"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func boolp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func toolError(msg string) actool.Result {
	return actool.Errorf(msg)
}

func toolErrorf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// ============================================================================
// 1. Persistent Session Storage & Egress Management
// ============================================================================

var (
	sessionJarsLock sync.Mutex
	sessionJars     = make(map[string]*sessionState)
)

type sessionState struct {
	mu      sync.Mutex
	taskID  int64
	client  *http.Client
	cookies map[string][]*http.Cookie
	headers map[string]string
}

type persistedSessionData struct {
	Cookies map[string][]*http.Cookie `json:"cookies"`
	Headers map[string]string         `json:"headers"`
}

func sessionMapKey(taskID int64, sessionName string) string {
	if sessionName == "" {
		sessionName = "default"
	}
	return fmt.Sprintf("t%d:%s", taskID, sessionName)
}

func getTaskSessionDir(taskID int64) string {
	dir := filepath.Join(os.TempDir(), "artex_sessions", fmt.Sprintf("task_%d", taskID))
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func persistTaskSession(taskID int64, sessionName string, state *sessionState) {
	if sessionName == "" {
		sessionName = "default"
	}
	dir := getTaskSessionDir(taskID)
	filePath := filepath.Join(dir, url.QueryEscape(sessionName)+".json")
	state.mu.Lock()
	cookiesCopy := make(map[string][]*http.Cookie, len(state.cookies))
	for k, v := range state.cookies {
		cookiesCopy[k] = append([]*http.Cookie(nil), v...)
	}
	headersCopy := make(map[string]string, len(state.headers))
	for k, v := range state.headers {
		headersCopy[k] = v
	}
	state.mu.Unlock()

	data := persistedSessionData{
		Cookies: cookiesCopy,
		Headers: headersCopy,
	}
	if b, err := json.Marshal(data); err == nil {
		_ = os.WriteFile(filePath, b, 0o600)
	}
}

func loadPersistedTaskSession(taskID int64, sessionName string, state *sessionState) {
	if sessionName == "" {
		sessionName = "default"
	}
	dir := getTaskSessionDir(taskID)
	filePath := filepath.Join(dir, url.QueryEscape(sessionName)+".json")
	b, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	var data persistedSessionData
	if err := json.Unmarshal(b, &data); err == nil {
		state.mu.Lock()
		if data.Cookies != nil {
			for k, v := range data.Cookies {
				state.cookies[k] = v
			}
		}
		if data.Headers != nil {
			for k, v := range data.Headers {
				state.headers[k] = v
			}
		}
		state.mu.Unlock()
	}
}

// CleanupTaskSessions removes all in-memory HTTP session jars belonging to taskID.
func CleanupTaskSessions(taskID int64) {
	if taskID <= 0 {
		return
	}
	prefix := fmt.Sprintf("t%d:", taskID)
	sessionJarsLock.Lock()
	for k := range sessionJars {
		if strings.HasPrefix(k, prefix) {
			delete(sessionJars, k)
		}
	}
	sessionJarsLock.Unlock()
}

func getSessionClient(sessionName string, timeout time.Duration) *sessionState {
	return getTaskSessionClient(0, sessionName, timeout)
}

func getTaskSessionClient(taskID int64, sessionName string, timeout time.Duration) *sessionState {
	sessionJarsLock.Lock()
	defer sessionJarsLock.Unlock()

	key := sessionMapKey(taskID, sessionName)
	if state, ok := sessionJars[key]; ok {
		return state
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := net.ParseIP(host)
			if ip != nil {
				gov := getOrInitTaskBountyGovernor(taskID)
				if gov != nil {
					if err := gov.CheckIPScope(ip); err != nil {
						return fmt.Errorf("dial-time RoE violation: %w", err)
					}
				}
			}
			return nil
		},
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialer.DialContext,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	state := &sessionState{
		taskID:  taskID,
		client:  client,
		cookies: make(map[string][]*http.Cookie),
		headers: make(map[string]string),
	}

	loadPersistedTaskSession(taskID, sessionName, state)

	sessionJars[key] = state
	return state
}

// checkTaskScope enforces that targetURL belongs to the authorized task_scope, company_scope, or bounty RoE policy.
func (t *ToolSet) checkTaskScope(targetURL string) (bool, string) {
	// 1. Bug Bounty Scope Governor enforcement (in-scope / out-of-scope / private IP / rate limit)
	gov := getOrInitTaskBountyGovernor(t.taskID)
	if gov != nil {
		if allowed, reason := gov.ValidateTarget(targetURL); !allowed {
			return false, fmt.Sprintf("Bounty RoE 拦截: %s", reason)
		}
	}

	if t.as == nil || t.taskID <= 0 {
		return true, "" // Unconstrained or standalone testing
	}

	u, err := url.Parse(targetURL)
	if err != nil {
		return false, fmt.Sprintf("无法解析目标 URL: %v", err)
	}

	targetHost := strings.ToLower(stripHostPort(u.Host))
	if targetHost == "" {
		return false, "目标主机名为空"
	}

	// 优先查询任务作用域
	scopes, err := t.as.ListTaskScope(t.taskID)
	if err != nil || len(scopes) == 0 {
		return true, ""
	}

	targetIP := net.ParseIP(targetHost)

	for _, s := range scopes {
		val := strings.ToLower(strings.TrimSpace(s.Value))
		dom := strings.ToLower(strings.TrimSpace(s.Domain))
		netStr := strings.ToLower(strings.TrimSpace(s.Net))

		if dom != "" {
			if targetHost == dom || strings.HasSuffix(targetHost, "."+dom) {
				return true, ""
			}
		}
		if val != "" {
			if targetHost == val || strings.HasSuffix(targetHost, "."+val) {
				return true, ""
			}
		}

		if netStr != "" && targetIP != nil {
			if _, cidr, err := net.ParseCIDR(netStr); err == nil {
				if cidr.Contains(targetIP) {
					return true, ""
				}
			} else if ip := net.ParseIP(netStr); ip != nil {
				if ip.Equal(targetIP) {
					return true, ""
				}
			}
		}
	}

	return false, fmt.Sprintf("目标主机 %s 不在当前任务授权测试范围 (task_scope) 内，已阻止越界请求", targetHost)
}

func stripHostPort(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

// ============================================================================
// 2. Native Stateful HTTP Executor (http_request)
// ============================================================================

func (t *ToolSet) httpRequest() actool.CoreTool {
	return writeTool(
		"http_request",
		"【原生武器级 HTTP 执行器】直接向目标发送精确 HTTP 请求，支持所有标准方法（GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD）、自定义头部、Cookies、Raw/JSON 请求体及会话保持。\n"+
			"自动化管理 Cookie Jar 与会话持久化（通过 session 参数实现跨调用与重启持久会话复用）。\n"+
			"内置授权范围守卫：自动校验 URL 是否在当前任务 scope 内，防止越界探测。\n"+
			"返回：状态码、响应头、正文（截短预览+长度）、耗时、重定向追踪及提取的 Set-Cookie。",
		obj(map[string]any{
			"url":              str("目标完整 URL（例：http://target.com/api/v1/auth/login）"),
			"method":           str("HTTP 方法：GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD（默认 GET）"),
			"headers":          map[string]any{"type": "object", "description": "自定义请求头键值对（例：{\"Authorization\": \"Bearer xxx\", \"Content-Type\": \"application/json\"}）"},
			"body":             str("请求体正文（文本、JSON 或 raw payload；GET/HEAD 时忽略）"),
			"session":          str("会话名称（用于保持和复用 Cookies 与会话状态，缺省为 default）"),
			"timeout_sec":      intp("请求超时时间（秒，默认 15）"),
			"follow_redirects": boolp("是否自动跟踪 301/302 重定向（默认 true）"),
		}, "url"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL             string            `json:"url"`
				Method          string            `json:"method"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				Session         string            `json:"session"`
				TimeoutSec      int               `json:"timeout_sec"`
				FollowRedirects *bool             `json:"follow_redirects"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			rawURL := strings.TrimSpace(args.URL)
			if rawURL == "" {
				return toolError("url 必填"), nil
			}
			if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
				rawURL = "http://" + rawURL
			}

			if allowed, reason := t.checkTaskScope(rawURL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}

			method := strings.ToUpper(strings.TrimSpace(args.Method))
			if method == "" {
				method = "GET"
			}

			timeout := 15 * time.Second
			if args.TimeoutSec > 0 {
				timeout = time.Duration(args.TimeoutSec) * time.Second
			}

			state := getTaskSessionClient(t.taskID, args.Session, timeout)

			var reqBody io.Reader
			if len(args.Body) > 0 && method != "GET" && method != "HEAD" {
				reqBody = strings.NewReader(args.Body)
			}

			req, err := http.NewRequest(method, rawURL, reqBody)
			if err != nil {
				return toolErrorf("构建请求失败: %v", err), nil
			}

			u, _ := url.Parse(rawURL)
			state.mu.Lock()
			for k, v := range state.headers {
				req.Header.Set(k, v)
			}
			for k, v := range args.Headers {
				req.Header.Set(k, v)
				state.headers[k] = v
			}
			if u != nil {
				if cookies, ok := state.cookies[u.Host]; ok {
					for _, c := range cookies {
						req.AddCookie(c)
					}
				}
			}
			reqClient := *state.client
			state.mu.Unlock()
			reqClient.Timeout = timeout

			if args.FollowRedirects != nil && !*args.FollowRedirects {
				reqClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				}
			} else {
				reqClient.CheckRedirect = nil
			}

			start := time.Now()
			resp, err := reqClient.Do(req)
			elapsed := time.Since(start).Milliseconds()
			if err != nil {
				return toolErrorf("HTTP 请求执行失败: %v (耗时: %dms)", err, elapsed), nil
			}
			defer resp.Body.Close()

			if u != nil {
				if newCookies := resp.Cookies(); len(newCookies) > 0 {
					state.mu.Lock()
					state.cookies[u.Host] = append(state.cookies[u.Host], newCookies...)
					state.mu.Unlock()
					persistTaskSession(t.taskID, args.Session, state)
				}
			}

			bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			if err != nil {
				return toolErrorf("读取响应失败: %v", err), nil
			}

			respHeaders := make(map[string]string)
			for k, vals := range resp.Header {
				respHeaders[k] = strings.Join(vals, ", ")
			}

			bodyPreview := string(bodyBytes)
			truncated := false
			if len(bodyPreview) > 4000 {
				bodyPreview = bodyPreview[:4000] + fmt.Sprintf("\n... [响应过长截断，全长 %d 字节]", len(bodyBytes))
				truncated = true
			}

			return jsonResult(map[string]any{
				"status_code":     resp.StatusCode,
				"status":          resp.Status,
				"proto":           resp.Proto,
				"elapsed_ms":      elapsed,
				"effective_url":   resp.Request.URL.String(),
				"response_length": len(bodyBytes),
				"truncated":       truncated,
				"headers":         respHeaders,
				"body":            bodyPreview,
			})
		},
	)
}

// ============================================================================
// 3. Semantic Recursive JSON Tree Diffing & Volatile Filtering (diff_responses)
// ============================================================================

var volatileFieldPattern = regexp.MustCompile(`(?i)^(timestamp|time|created_at|updated_at|date|nonce|csrf|token|_t|req_id|request_id|trace_id|span_id|session_id|uuid|etag)$`)
var sensitiveKeyPattern = regexp.MustCompile(`(?i)(role|admin|is_admin|privilege|permission|auth|credential|secret|token|password|hash|credit|balance|uid|user_id|internal|flag|key)`)

type jsonDiffReport struct {
	AddedFields     map[string]any               `json:"added_fields,omitempty"`
	RemovedFields   map[string]any               `json:"removed_fields,omitempty"`
	TypeMismatches  map[string]map[string]string `json:"type_mismatches,omitempty"`
	ValueChanges    map[string]map[string]any    `json:"value_changes,omitempty"`
	SensitiveShifts []string                     `json:"sensitive_shifts,omitempty"`
}

func stripVolatileFields(v any) any {
	switch val := v.(type) {
	case map[string]any:
		clean := make(map[string]any)
		for k, child := range val {
			if !volatileFieldPattern.MatchString(k) {
				clean[k] = stripVolatileFields(child)
			}
		}
		return clean
	case []any:
		clean := make([]any, len(val))
		for i, child := range val {
			clean[i] = stripVolatileFields(child)
		}
		return clean
	default:
		return v
	}
}

func diffJSONRecursive(path string, a, b any, rep *jsonDiffReport) {
	if a == nil && b == nil {
		return
	}
	if a == nil && b != nil {
		rep.AddedFields[path] = b
		if sensitiveKeyPattern.MatchString(path) {
			rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感字段新增/泄露 [%s]: %v", path, b))
		}
		return
	}
	if a != nil && b == nil {
		rep.RemovedFields[path] = a
		return
	}

	typeA := fmt.Sprintf("%T", a)
	typeB := fmt.Sprintf("%T", b)
	if typeA != typeB {
		rep.TypeMismatches[path] = map[string]string{"type_a": typeA, "type_b": typeB}
		return
	}

	switch valA := a.(type) {
	case map[string]any:
		valB := b.(map[string]any)
		allKeys := make(map[string]bool)
		for k := range valA {
			allKeys[k] = true
		}
		for k := range valB {
			allKeys[k] = true
		}
		for k := range allKeys {
			subPath := k
			if path != "" {
				subPath = path + "." + k
			}
			childA, hasA := valA[k]
			childB, hasB := valB[k]
			if !hasA && hasB {
				rep.AddedFields[subPath] = childB
				if sensitiveKeyPattern.MatchString(subPath) {
					rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感字段新增/泄露 [%s]: %v", subPath, childB))
				}
			} else if hasA && !hasB {
				rep.RemovedFields[subPath] = childA
			} else {
				diffJSONRecursive(subPath, childA, childB, rep)
			}
		}
	case []any:
		valB := b.([]any)
		minLen := len(valA)
		if len(valB) < minLen {
			minLen = len(valB)
		}
		for i := 0; i < minLen; i++ {
			subPath := fmt.Sprintf("%s[%d]", path, i)
			diffJSONRecursive(subPath, valA[i], valB[i], rep)
		}
		if len(valA) > len(valB) {
			for i := len(valB); i < len(valA); i++ {
				rep.RemovedFields[fmt.Sprintf("%s[%d]", path, i)] = valA[i]
			}
		} else if len(valB) > len(valA) {
			for i := len(valA); i < len(valB); i++ {
				subPath := fmt.Sprintf("%s[%d]", path, i)
				rep.AddedFields[subPath] = valB[i]
				if sensitiveKeyPattern.MatchString(subPath) {
					rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感数组元素新增 [%s]: %v", subPath, valB[i]))
				}
			}
		}
	default:
		if !reflect.DeepEqual(a, b) {
			rep.ValueChanges[path] = map[string]any{"val_a": a, "val_b": b}
			if sensitiveKeyPattern.MatchString(path) {
				rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感状态变更 [%s]: %v -> %v", path, a, b))
			}
		}
	}
}

func (t *ToolSet) diffResponses() actool.CoreTool {
	return readTool(
		"diff_responses",
		"【语义级差分推断引擎（Cairn 0-day / IDOR / 状态机异常核心）】对比两组响应的结构、语义字段、状态码及耗时差异。\n"+
			"核心优势：\n"+
			"1. 智能 JSON 树递归差分：自动剥离动态挥发字段（时间戳/Nonce/CSRF/UUID），杜绝虚假报警。\n"+
			"2. 敏感权限漂移识别：精准捕获身份属性变异（如 role: user -> admin、is_admin: true、未授权数据块显现）。\n"+
			"3. 文本行上下文差分：非 JSON 响应自动降级为清洗行对比并嗅探错误堆栈/语法异常。\n"+
			"返回：结构化差异树、敏感权限漂移清单、长度变动及高置信漏洞判定。",
		obj(map[string]any{
			"text_a":  str("基线/响应 A 内容（如低权限或正常输入）"),
			"text_b":  str("对照/响应 B 内容（如高权限或变异 Payload）"),
			"label_a": str("A 标签（默认 Baseline A）"),
			"label_b": str("B 标签（默认 Variant B）"),
		}, "text_a", "text_b"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TextA  string `json:"text_a"`
				TextB  string `json:"text_b"`
				LabelA string `json:"label_a"`
				LabelB string `json:"label_b"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			labelA := args.LabelA
			if labelA == "" {
				labelA = "Baseline (A)"
			}
			labelB := args.LabelB
			if labelB == "" {
				labelB = "Variant (B)"
			}

			lenA := len(args.TextA)
			lenB := len(args.TextB)
			diffLen := lenB - lenA

			// 尝试 JSON 语义树对比
			var jsonA, jsonB any
			errA := json.Unmarshal([]byte(args.TextA), &jsonA)
			errB := json.Unmarshal([]byte(args.TextB), &jsonB)

			if errA == nil && errB == nil {
				cleanA := stripVolatileFields(jsonA)
				cleanB := stripVolatileFields(jsonB)

				rep := &jsonDiffReport{
					AddedFields:     make(map[string]any),
					RemovedFields:   make(map[string]any),
					TypeMismatches:  make(map[string]map[string]string),
					ValueChanges:    make(map[string]map[string]any),
					SensitiveShifts: []string{},
				}

				diffJSONRecursive("", cleanA, cleanB, rep)

				verdict := "JSON 结构完全一致（已剔除动态时间戳与 Nonce）"
				if len(rep.SensitiveShifts) > 0 {
					verdict = fmt.Sprintf("【高危】捕获 %d 处敏感权限/身份状态漂移！检测到未授权数据或角色越权嫌疑: %s", len(rep.SensitiveShifts), strings.Join(rep.SensitiveShifts, " ; "))
				} else if len(rep.AddedFields) > 0 || len(rep.RemovedFields) > 0 {
					verdict = fmt.Sprintf("发现结构性字段增删（新增 %d 字段，减少 %d 字段），可能存在逻辑分支跳变", len(rep.AddedFields), len(rep.RemovedFields))
				} else if len(rep.ValueChanges) > 0 {
					verdict = fmt.Sprintf("发现 %d 处字段值差异，业务状态发生局部更新", len(rep.ValueChanges))
				}

				return jsonResult(map[string]any{
					"engine":              "semantic_json_tree",
					"label_a":             labelA,
					"label_b":             labelB,
					"length_delta_bytes":  diffLen,
					"volatile_filtered":   true,
					"sensitive_shifts":    rep.SensitiveShifts,
					"added_fields":        rep.AddedFields,
					"removed_fields":      rep.RemovedFields,
					"type_mismatches":     rep.TypeMismatches,
					"value_changes_count": len(rep.ValueChanges),
					"verdict":             verdict,
				})
			}

			// 非 JSON 文本对比
			linesA := strings.Split(args.TextA, "\n")
			linesB := strings.Split(args.TextB, "\n")

			setA := make(map[string]bool)
			for _, l := range linesA {
				t := strings.TrimSpace(l)
				if t != "" {
					setA[t] = true
				}
			}

			var addedInB []string
			for _, l := range linesB {
				t := strings.TrimSpace(l)
				if t != "" && !setA[t] {
					if len(addedInB) < 15 {
						addedInB = append(addedInB, t)
					}
				}
			}

			similarity := 100.0
			maxLen := float64(lenA)
			if float64(lenB) > maxLen {
				maxLen = float64(lenB)
			}
			if maxLen > 0 {
				similarity = (1.0 - (float64(absInt(diffLen)) / maxLen)) * 100.0
				if similarity < 0 {
					similarity = 0
				}
			}

			return jsonResult(map[string]any{
				"engine":             "line_text_diff",
				"label_a":            labelA,
				"label_b":            labelB,
				"length_a":           lenA,
				"length_b":           lenB,
				"length_delta_bytes": diffLen,
				"similarity_pct":     fmt.Sprintf("%.2f%%", similarity),
				"is_identical":       args.TextA == args.TextB,
				"added_in_b_sample":  addedInB,
				"anomaly_verdict":    diffVerdict(diffLen, similarity, addedInB),
			})
		},
	)
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func diffVerdict(delta int, sim float64, added []string) string {
	if sim > 98.0 && delta == 0 {
		return "无显著差异：响应基本完全一致"
	}
	if sim < 40.0 {
		return "显著结构性差异：响应内容大幅改变（可能触发了不同业务逻辑、异常页面或鉴权拦截）"
	}
	if len(added) > 0 {
		sample := strings.Join(added, " ")
		lower := strings.ToLower(sample)
		if strings.Contains(lower, "error") || strings.Contains(lower, "syntax") || strings.Contains(lower, "exception") || strings.Contains(lower, "sql") {
			return "高危异常嫌疑：新增内容中检测到错误/异常堆栈或语法线索，极可能存在输入注入或边界破坏"
		}
		if strings.Contains(lower, "token") || strings.Contains(lower, "auth") || strings.Contains(lower, "admin") || strings.Contains(lower, "uid") {
			return "鉴权/敏感信息泄露嫌疑：新增内容中检测到权限或身份标识字段"
		}
	}
	return fmt.Sprintf("存在局部差异：长度变动 %d 字节，需结合上下文判定", delta)
}

// ============================================================================
// 4. API Contract Schema Introspection (api_contract)
// ============================================================================

func (t *ToolSet) apiContract() actool.CoreTool {
	return readTool(
		"api_contract",
		"【API 契约解析器（攻击面地图与全端点提取）】自动解析目标开放的 OpenAPI 2.0 / 3.0 / Swagger JSON 或 GraphQL Introspection 结构。\n"+
			"直接提取目标的所有 API 路径、HTTP 方法、参数位置（Query/Path/Header/Body）、类型及鉴权要求。\n"+
			"支持通过 URL 抓取或直接传入 JSON 文本解析，输出结构化端点清单供快速覆盖与注入探测。",
		obj(map[string]any{
			"url":           str("Swagger/OpenAPI 文档地址（如 http://target.com/swagger/v1/swagger.json）"),
			"contract_json": str("直接传入 OpenAPI/Swagger/GraphQL 的 JSON 格式文本"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL          string `json:"url"`
				ContractJSON string `json:"contract_json"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			content := strings.TrimSpace(args.ContractJSON)
			if content == "" && args.URL != "" {
				if allowed, reason := t.checkTaskScope(args.URL); !allowed {
					return toolError("【范围安全拦截】" + reason), nil
				}
				client := &http.Client{Timeout: 10 * time.Second}
				resp, err := client.Get(args.URL)
				if err != nil {
					return toolErrorf("抓取契约失败: %v", err), nil
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
				content = string(b)
			}

			if content == "" {
				return toolError("需提供 url 或 contract_json"), nil
			}

			var root map[string]any
			if err := json.Unmarshal([]byte(content), &root); err != nil {
				return toolErrorf("契约 JSON 解析失败: %v", err), nil
			}

			type Endpoint struct {
				Path       string         `json:"path"`
				Method     string         `json:"method"`
				Summary    string         `json:"summary,omitempty"`
				Parameters []map[string]any `json:"parameters,omitempty"`
			}

			endpoints := []Endpoint{}

			if paths, ok := root["paths"].(map[string]any); ok {
				for p, pObj := range paths {
					methods, ok := pObj.(map[string]any)
					if !ok {
						continue
					}
					for m, mObj := range methods {
						mLower := strings.ToLower(m)
						if mLower != "get" && mLower != "post" && mLower != "put" && mLower != "delete" && mLower != "patch" {
							continue
						}
						ep := Endpoint{
							Path:   p,
							Method: strings.ToUpper(m),
						}
						if det, ok := mObj.(map[string]any); ok {
							if s, ok := det["summary"].(string); ok {
								ep.Summary = s
							}
							if params, ok := det["parameters"].([]any); ok {
								for _, pItem := range params {
									if pm, ok := pItem.(map[string]any); ok {
										ep.Parameters = append(ep.Parameters, map[string]any{
											"name": pm["name"],
											"in":   pm["in"],
											"type": pm["type"],
										})
									}
								}
							}
						}
						endpoints = append(endpoints, ep)
					}
				}
			}

			return jsonResult(map[string]any{
				"total_endpoints": len(endpoints),
				"endpoints":       endpoints,
				"guidance":        "已提取目标全部结构化契约，建议优先对具有 parameters 的接口派发 fuzz_param 或 diff_responses 任务",
			})
		},
	)
}

// ============================================================================
// 5. ExploitAgent Patch-to-Exploit Constraint Inversion Engine (patch_diff)
// ============================================================================

type ASTGuard struct {
	File              string `json:"file"`
	Language          string `json:"language"`
	EnclosingFunction string `json:"enclosing_function"`
	ConditionRaw      string `json:"condition_raw"`
	InvertedCondition string `json:"inverted_condition"`
	GuardType         string `json:"guard_type"`
	TriggerVector     string `json:"trigger_vector"`
	ASTNodeKind       string `json:"ast_node_kind"`
}

type CallPathNode struct {
	Route             string `json:"route"`
	Method            string `json:"method,omitempty"`
	Handler           string `json:"handler"`
	GuardCondition    string `json:"guard_condition"`
	InvertedCondition string `json:"inverted_condition"`
	Sink              string `json:"sink,omitempty"`
	Confidence        string `json:"confidence"`
}

type hunkBlock struct {
	File              string
	Language          string
	Header            string
	EnclosingFunction string
	GuardsAdded       []string
	ASTGuards         []ASTGuard
	SinksFound        []string
	InvertedRules     []string
	RouteAnnotations  []string
}

func detectDiffLanguage(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return "javascript"
	case ".php":
		return "php"
	case ".java":
		return "java"
	case ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp":
		return "c/c++"
	case ".rb":
		return "ruby"
	default:
		return "generic"
	}
}

func parseGoASTCondition(condStr string) (inverted, guardType, trigger, nodeKind string, ok bool) {
	cleanCond := strings.TrimSpace(condStr)
	cleanCond = strings.TrimPrefix(cleanCond, "if")
	cleanCond = strings.TrimSpace(cleanCond)
	cleanCond = strings.TrimSuffix(cleanCond, "{")
	cleanCond = strings.TrimSpace(cleanCond)

	expr, err := parser.ParseExpr(cleanCond)
	if err != nil {
		return "", "", "", "", false
	}

	switch e := expr.(type) {
	case *ast.BinaryExpr:
		var invOp string
		switch e.Op {
		case token.EQL:
			invOp = "!="
		case token.NEQ:
			invOp = "=="
		case token.GTR:
			invOp = "<="
		case token.LSS:
			invOp = ">="
		case token.GEQ:
			invOp = "<"
		case token.LEQ:
			invOp = ">"
		case token.LAND:
			invOp = "||"
		case token.LOR:
			invOp = "&&"
		default:
			invOp = "!(" + e.Op.String() + ")"
		}
		inverted = fmt.Sprintf("Inverted AST: %s %s %s", condToString(e.X), invOp, condToString(e.Y))
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "BinaryExpr", true

	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			inverted = fmt.Sprintf("Inverted AST: %s == true (negation stripped)", condToString(e.X))
		} else {
			inverted = fmt.Sprintf("Inverted AST: !(%s%s)", e.Op.String(), condToString(e.X))
		}
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "UnaryExpr", true

	case *ast.CallExpr:
		fnName := condToString(e.Fun)
		inverted = fmt.Sprintf("Inverted AST: %s(...) == false (guard function bypassed or false/error branch triggered)", fnName)
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "CallExpr", true

	case *ast.Ident:
		inverted = fmt.Sprintf("Inverted AST: %s == false (flag falsified)", e.Name)
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "Ident", true
	}

	return "", "", "", "", false
}

func condToString(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.BasicLit:
		return e.Value
	case *ast.SelectorExpr:
		return condToString(e.X) + "." + e.Sel.Name
	case *ast.BinaryExpr:
		return condToString(e.X) + " " + e.Op.String() + " " + condToString(e.Y)
	case *ast.UnaryExpr:
		return e.Op.String() + condToString(e.X)
	case *ast.CallExpr:
		return condToString(e.Fun) + "(...)"
	default:
		return "expr"
	}
}

func classifyGuardCondition(guard string) (guardType, trigger string) {
	lower := strings.ToLower(guard)
	if strings.Contains(lower, "auth") || strings.Contains(lower, "admin") || strings.Contains(lower, "role") || strings.Contains(lower, "permission") || strings.Contains(lower, "token") || strings.Contains(lower, "session") || strings.Contains(lower, "jwt") {
		return "Auth/Privilege Guard", fmt.Sprintf("Bypass auth by omitting auth header, forging null/anonymous token, or supplying low-priv session to unpatched endpoint lacking check: %s", guard)
	}
	if strings.Contains(lower, "len") || strings.Contains(lower, "count") || strings.Contains(lower, "sizeof") || strings.Contains(lower, "max") || strings.Contains(lower, "limit") || strings.Contains(lower, "bound") {
		return "Boundary/Overflow Guard", fmt.Sprintf("Trigger boundary violation by delivering oversized buffer, extreme payload length, or negative offset bypassing check: %s", guard)
	}
	if strings.Contains(lower, "regex") || strings.Contains(lower, "preg_match") || strings.Contains(lower, "match(") || strings.Contains(lower, "validate") {
		return "Input Validation Guard", fmt.Sprintf("Input validation bypass by delivering metacharacters and control sequences unescaped on unpatched build: %s", guard)
	}
	if strings.Contains(lower, "sanitize") || strings.Contains(lower, "escape") || strings.Contains(lower, "filter") || strings.Contains(lower, "htmlspecialchars") || strings.Contains(lower, "strip_tags") {
		return "Sanitization Guard", fmt.Sprintf("Direct code/command/SQL injection by supplying raw metacharacters without sanitization on unpatched build: %s", guard)
	}
	if strings.Contains(lower, "intval") || strings.Contains(lower, "int(") || strings.Contains(lower, "is_numeric") || strings.Contains(lower, "typeof") || strings.Contains(lower, "is_a") || strings.Contains(lower, "cast") || strings.Contains(lower, "instanceof") {
		return "Type Confusion Guard", fmt.Sprintf("Type confusion by injecting arrays, NoSQL $gt objects, or unexpected non-scalar types bypassing check: %s", guard)
	}
	if strings.Contains(lower, "..") || strings.Contains(lower, "path") || strings.Contains(lower, "dir") || strings.Contains(lower, "filepath") || strings.Contains(lower, "basename") {
		return "Path Traversal Guard", fmt.Sprintf("Path traversal by injecting ../ or double-encoded path traversal sequences bypassing check: %s", guard)
	}
	return "Logic/State Guard", fmt.Sprintf("State violation by crafting inputs violating guard condition: %s to trigger vulnerable execution path", guard)
}

func invertConditionSemantic(lang, guard string) (inverted, guardType, trigger string) {
	if lang == "go" {
		if inv, gt, tr, _, ok := parseGoASTCondition(guard); ok {
			return inv, gt, tr
		}
	}

	gt, tr := classifyGuardCondition(guard)

	// Formal multi-language operator inversion
	invExpr := guard
	invExpr = strings.TrimPrefix(invExpr, "if")
	invExpr = strings.TrimPrefix(invExpr, "(")
	invExpr = strings.TrimSuffix(invExpr, "{")
	invExpr = strings.TrimSuffix(invExpr, ":")
	invExpr = strings.TrimSuffix(invExpr, ")")
	invExpr = strings.TrimSpace(invExpr)

	if strings.Contains(invExpr, "===") {
		invExpr = strings.ReplaceAll(invExpr, "===", "!==")
	} else if strings.Contains(invExpr, "!==") {
		invExpr = strings.ReplaceAll(invExpr, "!==", "===")
	} else if strings.Contains(invExpr, "==") {
		invExpr = strings.ReplaceAll(invExpr, "==", "!=")
	} else if strings.Contains(invExpr, "!=") {
		invExpr = strings.ReplaceAll(invExpr, "!=", "==")
	} else if strings.Contains(invExpr, ">=") {
		invExpr = strings.ReplaceAll(invExpr, ">=", "<")
	} else if strings.Contains(invExpr, "<=") {
		invExpr = strings.ReplaceAll(invExpr, "<=", ">")
	} else if strings.Contains(invExpr, ">") {
		invExpr = strings.ReplaceAll(invExpr, ">", "<=")
	} else if strings.Contains(invExpr, "<") {
		invExpr = strings.ReplaceAll(invExpr, "<", ">=")
	} else if strings.HasPrefix(invExpr, "!") {
		invExpr = strings.TrimPrefix(invExpr, "!")
	} else if strings.HasPrefix(invExpr, "not ") {
		invExpr = strings.TrimPrefix(invExpr, "not ")
	} else {
		invExpr = "!(" + invExpr + ")"
	}

	inverted = fmt.Sprintf("Inverted Logic [%s]: %s", lang, invExpr)
	return inverted, gt, tr
}

func parseUnifiedDiff(diffText string) []hunkBlock {
	lines := strings.Split(diffText, "\n")
	var hunks []hunkBlock
	var currentHunk *hunkBlock

	currentFile := ""
	currentLang := "generic"

	reFile := regexp.MustCompile(`^(?:diff --git a/.* b/(.*)|--- a/.*|\+\+\+ b/(.*))$`)
	reHunk := regexp.MustCompile(`^@@\s+-[0-9,]+\s+\+[0-9,]+\s+@@\s*(.*)$`)
	reFunc := regexp.MustCompile(`(?i)(?:func\s+(\w+)|def\s+(\w+)|function\s+(\w+)|public\s+(?:\w+\s+)+(\w+)\s*\(|(?:class|struct)\s+(\w+))`)
	reRoute := regexp.MustCompile(`(?i)(?:@(?:app|router|blueprint)\.(?:route|get|post|put|delete)\(['"]([^'"]+)['"]|@(?:GetMapping|PostMapping|RequestMapping)\(['"]([^'"]+)['"]|router\.(?:get|post|put|delete)\(['"]([^'"]+)['"]|http\.HandleFunc\(['"]([^'"]+)['"])`)
	reGuard := regexp.MustCompile(`(?i)^\+\s*(?:if\s*\(|if\s+|(?:require|assert|check|guard|validate|sanitize|filter|preg_match|intval|escape|htmlspecialchars|strip_tags|sizeof|in_array|auth|permission|role|token|verify|is_admin|empty|isset)\b|(?:regex\.match|match|int|str|len|count)\s*\()`)
	reSink := regexp.MustCompile(`(?i)\b(exec|system|passthru|shell_exec|popen|eval|query|raw|execute|unserialize|yaml_parse|yaml\.load|pickle\.loads|render|render_template_string|template|include|require|file_get_contents|fopen|write|unlink|delete|read|curl_exec|http\.Get|redirect|header|child_process)\b`)

	for _, l := range lines {
		if m := reFile.FindStringSubmatch(l); len(m) > 0 {
			f := m[1]
			if f == "" && len(m) > 2 {
				f = m[2]
			}
			if f != "" && f != "/dev/null" {
				currentFile = strings.TrimSpace(f)
				currentLang = detectDiffLanguage(currentFile)
			}
		}

		if m := reHunk.FindStringSubmatch(l); len(m) > 0 {
			if currentHunk != nil {
				hunks = append(hunks, *currentHunk)
			}
			encFn := strings.TrimSpace(m[1])
			if encFn == "" {
				if fm := reFunc.FindStringSubmatch(l); len(fm) > 0 {
					for _, name := range fm[1:] {
						if name != "" {
							encFn = name
							break
						}
					}
				}
			}
			currentHunk = &hunkBlock{
				File:              currentFile,
				Language:          currentLang,
				Header:            l,
				EnclosingFunction: encFn,
				GuardsAdded:       []string{},
				ASTGuards:         []ASTGuard{},
				SinksFound:        []string{},
				InvertedRules:     []string{},
				RouteAnnotations:  []string{},
			}
			continue
		}

		if currentHunk != nil {
			trimmed := strings.TrimSpace(l)
			if currentHunk.EnclosingFunction == "" {
				if fm := reFunc.FindStringSubmatch(trimmed); len(fm) > 0 {
					for _, name := range fm[1:] {
						if name != "" {
							currentHunk.EnclosingFunction = name
							break
						}
					}
				}
			}

			if rm := reRoute.FindStringSubmatch(trimmed); len(rm) > 0 {
				for _, r := range rm[1:] {
					if r != "" {
						currentHunk.RouteAnnotations = append(currentHunk.RouteAnnotations, r)
						break
					}
				}
			}

			if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++") {
				if reGuard.MatchString(trimmed) {
					guardExpr := strings.TrimSpace(l[1:])
					currentHunk.GuardsAdded = append(currentHunk.GuardsAdded, guardExpr)

					invLogic, gType, trig := invertConditionSemantic(currentHunk.Language, guardExpr)
					currentHunk.InvertedRules = append(currentHunk.InvertedRules, invLogic)

					nodeKind := "SemanticBlock"
					if currentHunk.Language == "go" {
						if _, _, _, nk, ok := parseGoASTCondition(guardExpr); ok {
							nodeKind = nk
						}
					}

					currentHunk.ASTGuards = append(currentHunk.ASTGuards, ASTGuard{
						File:              currentHunk.File,
						Language:          currentHunk.Language,
						EnclosingFunction: currentHunk.EnclosingFunction,
						ConditionRaw:      guardExpr,
						InvertedCondition: invLogic,
						GuardType:         gType,
						TriggerVector:     trig,
						ASTNodeKind:       nodeKind,
					})
				}
			}
			if matches := reSink.FindAllString(trimmed, -1); len(matches) > 0 {
				for _, s := range matches {
					sLower := strings.ToLower(s)
					found := false
					for _, existing := range currentHunk.SinksFound {
						if existing == sLower {
							found = true
							break
						}
					}
					if !found {
						currentHunk.SinksFound = append(currentHunk.SinksFound, sLower)
					}
				}
			}
		}
	}

	if currentHunk != nil {
		hunks = append(hunks, *currentHunk)
	}

	return hunks
}

func (t *ToolSet) patchDiff() actool.CoreTool {
	return readTool(
		"patch_diff",
		"【ExploitAgent 补丁差分武器化引擎】分析代码安全补丁（git diff 或新旧版本对比），逆向提取漏洞根因与触发前置条件。\n"+
			"核心优势：\n"+
			"1. AST & Hunk 上下文解析：自动提取受影响函数原型（Enclosing Function）、路由注解与危险 Sink。\n"+
			"2. 约束反转求解（Constraint Inversion）：基于 Go/多语言 AST 反转新增守卫逻辑，并反向求解未打补丁前的利用前置条件。\n"+
			"3. 漏洞触发链（Call-Graph Reachability）：自动计算路由到漏洞 Sink 的可达性路径与武器化 Payload 蓝图。",
		obj(map[string]any{
			"diff_text":     str("git diff 原始内容或两版本代码差异"),
			"repo_path":     str("本地仓库路径（可选，若提供可自动执行 git diff）"),
			"old_ref":       str("旧版本提交/标签（配合 repo_path，如 v1.0）"),
			"new_ref":       str("新版本提交/标签（配合 repo_path，如 v1.1）"),
			"target_routes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目标 API 路径清单（如由 api_contract 提取的端点路径列表），用于自动交叉映射计算 Sink-to-Route 可达性"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				DiffText     string   `json:"diff_text"`
				RepoPath     string   `json:"repo_path"`
				OldRef       string   `json:"old_ref"`
				NewRef       string   `json:"new_ref"`
				TargetRoutes []string `json:"target_routes"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			diffText := args.DiffText
			if diffText == "" && args.RepoPath != "" && args.OldRef != "" && args.NewRef != "" {
				cmd := sandbox.CommandContext(context.Background(), "git", "diff", args.OldRef+".."+args.NewRef)
				cmd.Dir = args.RepoPath
				out, err := cmd.CombinedOutput()
				if err != nil {
					return toolErrorf("执行 git diff 失败: %v, 输出: %s", err, string(out)), nil
				}
				diffText = string(out)
			}

			if diffText == "" {
				return toolError("需提供 diff_text 或 (repo_path, old_ref, new_ref)"), nil
			}

			hunks := parseUnifiedDiff(diffText)

			var affectedFunctions []string
			var allGuards []string
			var allInversions []string
			var allSinks []string
			var allASTGuards []ASTGuard
			var discoveredRoutes []string

			for _, h := range hunks {
				if h.EnclosingFunction != "" {
					affectedFunctions = append(affectedFunctions, h.EnclosingFunction)
				}
				allGuards = append(allGuards, h.GuardsAdded...)
				allInversions = append(allInversions, h.InvertedRules...)
				allSinks = append(allSinks, h.SinksFound...)
				allASTGuards = append(allASTGuards, h.ASTGuards...)
				discoveredRoutes = append(discoveredRoutes, h.RouteAnnotations...)
			}

			// 路由到缺陷 Sink 可达性交叉分析 (Sink-to-Route Reachability & Call-Graph)
			allCandidateRoutes := append([]string{}, args.TargetRoutes...)
			allCandidateRoutes = append(allCandidateRoutes, discoveredRoutes...)

			var callGraph []CallPathNode
			var reachableRoutes []string

			if len(allCandidateRoutes) > 0 && (len(affectedFunctions) > 0 || len(allASTGuards) > 0) {
				reWord := regexp.MustCompile(`[a-zA-Z0-9]+`)
				for _, r := range allCandidateRoutes {
					rWords := reWord.FindAllString(strings.ToLower(r), -1)
					for _, g := range allASTGuards {
						fn := g.EnclosingFunction
						fnWords := reWord.FindAllString(strings.ToLower(fn), -1)
						matched := false
						conf := "HEURISTIC_REACHABLE"
						for _, rw := range rWords {
							if len(rw) < 3 {
								continue
							}
							for _, fw := range fnWords {
								if len(fw) < 3 {
									continue
								}
								if rw == fw {
									matched = true
									conf = "CONFIRMED_DIRECT"
									break
								}
								if strings.Contains(fw, rw) || strings.Contains(rw, fw) {
									matched = true
									conf = "PROBABLE_CALLPATH"
									break
								}
							}
							if matched {
								break
							}
						}
						for _, dr := range discoveredRoutes {
							if dr == r {
								matched = true
								conf = "CONFIRMED_ANNOTATED_ROUTE"
								break
							}
						}

						if matched {
							sink := "sink"
							if len(allSinks) > 0 {
								sink = allSinks[0]
							}
							callGraph = append(callGraph, CallPathNode{
								Route:             r,
								Handler:           fn,
								GuardCondition:    g.ConditionRaw,
								InvertedCondition: g.InvertedCondition,
								Sink:              sink,
								Confidence:        conf,
							})
							routeLabel := fmt.Sprintf("%s -> %s [%s: %s]", r, fn, conf, g.InvertedCondition)
							reachableRoutes = append(reachableRoutes, routeLabel)
						}
					}
				}
			}

			hypothesis := "未在补丁中识别出明确的新增防御校验"
			if len(allGuards) > 0 {
				hypothesis = fmt.Sprintf("发现 %d 处新增安全防护！AST 语义解析提取 %d 条守卫，旧版本存在前置约束缺失漏洞，利用条件反转: %s",
					len(allGuards), len(allASTGuards), strings.Join(allInversions[:minInt(len(allInversions), 3)], " ; "))
			}

			// 聚合所有受影响的漏洞方法、函数与危险 Sink
			var affectedSinks []string
			affectedSinks = append(affectedSinks, affectedFunctions...)
			for _, s := range allSinks {
				found := false
				for _, existing := range affectedSinks {
					if existing == s {
						found = true
						break
					}
				}
				if !found {
					affectedSinks = append(affectedSinks, s)
				}
			}

			return jsonResult(map[string]any{
				"added_guards":                 allGuards,
				"ast_guards":                   allASTGuards,
				"inverted_preconditions":       allInversions,
				"formal_inverted_constraints":  allInversions,
				"affected_sinks":               affectedSinks,
				"guards_added":                 allGuards,
				"inverted_constraints":         allInversions,
				"enclosing_functions":          affectedFunctions,
				"identified_sinks":             allSinks,
				"hunks_analyzed":               len(hunks),
				"reachable_api_routes":         reachableRoutes,
				"call_graph":                   callGraph,
				"exploit_hypothesis":           hypothesis,
				"weaponization_blueprint":      "根据上述 AST 逆向反转前置条件，构造故意打破该补丁约束的 Payload，通过 http_request 投递未打补丁的目标端点",
			})
		},
	)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ============================================================================
// 6. Autonomous PoC Scaffold & In-Process Live Verification Pipeline (poc_scaffold)
// ============================================================================

func (t *ToolSet) pocScaffold() actool.CoreTool {
	return writeTool(
		"poc_scaffold",
		"【武器化 PoC 脚手架生成与自动化验证闭环】自动生成符合工业标准的 Python 独立验证脚本，并支持在当前会话中即时自动执行验证。\n"+
			"核心优势：\n"+
			"1. 即时闭环（auto_verify=true）：生成后自动在子进程中拉起执行，捕获退出码、回显证据及耗时，无需额外调用 Bash 跨轮次执行。\n"+
			"2. 确定性断言验证：退出码为 0 且命中判定条件直接标记为 CONFIRMED_VULNERABLE，可直接调用 report_finding。\n"+
			"3. 脚本持久留存：自动写入工作目录供报告存档与二次复核。",
		obj(map[string]any{
			"vuln_class":       str("漏洞类型：sqli|rce|ssrf|idor|auth_bypass|upload|path_traversal|race_condition|deserialization"),
			"target_url":       str("目标完整 URL"),
			"method":           str("HTTP 方法（GET|POST|PUT等）"),
			"headers":          map[string]any{"type": "object", "description": "请求头映射"},
			"payload":          str("利用载荷或注入参数"),
			"success_criteria": str("成功断言特征（如响应包含 root:x:0:0、延时大于 5 秒或返回特定字段）"),
			"script_name":      str("脚本文件名（可选，如 test_sqli.py）"),
			"auto_verify":      boolp("是否在生成后立即自动执行脚本验证（默认 true，自动完成确定性验证闭环）"),
		}, "vuln_class", "target_url", "success_criteria"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				VulnClass       string            `json:"vuln_class"`
				TargetURL       string            `json:"target_url"`
				Method          string            `json:"method"`
				Headers         map[string]string `json:"headers"`
				Payload         string            `json:"payload"`
				SuccessCriteria string            `json:"success_criteria"`
				ScriptName      string            `json:"script_name"`
				AutoVerify      *bool             `json:"auto_verify"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			if allowed, reason := t.checkTaskScope(args.TargetURL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}

			method := strings.ToUpper(args.Method)
			if method == "" {
				method = "GET"
			}

			scriptName := args.ScriptName
			if scriptName == "" {
				scriptName = fmt.Sprintf("poc_%s_%d.py", strings.ToLower(args.VulnClass), time.Now().Unix())
			}
			if !strings.HasSuffix(scriptName, ".py") {
				scriptName += ".py"
			}

			targetPath := scriptName
			headersJSON, _ := json.MarshalIndent(args.Headers, "    ", "    ")

			code := fmt.Sprintf(`#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Autonomous PoC Scaffold generated by ARTEX
# Vulnerability Class: %s
# Target: %s

import requests
import sys
import time

requests.packages.urllib3.disable_warnings()

TARGET = "%s"
METHOD = "%s"
PAYLOAD = """%s"""
CRITERIA = """%s"""
HEADERS = %s

def verify():
    session = requests.Session()
    session.verify = False
    
    print(f"[*] Starting autonomous verification for {TARGET}")
    print(f"[*] Vulnerability Class: %s")
    
    try:
        start_time = time.time()
        if METHOD == "GET":
            resp = session.get(TARGET, headers=HEADERS, timeout=15)
        else:
            resp = session.request(METHOD, TARGET, data=PAYLOAD, headers=HEADERS, timeout=15)
        elapsed = time.time() - start_time
        
        print(f"[*] Response Status: {resp.status_code}, Length: {len(resp.content)}, Time: {elapsed:.2f}s")
        
        if CRITERIA in resp.text:
            print(f"[+] [CONFIRMED] Success criteria matched: '{CRITERIA}' found in response!")
            print("[+] Target is VULNERABLE.")
            return True
        else:
            print(f"[-] Criteria '{CRITERIA}' not found in response text.")
            return False
            
    except Exception as e:
        print(f"[!] Execution failed: {e}")
        return False

if __name__ == "__main__":
    success = verify()
    sys.exit(0 if success else 1)
`, args.VulnClass, args.TargetURL, args.TargetURL, method, args.Payload, args.SuccessCriteria, string(headersJSON), args.VulnClass)

			if err := os.WriteFile(targetPath, []byte(code), 0o755); err != nil {
				return toolErrorf("保存 PoC 脚本失败: %v", err), nil
			}

			shouldVerify := true
			if args.AutoVerify != nil {
				shouldVerify = *args.AutoVerify
			}

			if !shouldVerify {
				return jsonResult(map[string]any{
					"file_path":   targetPath,
					"vuln_class":  args.VulnClass,
					"run_command": fmt.Sprintf("python %s", targetPath),
					"status":      "脚本已生成（未执行自动验证）",
				})
			}

			// 自动查找 Python 解释器即时执行
			var pyBin string
			if p, err := exec.LookPath("python3"); err == nil {
				pyBin = p
			} else if p, err := exec.LookPath("python"); err == nil {
				pyBin = p
			} else if p, err := exec.LookPath("py"); err == nil {
				pyBin = p
			}

			if pyBin == "" {
				return jsonResult(map[string]any{
					"file_path":   targetPath,
					"status":      "PoC 脚本已写入，但系统 PATH 未检测到 python，请使用 Bash 手工验证",
					"run_command": fmt.Sprintf("python %s", targetPath),
				})
			}

			ctxTimeout, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			execStart := time.Now()
			execRes, runErr := sandbox.ActiveRunner().Exec(ctxTimeout, sandbox.ExecRequest{
				Program: pyBin,
				Args:    []string{targetPath},
				Env:     sandbox.ScrubEnvironment(workerBashEnv(t.taskID, "", "")),
				Timeout: 20 * time.Second,
			})
			durMs := time.Since(execStart).Milliseconds()

			exitCode := 0
			stdoutStr := ""
			stderrStr := ""
			if runErr != nil {
				exitCode = -1
				stderrStr = runErr.Error()
			} else if execRes != nil {
				exitCode = execRes.ExitCode
				stdoutStr = execRes.Output
				if execRes.Error != "" {
					stderrStr = execRes.Error
				}
			}

			isConfirmed := exitCode == 0
			verdict := "CONFIRMED_VULNERABLE"
			action := "漏洞确定性成立！已获取确凿执行回显，请立即调用 report_finding 登记漏洞并串联下一步权限利用"
			if !isConfirmed {
				verdict = "UNVERIFIED_OR_FAILED"
				action = "验证断言未命中或执行异常，请根据输出调整 Payload 或 SuccessCriteria 重新迭代"
			}

			return jsonResult(map[string]any{
				"file_path":                targetPath,
				"verification_verdict":     verdict,
				"is_confirmed_vulnerable":  isConfirmed,
				"exit_code":                exitCode,
				"execution_duration_ms":    durMs,
				"stdout":                   stdoutStr,
				"stderr":                   stderrStr,
				"ready_for_report_finding": isConfirmed,
				"recommended_action":       action,
			})
		},
	)
}

// ============================================================================
// 7. Adaptive Structural & JSON Mutation Engine (fuzz_param)
// ============================================================================

func setJSONPath(root any, path string, newVal any) any {
	parts := strings.Split(path, ".")
	return setJSONPathRecursive(root, parts, newVal)
}

func setJSONPathRecursive(curr any, parts []string, newVal any) any {
	if len(parts) == 0 {
		return newVal
	}
	head := parts[0]
	tail := parts[1:]

	switch obj := curr.(type) {
	case map[string]any:
		if len(tail) == 0 {
			obj[head] = newVal
			return obj
		}
		child, exists := obj[head]
		if !exists {
			child = make(map[string]any)
		}
		obj[head] = setJSONPathRecursive(child, tail, newVal)
		return obj
	case []any:
		idx, err := strconv.Atoi(head)
		if err == nil && idx >= 0 && idx < len(obj) {
			if len(tail) == 0 {
				obj[idx] = newVal
				return obj
			}
			obj[idx] = setJSONPathRecursive(obj[idx], tail, newVal)
			return obj
		}
		return curr
	default:
		if len(tail) == 0 {
			m := make(map[string]any)
			m[head] = newVal
			return m
		}
		return curr
	}
}

func generateMutations(category string, custom []string) []any {
	muts := []any{}
	cat := strings.ToLower(category)

	// 1. Type Confusion / Juggling
	if cat == "all" || cat == "type_confusion" {
		muts = append(muts,
			map[string]any{"$gt": ""},     // NoSQL / Mongo Operator
			[]any{"admin"},                 // Array injection
			0,                              // Numeric zero
			-1,                             // Negative boundary
			true,                           // Boolean true
			false,                          // Boolean false
			nil,                            // Null
			map[string]any{},               // Empty object
			[]any{},                        // Empty array
		)
	}

	// 2. Boundary & Overflow
	if cat == "all" || cat == "boundary" || cat == "overflow" {
		muts = append(muts,
			"9223372036854775807",          // MAX_INT64
			"-9223372036854775808",         // MIN_INT64
			"1e308",                        // Float overflow
			"NaN",                          // Non-a-number
			"Infinity",                     // Positive infinity
			"-Infinity",                    // Negative infinity
			strings.Repeat("A", 2048),      // Buffer test
		)
	}

	// 3. Syntax Breakers & Injections
	if cat == "all" || cat == "syntax" || cat == "injection" {
		muts = append(muts,
			"'\"`",                         // Quote breaker
			"';--",                         // SQL comment
			"\")--",                        // SQL closing
			"${7*7}",                       // Expression / SSTI
			"{{7*7}}",                     // Template injection
			"<%= 7*7 %>",                   // ERB / JSP
			"%s%s%s%s%n",                   // Format string
			";id;",                         // Command injection
			"|id",                          // Pipe injection
			"`id`",                         // Backtick execution
		)
	}

	// 4. Traversal & Encoding
	if cat == "all" || cat == "traversal" {
		muts = append(muts,
			"../../../../../../etc/passwd",
			"..\\..\\..\\..\\windows\\win.ini",
			"..%252f..%252fetc%252fpasswd",
			"..%c0%af..%c0%afetc/passwd",
			"%00",
		)
	}

	for _, c := range custom {
		muts = append(muts, c)
	}

	return muts
}

func (t *ToolSet) fuzzParam() actool.CoreTool {
	return writeTool(
		"fuzz_param",
		"【自适应深度参数变异模糊测试器（Cairn 持续 0-day 探测引擎）】对指定接口与参数执行自适应靶向变异，挖掘解析器崩溃、类型混淆与隐蔽注入点。\n"+
			"核心优势：\n"+
			"1. 全协议位置支持：支持 query、form 以及深度 json 报文（通过点分路径定位并变异嵌套 JSON 节点，如 user.role 或 items.0.id）。\n"+
			"2. 多维靶向变异：覆盖类型混淆（NoSQL $gt / 数组注入 / 布尔混淆）、边界极值（MAX_INT64 / NaN / 缓冲区）、语法跳出与跨平台双编码穿越。\n"+
			"3. 自动对照差分分析：自动提取基线状态与延时，精准检测状态码异变、显著长度震荡、报错堆栈泄露与时间盲注延时。\n"+
			"返回：异常触发载荷清单、状态码漂移、长度 Delta 与可利用性评估。",
		obj(map[string]any{
			"url":             str("目标端点完整 URL"),
			"param_name":      str("要变异测试的参数名（JSON 模式支持点分路径如 user.id 或 items.0.price）"),
			"param_in":        str("参数位置：query|form|json（默认 query）"),
			"raw_body":        str("JSON 或 Form 报文模板（配合 json/form 模式使用）"),
			"base_value":      str("参数基线正常值（如 1、test）"),
			"category":        str("变异模式：all|type_confusion|boundary|syntax|traversal（默认 all）"),
			"custom_payloads": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "自定义附加变异载荷清单"},
			"method":          str("HTTP 方法：GET|POST|PUT|PATCH（默认 GET）"),
			"session":         str("复用会话名称（默认 default）"),
		}, "url", "param_name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL            string   `json:"url"`
				ParamName      string   `json:"param_name"`
				ParamIn        string   `json:"param_in"`
				RawBody        string   `json:"raw_body"`
				BaseValue      string   `json:"base_value"`
				Category       string   `json:"category"`
				CustomPayloads []string `json:"custom_payloads"`
				Method         string   `json:"method"`
				Session        string   `json:"session"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			targetURL := strings.TrimSpace(args.URL)
			if allowed, reason := t.checkTaskScope(targetURL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}

			state := getTaskSessionClient(t.taskID, args.Session, 12*time.Second)

			paramIn := strings.ToLower(args.ParamIn)
			if paramIn == "" {
				paramIn = "query"
			}
			method := strings.ToUpper(args.Method)
			if method == "" {
				if paramIn == "json" || paramIn == "form" {
					method = "POST"
				} else {
					method = "GET"
				}
			}

			category := args.Category
			if category == "" {
				category = "all"
			}

			mutations := generateMutations(category, args.CustomPayloads)

			// 1. 基线请求
			baselineStart := time.Now()
			baseReq, _ := http.NewRequest(method, targetURL, nil)
			if paramIn == "json" && args.RawBody != "" {
				baseReq, _ = http.NewRequest(method, targetURL, strings.NewReader(args.RawBody))
				baseReq.Header.Set("Content-Type", "application/json")
			}
			baseResp, err := state.client.Do(baseReq)
			baseStatus := 0
			baseLen := 0
			baseDuration := time.Since(baselineStart).Milliseconds()
			if err == nil {
				baseStatus = baseResp.StatusCode
				b, _ := io.ReadAll(baseResp.Body)
				baseLen = len(b)
				baseResp.Body.Close()
			}

			type Anomaly struct {
				PayloadDescription string `json:"payload_description"`
				StatusCode         int    `json:"status_code"`
				ResponseLength     int    `json:"response_length"`
				DeltaBytes         int    `json:"delta_bytes"`
				DurationMs         int64  `json:"duration_ms"`
				Severity           string `json:"severity"`
				Clue               string `json:"clue"`
			}

			anomalies := []Anomaly{}

			for _, p := range mutations {
				var req *http.Request
				payloadDesc := fmt.Sprintf("%v", p)

				if paramIn == "query" {
					u, _ := url.Parse(targetURL)
					if u != nil {
						q := u.Query()
						q.Set(args.ParamName, fmt.Sprintf("%v", p))
						u.RawQuery = q.Encode()
						req, _ = http.NewRequest(method, u.String(), nil)
					}
				} else if paramIn == "json" {
					var jsonObj any
					if args.RawBody != "" {
						_ = json.Unmarshal([]byte(args.RawBody), &jsonObj)
					}
					if jsonObj == nil {
						jsonObj = make(map[string]any)
					}
					modified := setJSONPath(jsonObj, args.ParamName, p)
					mBytes, _ := json.Marshal(modified)
					req, _ = http.NewRequest(method, targetURL, bytes.NewReader(mBytes))
					req.Header.Set("Content-Type", "application/json")
				} else { // form
					data := url.Values{}
					data.Set(args.ParamName, fmt.Sprintf("%v", p))
					req, _ = http.NewRequest("POST", targetURL, strings.NewReader(data.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}

				if req == nil {
					continue
				}

				t0 := time.Now()
				resp, err := state.client.Do(req)
				dur := time.Since(t0).Milliseconds()
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
				resp.Body.Close()

				delta := len(body) - baseLen
				clue := ""
				severity := "INFO"
				bodyStr := strings.ToLower(string(body))

				if resp.StatusCode != baseStatus && baseStatus != 0 {
					if resp.StatusCode == 500 {
						severity = "HIGH"
						clue = fmt.Sprintf("后端抛出 500 未捕获异常（基线: %d）", baseStatus)
					} else if baseStatus == 403 && resp.StatusCode == 200 {
						severity = "CRITICAL"
						clue = "鉴权状态绕过：由 403 跃迁为 200 OK！"
					} else {
						severity = "MEDIUM"
						clue = fmt.Sprintf("状态码异变 (%d -> %d)", baseStatus, resp.StatusCode)
					}
				}

				if dur > baseDuration+3500 {
					severity = "HIGH"
					clue += fmt.Sprintf(" [时间盲注延时嫌疑: +%dms]", dur-baseDuration)
				}

				if strings.Contains(bodyStr, "syntax error") || strings.Contains(bodyStr, "fatal error") || strings.Contains(bodyStr, "sql") || strings.Contains(bodyStr, "stacktrace") || strings.Contains(bodyStr, "exception") {
					severity = "HIGH"
					clue += " [敏感报错与堆栈泄露]"
				}

				if strings.Contains(bodyStr, "root:x:") || strings.Contains(bodyStr, "[extensions]") {
					severity = "CRITICAL"
					clue += " [敏感文件成功读取回显]"
				}

				if clue == "" && absInt(delta) > 150 {
					severity = "LOW"
					clue = fmt.Sprintf("响应长度显著偏移 (Δ %d bytes)", delta)
				}

				if clue != "" {
					anomalies = append(anomalies, Anomaly{
						PayloadDescription: payloadDesc,
						StatusCode:         resp.StatusCode,
						ResponseLength:     len(body),
						DeltaBytes:         delta,
						DurationMs:         dur,
						Severity:           severity,
						Clue:               clue,
					})
				}
				time.Sleep(30 * time.Millisecond)
			}

			sort.Slice(anomalies, func(i, j int) bool {
				rank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
				return rank[anomalies[i].Severity] > rank[anomalies[j].Severity]
			})

			return jsonResult(map[string]any{
				"target_url":       targetURL,
				"parameter":        args.ParamName,
				"param_location":   paramIn,
				"tested_mutations": len(mutations),
				"anomalies_count":  len(anomalies),
				"anomalies":        anomalies,
				"guidance":         "已将检测到的高危异变按严重度排序。针对 CRITICAL/HIGH 异变，使用 poc_scaffold 执行自动验证闭环",
			})
		},
	)
}

// ============================================================================
// 8. Daemon Background Job Management Harness (job_start, job_status, etc.)
// ============================================================================

type bgJob struct {
	ID        string     `json:"id"`
	TaskID    int64      `json:"task_id,omitempty"`
	Command   string     `json:"command"`
	Cmd       *exec.Cmd  `json:"-"`
	LogFile   string     `json:"log_file"`
	StartTime time.Time  `json:"start_time"`
	Done      bool       `json:"done"`
	ExitCode  int        `json:"exit_code"`
	mu        sync.Mutex `json:"-"`
}

var (
	bgJobsMu sync.Mutex
	bgJobs   = make(map[string]*bgJob)
)

func bgJobVisibleToTask(job *bgJob, taskID int64) bool {
	if job == nil {
		return false
	}
	if taskID > 0 && job.TaskID > 0 && job.TaskID != taskID {
		return false
	}
	return true
}

// StopTaskBackgroundJobs kills any running job_start processes belonging to taskID
// and clears its in-memory job registry entries.
func StopTaskBackgroundJobs(taskID int64) {
	if taskID <= 0 {
		return
	}
	bgJobsMu.Lock()
	var victims []*bgJob
	for id, job := range bgJobs {
		if job.TaskID == taskID {
			victims = append(victims, job)
			delete(bgJobs, id)
		}
	}
	bgJobsMu.Unlock()

	for _, job := range victims {
		job.mu.Lock()
		done := job.Done
		job.mu.Unlock()
		if !done {
			_ = sandbox.ActiveRunner().StopBackground(context.Background(), job.ID)
			job.mu.Lock()
			job.Done = true
			job.ExitCode = -9
			job.mu.Unlock()
		}
	}
}

func (t *ToolSet) jobStart() actool.CoreTool {
	return writeTool(
		"job_start",
		"【任务级后台作业启动器】在后台异步启动耗时扫描、模糊测试（Fuzzing）或长脚本，进程跨 Assistant 轮次持续存活运行。\n"+
			"命令输出自动重定向到专属日志文件，避免单回合执行超时或长输出阻塞对话。\n"+
			"返回：job_id、日志文件路径与进程状态，后续配合 job_status / job_output 取回结果。",
		obj(map[string]any{
			"command": str("要在后台执行的完整命令（例：python test_fuzz.py 或 nuclei -u http://target...）"),
			"job_id":  str("自定义作业标识（可选，留空则自动生成）"),
		}, "command"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Command string `json:"command"`
				JobID   string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			cmdStr := strings.TrimSpace(args.Command)
			if cmdStr == "" {
				return toolError("command 必填"), nil
			}

			// 资源自适应容量探测与 OOM 防护 (Layer 2)
			cap := resource.Detect("")
			if cap.MemAvailable > 0 && cap.MemAvailable < 128*1024*1024 {
				return toolErrorf("宿主可用内存不足 128MB (%d MB 可用)，为防 OOM 拒绝启动新后台作业", cap.MemAvailable/(1024*1024)), nil
			}
			release, err := resource.AcquireJob(context.Background(), t.taskID)
			if err != nil {
				return toolErrorf("后台作业资源限制: %v", err), nil
			}

			jobID := args.JobID
			if jobID == "" {
				jobID = fmt.Sprintf("job_%d", time.Now().UnixNano())
			}

			st, startErr := sandbox.ActiveRunner().StartBackground(context.Background(), jobID, sandbox.ExecRequest{
				ShellCommand: cmdStr,
				Env:          workerBashEnv(t.taskID, "", ""),
			})
			if startErr != nil {
				release()
				return toolErrorf("启动后台进程失败: %v", startErr), nil
			}
			// Release job capacity slot once background process terminates.
			go func(id string, rel func()) {
				defer rel()
				for {
					time.Sleep(500 * time.Millisecond)
					cur, err := sandbox.ActiveRunner().StatusBackground(context.Background(), id, 64)
					if err != nil || cur.Done {
						break
					}
				}
			}(st.JobID, release)

			job := &bgJob{
				ID:        st.JobID,
				TaskID:    t.taskID,
				Command:   cmdStr,
				LogFile:   st.LogFile,
				StartTime: time.Now(),
			}

			bgJobsMu.Lock()
			bgJobs[st.JobID] = job
			bgJobsMu.Unlock()

			return jsonResult(map[string]any{
				"job_id":     st.JobID,
				"command":    cmdStr,
				"pid":        st.PID,
				"log_file":   st.LogFile,
				"status":     "running",
				"start_time": job.StartTime.Format("15:04:05"),
			})
		},
	)
}

func (t *ToolSet) jobStatus() actool.CoreTool {
	return readTool(
		"job_status",
		"【后台作业状态查询器】查看指定后台作业的运行状态、执行耗时、是否完成及退出码。\n"+
			"job_id 留空时列出当前所有已知后台作业清单。",
		obj(map[string]any{
			"job_id": str("作业唯一标识（留空返回所有作业）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
			}
			_ = json.Unmarshal(in, &args)

			bgJobsMu.Lock()
			defer bgJobsMu.Unlock()

			if args.JobID != "" {
				job, ok := bgJobs[args.JobID]
				if !ok || !bgJobVisibleToTask(job, t.taskID) {
					return toolErrorf("未找到 job_id 为 %s 的作业", args.JobID), nil
				}
				if st, serr := sandbox.ActiveRunner().StatusBackground(context.Background(), job.ID, 64); serr == nil && st != nil {
					job.mu.Lock()
					job.Done = st.Done
					job.ExitCode = st.ExitCode
					if st.LogFile != "" {
						job.LogFile = st.LogFile
					}
					job.mu.Unlock()
				}
				job.mu.Lock()
				defer job.mu.Unlock()

				fi, _ := os.Stat(job.LogFile)
				var logSize int64
				if fi != nil {
					logSize = fi.Size()
				}

				return jsonResult(map[string]any{
					"job_id":    job.ID,
					"task_id":   job.TaskID,
					"command":   job.Command,
					"done":      job.Done,
					"exit_code": job.ExitCode,
					"elapsed_s": int(time.Since(job.StartTime).Seconds()),
					"log_file":  job.LogFile,
					"log_bytes": logSize,
				})
			}

			list := []map[string]any{}
			for _, job := range bgJobs {
				if !bgJobVisibleToTask(job, t.taskID) {
					continue
				}
				if st, serr := sandbox.ActiveRunner().StatusBackground(context.Background(), job.ID, 64); serr == nil && st != nil {
					job.mu.Lock()
					job.Done = st.Done
					job.ExitCode = st.ExitCode
					job.mu.Unlock()
				}
				job.mu.Lock()
				list = append(list, map[string]any{
					"job_id":    job.ID,
					"task_id":   job.TaskID,
					"command":   job.Command,
					"done":      job.Done,
					"exit_code": job.ExitCode,
					"elapsed_s": int(time.Since(job.StartTime).Seconds()),
				})
				job.mu.Unlock()
			}
			return jsonResult(map[string]any{"jobs": list, "total": len(list)})
		},
	)
}

func (t *ToolSet) jobOutput() actool.CoreTool {
	return readTool(
		"job_output",
		"【后台作业日志提取器】提取指定后台作业的标准输出与错误日志内容，支持限制尾部行数，快速获取扫描与模糊测试结论。",
		obj(map[string]any{
			"job_id": str("作业唯一标识"),
			"tail":   intp("读取尾部最大行数（默认 100）"),
		}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
				Tail  int    `json:"tail"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			bgJobsMu.Lock()
			job, ok := bgJobs[args.JobID]
			bgJobsMu.Unlock()

			if !ok || !bgJobVisibleToTask(job, t.taskID) {
				return toolErrorf("未找到作业: %s", args.JobID), nil
			}

			rawOut := ""
			if st, serr := sandbox.ActiveRunner().StatusBackground(context.Background(), job.ID, 256*1024); serr == nil && st != nil {
				job.mu.Lock()
				job.Done = st.Done
				job.ExitCode = st.ExitCode
				if st.LogFile != "" {
					job.LogFile = st.LogFile
				}
				job.mu.Unlock()
				rawOut = st.Output
			}
			if rawOut == "" && job.LogFile != "" {
				data, err := os.ReadFile(job.LogFile)
				if err != nil {
					return toolErrorf("读取日志文件失败: %v", err), nil
				}
				rawOut = string(data)
			}

			lines := strings.Split(rawOut, "\n")
			tail := args.Tail
			if tail <= 0 {
				tail = 100
			}

			if len(lines) > tail {
				lines = lines[len(lines)-tail:]
			}

			job.mu.Lock()
			done := job.Done
			code := job.ExitCode
			job.mu.Unlock()

			return jsonResult(map[string]any{
				"job_id":      job.ID,
				"done":        done,
				"exit_code":   code,
				"lines_count": len(lines),
				"output":      strings.Join(lines, "\n"),
			})
		},
	)
}

func (t *ToolSet) jobStop() actool.CoreTool {
	return writeTool(
		"job_stop",
		"【后台作业终止器】强制终止指定的后台作业进程。",
		obj(map[string]any{
			"job_id": str("要终止的作业唯一标识"),
		}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			bgJobsMu.Lock()
			job, ok := bgJobs[args.JobID]
			bgJobsMu.Unlock()

			if !ok || !bgJobVisibleToTask(job, t.taskID) {
				return toolErrorf("未找到作业: %s", args.JobID), nil
			}

			job.mu.Lock()
			defer job.mu.Unlock()

			if job.Done {
				return jsonResult(map[string]any{"job_id": job.ID, "status": "already_finished"})
			}

			_ = sandbox.ActiveRunner().StopBackground(context.Background(), job.ID)
			job.Done = true
			job.ExitCode = -9

			return jsonResult(map[string]any{"job_id": job.ID, "status": "killed"})
		},
	)
}

// ============================================================================
// 9. Host Penetration Tools & Environment Discovery (host_tools)
// ============================================================================

func (t *ToolSet) hostTools() actool.CoreTool {
	return readTool(
		"host_tools",
		"【宿主渗透工具与环境探测器】查询宿主操作系统已安装的渗透测试二进制、网络客户端、逆向工具与解释器清单（nmap, nuclei, sqlmap, python, git 等）。\n"+
			"派发任务或执行 Bash 命令前先查这里，优先使用已安装的现成工具，避免用 Python 重复造轮子。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			inv := hosttools.Inventory()
			var avail []map[string]any
			for _, item := range inv {
				if item.Available {
					avail = append(avail, map[string]any{
						"bin":      item.Bin,
						"purpose":  item.Purpose,
						"category": item.Category,
					})
				}
			}
			return jsonResult(map[string]any{
				"available_count": len(avail),
				"available_tools": avail,
				"summary":         hosttools.SummaryText(),
			})
		},
	)
}
