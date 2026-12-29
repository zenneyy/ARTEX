package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件实现自定义工具执行器(docs/自定义工具设计.md)。system=false 的 tools 行按
// kind 分派:command(渲染命令→复用 Bash 底层 run)、script(仅 Python;写临时文件、
// stdin=参数 JSON + env TOOL_*、用配置的解释器)、http(原生请求+可设代理)。这些工具
// 像流量/编排工具一样 seed 不需要(它们本就在 tools 表),经 hostTools 注入、按绑定过滤。

// ---------- 自定义工具 CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

var reToolKey = reAgentKey // 同 agent key 规则:小写字母开头 + 小写字母/数字/下划线

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, "key 需小写字母开头，仅含小写字母/数字/下划线")
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if err := validateCustomToolSpec(r.Context(), req.Kind, req.Exec, s.activeControlPorts()...); err != nil {
		guard.RecordSecurityEvent("custom_tool", "high", fmt.Sprintf("rejected create custom tool key=%q err=%v", req.Key, err))
		writeErr(w, 400, err.Error())
		return
	}
	if !isValidOptionalSchema(req.Schema) {
		writeErr(w, 400, "schema 必须是合法 JSON 对象")
		return
	}
	if exist, _ := pg.GetTool(req.Key); exist != nil {
		writeErr(w, 409, "该 key 已存在(内置或自定义工具)")
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	InvalidateToolSnapshot()
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, "只能编辑自定义工具")
		return
	}
	var req customToolReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind 需为 command / script / http / shell")
		return
	}
	if err := validateCustomToolSpec(r.Context(), req.Kind, req.Exec, s.activeControlPorts()...); err != nil {
		guard.RecordSecurityEvent("custom_tool", "high", fmt.Sprintf("rejected update custom tool key=%q err=%v", key, err))
		writeErr(w, 400, err.Error())
		return
	}
	if !isValidOptionalSchema(req.Schema) {
		writeErr(w, 400, "schema 必须是合法 JSON 对象")
		return
	}
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	InvalidateToolSnapshot()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	InvalidateToolSnapshot()
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor: run the given (possibly unsaved)
// exec spec with sample params, without persisting the tool. Same executor path as a
// real tool call — it runs arbitrary command/script/http on the server, which the
// custom-tool feature already allows, so no new capability is granted.
type testToolReq struct {
	Kind   string          `json:"kind"` // command | script | http
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool executes an exec spec once and returns its raw output + error
// flag, so the editor can debug a tool before saving it. Per-kind timeouts still
// apply from the exec spec (with defaults); the outer ceiling is a hard backstop.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	if err := validateCustomToolSpec(r.Context(), req.Kind, req.Exec, s.activeControlPorts()...); err != nil {
		guard.RecordSecurityEvent("custom_tool", "high", fmt.Sprintf("rejected test custom tool kind=%q err=%v", req.Kind, err))
		writeErr(w, 400, err.Error())
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if s.m != nil && s.m.dir != "" {
		pp := guard.DefaultTaskPathPolicy(s.m.dir, "", s.skillDir, config.SecretDir(), config.Path())
		ctx = guard.WithPathPolicy(ctx, pp)
	}
	g := s.chatGuard()
	rawParams, _ := json.Marshal(params)
	if reason, blocked := g.EvaluatePreTool(ctx, "custom_tool_"+req.Kind, rawParams); blocked {
		writeJSON(w, 200, map[string]any{"output": "Guard 拦截: " + reason, "is_error": true})
		return
	}
	if req.Kind == "command" {
		var spec commandExec
		if err := json.Unmarshal(req.Exec, &spec); err != nil {
			writeErr(w, 400, "command exec 配置 JSON 无效: "+err.Error())
			return
		}
		rendered := renderCommandTemplate(spec.Command, params, !sandbox.ActiveRunner().IsRemote() && runtime.GOOS == "windows")
		bashJSON, _ := json.Marshal(map[string]any{"command": rendered})
		if reason, blocked := g.EvaluatePreTool(ctx, "Bash", bashJSON); blocked {
			writeJSON(w, 200, map[string]any{"output": "Guard 拦截: " + reason, "is_error": true})
			return
		}
	}
	tc := &actool.ToolContext{WorkingDir: s.m.dir} // run in the project dir, like a real call
	var res actool.Result
	switch req.Kind {
	case "command":
		res, _ = s.runCommandTool(ctx, req.Exec, params, tc)
	case "script":
		res, _ = s.runScriptTool(ctx, "test", req.Exec, params, tc)
	case "http":
		res, _ = s.runHTTPTool(ctx, req.Exec, params, tc)
	case "shell":
		writeErr(w, 400, "shell 类型工具是 bash 环境声明，无可执行内容")
		return
	default:
		writeErr(w, 400, "未知工具类型: "+req.Kind)
		return
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

// ---------- Python 解释器(检测 + 入库 + 覆盖) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		log.Printf("[custom-tool] 自动检测到 python 解释器: %s", p)
	}
}

// ---------- exec 规格 ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- 通用工具构造 ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (薄壳工具), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchemaForKind(t.Kind, t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(strings.TrimSpace(string(in))) > 0 {
			if err := json.Unmarshal(in, &params); err != nil {
				return actool.Errorf(fmt.Sprintf("参数 JSON 解析失败: %v", err)), nil
			}
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			return s.runHTTPTool(ctx, execRaw, params, tc)
		default:
			return actool.Errorf("未知自定义工具类型: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// isValidOptionalSchema accepts empty schemas (for no-arg tools) or valid JSON objects.
func isValidOptionalSchema(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return true
	}
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}

// ensureSchemaForKind returns the schema for a custom tool: http tools with an
// empty schema normalize to {"type":"object","properties":{}} (no-arg calls),
// while command/script/shell default to a thin {args:string}.
func ensureSchemaForKind(kind string, raw json.RawMessage) map[string]any {
	if kind == "http" {
		var m map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		if len(m) == 0 {
			m = map[string]any{"type": "object"}
		}
		if _, ok := m["type"]; !ok {
			m["type"] = "object"
		}
		if _, ok := m["properties"].(map[string]any); !ok {
			m["properties"] = map[string]any{}
		}
		return m
	}
	return ensureSchema(raw)
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "命令/参数(自由文本)"},
		},
	}
}

// ---------- command:渲染命令 → 复用 Bash 底层 run ----------

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	if err := json.Unmarshal(execRaw, &spec); err != nil {
		return actool.Errorf(fmt.Sprintf("command exec 解析失败: %v", err)), nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command 为空"), nil
	}
	cmd := renderCommandTemplate(spec.Command, params, !sandbox.ActiveRunner().IsRemote() && runtime.GOOS == "windows")
	// 复用 Bash 也在用的底层 run(经 Bash CoreTool.Call):自动继承安全 floor/超时/
	// 代理 env/输出溢出。工具与 Bash 平级、共用底层,不经过 Bash 这个工具让模型调。
	bashIn, _ := json.Marshal(map[string]any{"command": cmd})
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	return agent.NewHardenedBashTool().Call(ctx, bashIn, tc)
}

// ---------- script(仅 Python):临时文件 + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	if err := json.Unmarshal(execRaw, &spec); err != nil {
		return actool.Errorf(fmt.Sprintf("script exec 解析失败: %v", err)), nil
	}
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code 为空"), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("未配置且未检测到 python 解释器(在系统配置里设置)"), nil
	}
	workDir := ""
	if s.m != nil {
		workDir = s.m.dir
	}
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = append(sessionEnv, tc.Env...)
	}
	if s.m != nil {
		hasEnv := func(name string) bool {
			prefix := name + "="
			for _, e := range sessionEnv {
				if strings.HasPrefix(e, prefix) {
					return true
				}
			}
			return false
		}
		if proxyAddr := strings.TrimSpace(s.m.AuthenticatedProxyAddr()); proxyAddr != "" {
			if !strings.Contains(proxyAddr, "://") {
				proxyAddr = "http://" + proxyAddr
			}
			for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"} {
				if !hasEnv(k) {
					sessionEnv = append(sessionEnv, k+"="+proxyAddr)
				}
			}
		}
		if ca := strings.TrimSpace(s.m.ProxyCACert()); ca != "" {
			for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"} {
				if !hasEnv(k) {
					sessionEnv = append(sessionEnv, k+"="+ca)
				}
			}
		}
	}
	body, err := execPython(ctx, interp, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000))
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

var reEnvVarName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func hasCRLFOrNul(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func validateProxyURL(ctx context.Context, rawProxy string, controlPorts ...int) error {
	p := strings.TrimSpace(rawProxy)
	if p == "" {
		return nil
	}
	if hasCRLFOrNul(p) {
		return fmt.Errorf("proxy 含有非法换行或空字节")
	}
	pu, err := url.Parse(p)
	if err != nil || pu.Hostname() == "" {
		return fmt.Errorf("无效的 proxy URL")
	}
	port := 8080
	switch strings.ToLower(pu.Scheme) {
	case "http":
		port = 80
	case "https":
		port = 443
	case "socks5":
		port = 1080
	default:
		return fmt.Errorf("proxy 仅支持 http/https/socks5 协议")
	}
	if pu.Port() != "" {
		parsedPort, perr := strconv.Atoi(pu.Port())
		if perr != nil || parsedPort <= 0 || parsedPort > 65535 {
			return fmt.Errorf("无效的 proxy 端口")
		}
		port = parsedPort
	}
	return sandbox.CheckHostPortSSRF(ctx, pu.Host, port, false, controlPorts...)
}

func validateCustomToolSpec(ctx context.Context, kind string, execRaw json.RawMessage, controlPorts ...int) error {
	switch kind {
	case "shell":
		return nil
	case "command":
		var spec commandExec
		if err := json.Unmarshal(execRaw, &spec); err != nil {
			return fmt.Errorf("无效的 command exec 规格: %w", err)
		}
		if strings.TrimSpace(spec.Command) == "" {
			return fmt.Errorf("command 不能为空")
		}
		if strings.ContainsRune(spec.Command, 0) {
			return fmt.Errorf("command 含有非法空字节")
		}
		return nil
	case "script":
		var spec scriptExec
		if err := json.Unmarshal(execRaw, &spec); err != nil {
			return fmt.Errorf("无效的 script exec 规格: %w", err)
		}
		if strings.TrimSpace(spec.Code) == "" {
			return fmt.Errorf("script code 不能为空")
		}
		return nil
	case "http":
		var spec httpExec
		if err := json.Unmarshal(execRaw, &spec); err != nil {
			return fmt.Errorf("无效的 http exec 规格: %w", err)
		}
		if strings.TrimSpace(spec.URL) == "" {
			return fmt.Errorf("http url 不能为空")
		}
		if hasCRLFOrNul(spec.URL) || hasCRLFOrNul(spec.Method) {
			return fmt.Errorf("http url/method 含有非法换行或空字节")
		}
		for k, v := range spec.Headers {
			if hasCRLFOrNul(k) || hasCRLFOrNul(v) {
				return fmt.Errorf("http header %q 含有非法换行或空字节", k)
			}
		}
		if candidateURL, ok := staticURLForPrecheck(spec.URL); ok {
			if err := sandbox.ValidateExternalURLWithOptions(ctx, candidateURL, sandbox.SSRFOptions{
				BlockPrivate:                 false,
				RespectInternalTargetsConfig: true,
				BlockedPorts:                 controlPorts,
			}); err != nil {
				return fmt.Errorf("http url 安全校验失败: %w", err)
			}
		}
		if p := strings.TrimSpace(spec.Proxy); p != "" {
			if candidateProxy, ok := staticURLForPrecheck(p); ok {
				if err := validateProxyURL(ctx, candidateProxy, controlPorts...); err != nil {
					return fmt.Errorf("http proxy 安全校验失败: %w", err)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("kind 需为 command / script / http / shell")
	}
}

var reURLTemplatePlaceholder = regexp.MustCompile(`\{[^}]*\}`)

// staticURLForPrecheck returns a sanitized URL for save-time SSRF validation when
// the scheme + authority (host/port) are static (contain no {placeholder} tokens).
// URLs whose scheme or host itself is templated return ("", false) and are checked
// at invocation time in runHTTPTool after placeholder expansion.
func staticURLForPrecheck(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	schemeEnd := strings.Index(trimmed, "://")
	if schemeEnd <= 0 || strings.ContainsAny(trimmed[:schemeEnd], "{}") {
		return "", false
	}
	rest := trimmed[schemeEnd+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	authority := rest
	if authEnd >= 0 {
		authority = rest[:authEnd]
	}
	if strings.ContainsAny(authority, "{}") {
		return "", false
	}
	return reURLTemplatePlaceholder.ReplaceAllString(trimmed, "placeholder"), true
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr (with a timeout/exit note). Standalone + testable.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	toolsDir, err := sandbox.ResolveConfinedPath(workDir, ".tools", false)
	if err != nil {
		return "", fmt.Errorf("invalid workDir for custom tool: %w", err)
	}
	if err := os.MkdirAll(toolsDir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, filepath.Base(key)+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var envVars []string
	envVars = append(envVars, sessionEnv...)
	for k, v := range params { // 标量参数镜像成 TOOL_<NAME>
		envName := "TOOL_" + strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
		if !reEnvVarName.MatchString(envName) {
			continue
		}
		if sv, ok := scalarStr(v); ok && !strings.ContainsRune(sv, 0) {
			envVars = append(envVars, envName+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	res, err := sandbox.ActiveRunner().Exec(runCtx, sandbox.ExecRequest{
		Program:    interp,
		Args:       []string{tmp},
		WorkingDir: workDir,
		Env:        envVars,
		Stdin:      pj,
		Timeout:    timeout,
	})
	if err != nil {
		return "", err
	}
	body := res.Output
	if res.TimedOut || runCtx.Err() == context.DeadlineExceeded {
		body += "\n... [超时终止] ..."
	} else if res.Error != "" {
		body += "\n[exit: " + res.Error + "]"
	} else if res.ExitCode != 0 {
		body += fmt.Sprintf("\n[exit: exit status %d]", res.ExitCode)
	}
	return body, nil
}

// ---------- http:原生请求 + 代理 ----------

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	if err := json.Unmarshal(execRaw, &spec); err != nil {
		return actool.Errorf(fmt.Sprintf("http exec 解析失败: %v", err)), nil
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := strings.TrimSpace(renderTemplate(spec.URL, params, identity))
	if rawURL == "" {
		return actool.Errorf("http url 为空"), nil
	}
	if hasCRLFOrNul(rawURL) || hasCRLFOrNul(method) {
		return actool.Errorf("http url 或 method 包含非法控制字符"), nil
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	controlPorts := s.activeControlPorts()
	ssrfOpts := sandbox.SSRFOptions{
		BlockPrivate:                 false,
		RespectInternalTargetsConfig: true,
		BlockedPorts:                 controlPorts,
	}
	if err := sandbox.ValidateExternalURLWithOptions(runCtx, rawURL, ssrfOpts); err != nil {
		guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked custom http tool target url=%q err=%v", rawURL, err))
		return actool.Errorf(fmt.Sprintf("http url 被安全策略拦截: %v", err)), nil
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		val := renderTemplate(v, params, identity)
		if hasCRLFOrNul(k) || hasCRLFOrNul(val) {
			return actool.Errorf(fmt.Sprintf("http header %q 包含非法换行或空字节", k)), nil
		}
		req.Header.Set(k, val)
	}
	tr, trCleanup, perr := s.httpProxyTransport(runCtx, spec, controlPorts...)
	if perr != nil {
		return actool.Errorf(fmt.Sprintf("proxy 配置错误: %v", perr)), nil
	}
	if trCleanup != nil {
		defer trCleanup()
	}
	client := &http.Client{
		Timeout:   timeoutOr(spec.TimeoutMs, 30000),
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return sandbox.ValidateExternalURLWithOptions(r.Context(), r.URL.String(), ssrfOpts)
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return actool.Errorf("请求失败: " + err.Error()), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// httpProxyTransport builds a Transport for the http tool's proxy config with
// SSRF-protected dialing. use_recording_proxy routes through the recording proxy + trusts its CA.
func (s *Server) httpProxyTransport(ctx context.Context, spec httpExec, controlPorts ...int) (*http.Transport, func(), error) {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if spec.UseRecordingProxy && s.m != nil {
		if addr := s.m.AuthenticatedProxyAddr(); addr != "" {
			if strings.Contains(addr, "://") {
				proxyStr = addr
			} else {
				proxyStr = "http://" + addr
			}
			caFile = s.m.ProxyCACert()
		}
	}
	if proxyStr == "" {
		return getSharedDirectProxyTransport(), nil, nil
	}
	if !spec.UseRecordingProxy {
		if err := validateProxyURL(ctx, proxyStr, controlPorts...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked custom http tool proxy=%q err=%v", proxyStr, err))
			return nil, nil, err
		}
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		return nil, nil, err
	}
	tr := &http.Transport{
		DialContext: sandbox.SSRFProtectedDialContextWithOptions(sandbox.SSRFOptions{
			BlockPrivate:                 false,
			RespectInternalTargetsConfig: true,
			BlockedPorts:                 controlPorts,
		}),
		Proxy: http.ProxyURL(pu),
	}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr, tr.CloseIdleConnections, nil
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for safe POSIX shell interpolation and strips NUL bytes.
func shellQuote(s string) string {
	clean := strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

func quoteForContext(val string, inSingle, inDouble, windows bool) string {
	clean := strings.ReplaceAll(val, "\x00", "")
	if windows {
		// Strip CR/LF and cmd.exe metacharacters (", %, !) so quote breakout or
		// environment variable expansion cannot succeed under cmd /c.
		san := strings.NewReplacer("\r", "", "\n", "", `"`, "", "%", "", "!", "").Replace(clean)
		if inSingle {
			return strings.ReplaceAll(san, "'", "''")
		}
		if inDouble {
			return san
		}
		return `"` + san + `"`
	}
	if inSingle {
		return strings.ReplaceAll(clean, "'", `'\''`)
	}
	if inDouble {
		repl := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`")
		return repl.Replace(clean)
	}
	return shellQuote(clean)
}

// renderCommandTemplate substitutes {param} safely while honoring surrounding single or double
// quotes in the command template and target shell quoting semantics.
func renderCommandTemplate(tmpl string, params map[string]any, windows bool) string {
	if len(params) == 0 {
		return tmpl
	}
	var out strings.Builder
	out.Grow(len(tmpl) + 32)
	inSingle := false
	inDouble := false
	for i := 0; i < len(tmpl); {
		ch := tmpl[i]
		if ch == '\\' && !inSingle && i+1 < len(tmpl) {
			out.WriteByte(ch)
			out.WriteByte(tmpl[i+1])
			i += 2
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '{' {
			if closeIdx := strings.IndexByte(tmpl[i+1:], '}'); closeIdx > 0 {
				key := tmpl[i+1 : i+1+closeIdx]
				if val, exists := params[key]; exists {
					out.WriteString(quoteForContext(valToStr(val), inSingle, inDouble, windows))
					i += closeIdx + 2
					continue
				}
			}
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

// renderTemplate replaces {name} placeholders with each param's rendered value.
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	out := tmpl
	for k, v := range params {
		out = strings.ReplaceAll(out, "{"+k+"}", quote(valToStr(v)))
	}
	return out
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
