package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ToolCapabilities declares routing, surface, and risk metadata for a tool.
type ToolCapabilities struct {
	Category         string   `json:"category,omitempty"`
	Surfaces         []string `json:"surfaces,omitempty"`
	ReadOnly         bool     `json:"read_only,omitempty"`
	Mutating         bool     `json:"mutating,omitempty"`
	Destructive      bool     `json:"destructive,omitempty"`
	RequiresApproval bool     `json:"requires_approval,omitempty"`
	SupportsStealth  bool     `json:"supports_stealth,omitempty"`
	PinEssential     bool     `json:"pin_essential,omitempty"`
	LocalExec        bool     `json:"local_exec,omitempty"`
	MutatingHostExec bool     `json:"mutating_host_exec,omitempty"`
}

// ToolSpec wraps actool.Spec with declarative ToolCapabilities while preserving
// backward compatibility with existing actool.Spec literals in tools_*.go.
type ToolSpec struct {
	actool.Spec
	Capabilities ToolCapabilities
}

// ToolCapabilityProvider exposes declarative ToolCapabilities from a CoreTool.
type ToolCapabilityProvider interface {
	Capabilities() ToolCapabilities
}

type capableTool struct {
	actool.CoreTool
	caps ToolCapabilities
}

func (c *capableTool) Capabilities() ToolCapabilities { return c.caps }

func (c *capableTool) AcceptsRawInput() bool {
	if r, ok := c.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

// BuildTool constructs an actool.CoreTool from ToolSpec and attaches declarative ToolCapabilities.
func BuildTool(spec ToolSpec) actool.CoreTool {
	base := actool.Build(spec.Spec)
	return &capableTool{CoreTool: base, caps: spec.Capabilities}
}

var declaredToolCapabilities = map[string]ToolCapabilities{
	"Bash":                            {Category: "exec", Mutating: true, LocalExec: true, MutatingHostExec: true, PinEssential: true},
	"Write":                           {Category: "fs", Mutating: true, LocalExec: true, MutatingHostExec: true, PinEssential: true},
	"Edit":                            {Category: "fs", Mutating: true, LocalExec: true, MutatingHostExec: true, PinEssential: true},
	"MultiEdit":                       {Category: "fs", Mutating: true, LocalExec: true, MutatingHostExec: true, PinEssential: true},
	"NotebookEdit":                    {Category: "fs", Mutating: true, LocalExec: true, MutatingHostExec: true},
	"job_start":                       {Category: "exec", Mutating: true, LocalExec: true, MutatingHostExec: true},
	"save_script":                     {Category: "exec", Mutating: true, LocalExec: true, MutatingHostExec: true},
	"run_script":                      {Category: "exec", Mutating: true, LocalExec: true, MutatingHostExec: true},
	"cli_run_adapted":                 {Category: "exec", Mutating: true, LocalExec: true, MutatingHostExec: true, SupportsStealth: true},
	"record_fact":                     {Category: "writeback", PinEssential: true, Mutating: true},
	"report_finding":                  {Category: "writeback", PinEssential: true, Mutating: true},
	"insert_assets":                   {Category: "writeback", PinEssential: true, Mutating: true},
	"save_evidence":                   {Category: "writeback", PinEssential: true, Mutating: true},
	"list_assets":                     {Category: "recon", ReadOnly: true},
	"list_facts":                      {Category: "writeback", ReadOnly: true},
	"list_findings":                   {Category: "writeback", ReadOnly: true, PinEssential: true},
	"node_detail":                     {Category: "orchestration", ReadOnly: true, PinEssential: true},
	"graph_overview":                  {Category: "orchestration", ReadOnly: true, PinEssential: true},
	"http_request":                    {Category: "web", Surfaces: []string{"web", "api"}, SupportsStealth: true, PinEssential: true},
	"http_probe":                      {Category: "recon", Surfaces: []string{"web", "api"}, ReadOnly: true, SupportsStealth: true},
	"session_login":                   {Category: "auth", Surfaces: []string{"web", "api"}, Mutating: true, SupportsStealth: true},
	"diff_responses":                  {Category: "web", Surfaces: []string{"web", "api"}, ReadOnly: true},
	"validate_finding":                {Category: "exploit", Surfaces: []string{"web", "api"}, SupportsStealth: true},
	"forge_verify_chain_pov":          {Category: "chain", Surfaces: []string{"web", "api", "cloud", "mobile"}, Mutating: true},
	"bypass_probe_oracle":             {Category: "bypass", Surfaces: []string{"web", "api"}, SupportsStealth: true},
	"payload_craft_adaptive":          {Category: "bypass", Surfaces: []string{"web", "api", "cloud", "mobile"}, ReadOnly: true},
	"payload_transform_pipeline":      {Category: "bypass", Surfaces: []string{"web", "api"}, ReadOnly: true},
	"bypass_record_winning":           {Category: "bypass", Mutating: true},
	"web_rscan":                       {Category: "web", Surfaces: []string{"web"}, SupportsStealth: true},
	"web_crawl_spa":                   {Category: "recon", Surfaces: []string{"web"}, ReadOnly: true, SupportsStealth: true},
	"web_test_auth_matrix":            {Category: "auth", Surfaces: []string{"web", "api"}, SupportsStealth: true},
	"web_test_race_condition":         {Category: "exploit", Surfaces: []string{"web", "api"}, Mutating: true, Destructive: true},
	"web_pivot_cloud_ssrf":            {Category: "cloud", Surfaces: []string{"web", "cloud"}, SupportsStealth: true},
	"cloud_audit_surface":             {Category: "cloud", Surfaces: []string{"cloud"}, ReadOnly: true},
	"k8s_surface_audit":               {Category: "cloud", Surfaces: []string{"k8s", "cloud"}},
	"mobile_apk_audit":                {Category: "mobile", Surfaces: []string{"mobile"}, ReadOnly: true, LocalExec: true},
	"mobile_frida_hook":               {Category: "mobile", Surfaces: []string{"mobile"}, Mutating: true, LocalExec: true, MutatingHostExec: true},
	"mobile_dynamic_crawl_and_fuzz":   {Category: "mobile", Surfaces: []string{"mobile"}, Mutating: true, LocalExec: true, MutatingHostExec: true},
	"ext_browser_matrix":              {Category: "extension", Surfaces: []string{"extension"}, ReadOnly: true, LocalExec: true},
	"ext_acquire_and_audit":           {Category: "extension", Surfaces: []string{"extension"}, ReadOnly: true, LocalExec: true},
	"ext_dynamic_probe":               {Category: "extension", Surfaces: []string{"extension"}, Mutating: true, LocalExec: true, MutatingHostExec: true},
	"ext_craft_ipc_fuzz":              {Category: "extension", Surfaces: []string{"extension"}, Mutating: true, LocalExec: true, MutatingHostExec: true},
	"request_human_browser_clearance": {Category: "orchestration", RequiresApproval: true, PinEssential: true},
	"post_exploit_handoff":            {Category: "chain", Surfaces: []string{"web", "api", "cloud", "host"}, Mutating: true, Destructive: true},
	"fuzz_param":                      {Category: "fuzz", Surfaces: []string{"web", "api"}, SupportsStealth: true},
}

// LookupToolCapabilities resolves declarative capabilities for a tool key.
func LookupToolCapabilities(key string) (ToolCapabilities, bool) {
	if c, ok := declaredToolCapabilities[key]; ok {
		if essentialToolNames[key] {
			c.PinEssential = true
		}
		return c, true
	}
	var c ToolCapabilities
	switch {
	case strings.HasPrefix(key, "list_") || strings.HasPrefix(key, "get_") || strings.HasPrefix(key, "search_") || strings.HasPrefix(key, "lookup_"):
		c.Category = "recon"
		c.ReadOnly = true
	case strings.HasPrefix(key, "web_burp_"):
		c.Category = "web"
		c.Surfaces = []string{"web", "api"}
		c.SupportsStealth = true
	case strings.HasPrefix(key, "web_"):
		c.Category = "web"
		c.Surfaces = []string{"web", "api"}
		c.SupportsStealth = true
	case strings.HasPrefix(key, "api_fuzz_"):
		c.Category = "fuzz"
		c.Surfaces = []string{"api"}
		c.Mutating = true
		c.SupportsStealth = true
	case strings.HasPrefix(key, "api_recon_"):
		c.Category = "recon"
		c.Surfaces = []string{"api"}
		c.ReadOnly = true
	case strings.HasPrefix(key, "cpg_") || strings.HasPrefix(key, "sast_") || key == "repo_map" || key == "code_trace" || key == "taint_spec":
		c.Category = "static"
		c.Surfaces = []string{"binary", "code"}
		c.ReadOnly = true
		if strings.HasPrefix(key, "cpg_") || key == "sast_scan" || key == "taint_spec" {
			c.LocalExec = true
		}
	case strings.HasPrefix(key, "fuzz_") || strings.HasPrefix(key, "java_") || strings.HasPrefix(key, "build_"):
		c.Category = "fuzz"
		c.Surfaces = []string{"binary"}
		c.Mutating = true
		c.LocalExec = true
		c.MutatingHostExec = true
	case strings.HasPrefix(key, "forge_") || strings.HasPrefix(key, "debugger_") || strings.HasPrefix(key, "sandbox_"):
		c.Category = "exploit"
		c.Surfaces = []string{"binary"}
		c.LocalExec = true
		if strings.HasPrefix(key, "sandbox_") || strings.HasPrefix(key, "forge_") {
			c.MutatingHostExec = true
		}
	case strings.HasPrefix(key, "vfs_") || strings.HasPrefix(key, "remediation_"):
		c.Category = "remediation"
		c.Surfaces = []string{"code"}
		c.Mutating = true
		c.LocalExec = true
		c.MutatingHostExec = true
	case strings.HasPrefix(key, "hexstrike_"):
		c.Category = "exec"
		c.Mutating = true
		c.LocalExec = true
		c.MutatingHostExec = true
	case strings.HasPrefix(key, "shell_"):
		c.Category = "exec"
		c.Mutating = true
		c.LocalExec = true
		c.MutatingHostExec = true
	case strings.HasPrefix(key, "c2_") || strings.HasPrefix(key, "listener_"):
		c.Category = "chain"
		c.Surfaces = []string{"host", "network"}
		c.Mutating = true
		c.Destructive = true
	case strings.HasPrefix(key, "mobile_"):
		c.Category = "mobile"
		c.Surfaces = []string{"mobile"}
		c.LocalExec = true
		c.MutatingHostExec = true
	case strings.HasPrefix(key, "ext_"):
		c.Category = "extension"
		c.Surfaces = []string{"extension"}
		c.LocalExec = true
	case strings.HasPrefix(key, "patch_"):
		c.Category = "patch"
		c.Surfaces = []string{"code", "api", "web"}
	case strings.HasPrefix(key, "blackboard_"):
		c.Category = "orchestration"
		c.PinEssential = essentialToolNames[key]
	case strings.HasPrefix(key, "mcp__"):
		c.Category = "mcp"
	}
	if essentialToolNames[key] {
		c.PinEssential = true
	}
	has := c.Category != "" || len(c.Surfaces) > 0 || c.ReadOnly || c.Mutating || c.Destructive || c.PinEssential || c.LocalExec || c.MutatingHostExec
	return c, has
}

// ToolCapabilitiesOf returns the declarative ToolCapabilities for a CoreTool.
func ToolCapabilitiesOf(t actool.CoreTool) ToolCapabilities {
	if t == nil {
		return ToolCapabilities{}
	}
	if p, ok := t.(ToolCapabilityProvider); ok {
		return p.Capabilities()
	}
	if c, ok := LookupToolCapabilities(t.Name()); ok {
		return c
	}
	return ToolCapabilities{}
}

// 本文件把「内置工具」从纯代码变成可枚举、可被 DB 覆盖的目录：
//   - BuiltinToolSeeds()：把三个执行 agent 的内置工具集展开成 seed 记录（key +
//     描述 + 参数 schema + 默认绑定的 agent），供服务端开机幂等播种进 tools 表。
//   - ToolResolve 钩子：运行时按 DB 里的 tools 行对已装配的工具做「按 agent 过滤 +
//     覆盖描述/schema + 注入参数默认值」。key/handler 仍在代码层，DB 只改「散文与默认值」。
// handler（Call 行为）永远来自代码——DB 改不了它，只能改模型看到的说明与缺省入参。

// ToolSeed 是一个内置工具的可播种快照：key 即 CoreTool.Name()（与 handler 死绑，
// UI 只读），Desc/Schema 取自代码里的工具定义，Agents 是代码默认把它给了哪些 agent。
type ToolSeed struct {
	Key          string           // = CoreTool.Name()，主键，不可改
	Desc         string           // 顶层描述（可在 UI 覆盖）
	Schema       map[string]any   // 参数 JSON-Schema（结构只读，description/default 可在 UI 改）
	Agents       []string         // 默认绑定的 agent key（worker/planner/mainagent）
	Capabilities ToolCapabilities // 声明式能力与攻击面元数据
}

// builtinToolsByAgent 用一个「只读空壳」ToolSet（nil stores）构造每个执行 agent 的
// 领域工具集。工具构造函数只把闭包塞进 Spec、构造期不解引用 store，所以 nil 安全——
// 这些工具在这里只用来读 Name()/Description()/InputSchema()，绝不 Call。
//
// 刻意【不含】SDK 通用工具 actool.DefaultTools()（Read/Write/Edit/MultiEdit/LS/Glob/
// Grep/Bash）：它们每个 agent 都固定拥有、没有「绑定到谁」的取舍，且说明大多在 Prompt()
// 里（本表只覆盖 Description()，会造成半覆盖误导）。不 seed → 无 DB 行 → ToolResolve
// 原样放行、不覆盖，行为与从前一致。只有 artex 自己的领域工具入表可管。
// PentestTools returns the interactive solo security testing tool suite mounted by
// ChatAgent when running as "pentest" (and seeded in builtinToolsByAgent).
func (t *ToolSet) PentestTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.listAssets(), t.insertAssets(), t.addFinding(), t.auditFinding(), t.triageFinding(), t.lookupPlatformTaxonomy(), t.listFindings(), t.listCompanies(),
		t.recordPrimitive(), t.resolveChains(), t.blackboardGetState(), t.blackboardBreakPlateau(), t.blackboardPromoteChain(), t.blackboardBridgeChains(),
		t.httpRequest(), t.sessionLogin(), t.httpProbe(), t.diffResponses(), t.apiContract(), t.authRequest(), t.validateFinding(), t.forgeVerifyChainPoV(), t.pocScaffold(), t.fuzzParam(), t.oastToken(), t.oastPoll(),
		t.apiIngestSurface(), t.apiSynthesizeViableHarness(), t.apiFuzzStartDaemon(), t.apiFuzzStatusDaemon(), t.apiFuzzInjectSeed(), t.apiFuzzStopDaemon(), t.apiFuzzListSessions(), t.apiFuzzDedupAnomalies(), t.apiFuzzTriageAnomaly(),
		t.webBurpStatus(), t.webBurpProxyHistory(), t.webBurpWebsocketHistory(), t.webBurpActiveScan(), t.webBurpScanStatus(), t.webBurpSendRepeater(), t.webBurpIntruderRun(), t.webBurpDecodeEncode(), t.webBurpSendWebSocket(), t.webBurpVerifyIssue(), t.webBurpExtractPrincipals(), t.webBurpAuditJWT(), t.webBurpAuditGraphQLWS(), t.webBurpCoverageSync(), t.webBurpGetSitemap(), t.webBurpGenerateCollaborator(), t.webBurpPollCollaborator(), t.webBurpListBChecks(), t.webBurpManageBCheck(),
		t.targetVersionRecon(), t.patchResolveUpstreamDiff(), t.patchSemanticDiff(), t.patchDraftExploits(), t.patchExecuteLoop(), t.postExploitHandoff(),
		t.webCrawlSPA(), t.webCrawlStateGraph(), t.webRscan(), t.webTestAuthMatrix(), t.webTestRaceCondition(), t.webAuditEndpointAccess(), t.webAuditJWT(), t.webAuditProtocol(), t.webPivotCloudSSRF(),
		t.apiReconHarvestStatic(), t.apiReconSpiderMPA(), t.apiReconRoutePermTree(), t.jsAudit(), t.miniappUnpack(), t.miniappAudit(),
		t.hexstrikeStatus(), t.hexstrikeWebSurface(), t.hexstrikeActiveWeb(), t.hexstrikeSubdomainOSINT(), t.hexstrikePipelineTransform(), t.hexstrikeCloudIaCTrivy(), t.hexstrikeBinaryForensics(),
		t.cloudAuditSurface(), t.k8sSurfaceAudit(), t.mobileAPKAudit(), t.mobileFridaHook(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(),
		t.businessInvariantFuzz(), t.llmAppAudit(), t.infraMiddlewareAudit(), t.paymentSecurityAudit(), t.smartContractAudit(),
		t.cliRunAdapted(), t.cliIngestScanOutput(), t.repoMap(), t.sastScan(), t.codeTrace(), t.patchVariants(), t.cpgScanTaintPaths(), t.cpgExtractSemanticSlice(),
		t.searchVulns(), t.getVuln(), t.getPoc(), t.searchRecentCritical(), t.scanWithNuclei(),
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
		t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
		t.extBrowserMatrix(), t.extAcquireAndAudit(), t.extDynamicProbe(), t.extCraftIPCFuzz(),
		t.requestHumanBrowserClearance(),
		t.jobStart(), t.jobStatus(), t.jobOutput(), t.jobStop(),
		t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(), t.saveScript(), t.runScript(), t.readOutput(),
	}
}

// RetesterTools returns the verification tool suite mounted by ChatAgent when running as "retester".
func (t *ToolSet) RetesterTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.httpRequest(), t.sessionLogin(), t.httpProbe(), t.diffResponses(), t.authRequest(), t.validateFinding(), t.forgeVerifyChainPoV(), t.patchExecuteLoop(),
		t.auditFinding(), t.triageFinding(), t.lookupPlatformTaxonomy(), t.recordFact(), t.saveEvidence(), t.listArtifacts(), t.evidenceCheck(),
		t.webRscan(), t.webCrawlSPA(), t.webTestAuthMatrix(), t.webTestRaceCondition(), t.webAuditJWT(), t.webAuditProtocol(), t.webPivotCloudSSRF(), t.jsAudit(),
		t.webBurpSendRepeater(), t.webBurpDecodeEncode(), t.webBurpVerifyIssue(), t.webBurpAuditJWT(), t.webBurpAuditGraphQLWS(), t.oastToken(), t.oastPoll(),
		t.cloudAuditSurface(), t.k8sSurfaceAudit(), t.mobileAPKAudit(), t.mobileFridaHook(), t.mobileDeviceManage(), t.mobileDynamicCrawlAndFuzz(),
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
		t.bypassProbeOracle(), t.payloadCraftAdaptive(), t.payloadTransformPipeline(), t.bypassRecordWinning(),
		t.extBrowserMatrix(), t.extAcquireAndAudit(), t.extDynamicProbe(), t.extCraftIPCFuzz(),
		t.requestHumanBrowserClearance(),
		t.saveScript(), t.runScript(), t.readOutput(),
	}
}

func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	m := map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		// goals（目标拆解器）默认绑 set_goals + set_constraints：靠它们把拆出的目标、
		// 抽出的操作约束写进库。与 mainagent 共用同一受管工具，web 端可改描述/schema、按 agent 勾选。
		"goals": {ts.setGoals(), ts.setConstraints()},
		// auto 默认绑漏洞上报 + 资产管理工具，其他域工具可在 UI 按需勾选。
		// 新库由此 seed 写入；老库由 seedAutoDefaultBindings 迁移。
		"auto": {ts.addFinding(), ts.auditFinding(), ts.triageFinding(), ts.lookupPlatformTaxonomy(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		// pentest（独立渗透 agent）：完整交互式单兵探测/验证/取证工具套件。
		"pentest":  ts.PentestTools(),
		"retester": ts.RetesterTools(),
		"hostfix":  ts.HostEnvTools(),
	}
	for _, sp := range RegisteredSpecialistsOrdered() {
		m[sp.AgentKey] = ts.SpecialistTools(sp.Role)
	}
	return m
}

// SpecialistToolKeys returns the map of specialist agent key (e.g. "worker_recon")
// to its slice of bound built-in tool keys, used for idempotent DB backfill.
func SpecialistToolKeys() map[string][]string {
	byAgent := builtinToolsByAgent()
	keys := SpecialistAgentKeys()
	out := make(map[string][]string, len(keys))
	for _, k := range keys {
		tools := byAgent[k]
		names := make([]string, 0, len(tools))
		for _, t := range tools {
			names = append(names, t.Name())
		}
		out[k] = names
	}
	return out
}

// defaultUnbound：这些 system 工具会照常入目录（web 端可见、可手动按 agent 勾选），但
// 默认【不绑任何 agent】——ToolResolve 对空绑定的工具对所有 agent 一律丢弃,须显式 opt-in。
// 之所以仍留在某个 agent 的 base 工具集里(如 goal_met 在 PlannerTools):一是让 seed 能
// 构造它拿到 desc/schema,二是用户手动绑回后运行时 base 里有它、ToolResolve 才留得住。
//
// goal_met：绕过逐个 prove_goal、直接从全局宣布【整个任务完成】,权重大且有误判风险,又与
// 「prove_goal 标记最后一个目标 → 自动收官」重复,故默认不给任何 agent,需要时再手动绑。
var defaultUnbound = map[string]bool{"goal_met": true}

// BuiltinToolSeeds 把各 agent 的内置工具集去重合并成 seed 列表：同名工具（如 list_assets
// 多个 agent 都有）合成一条，Agents 取并集；defaultUnbound 里的工具则强制绑定为空。
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker"}
	order = append(order, SpecialistAgentKeys()...)
	order = append(order, "auto", "pentest", "retester", "hostfix")

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // 入目录、可手动绑，但默认不给任何 agent（存 [] 而非 null，与其它工具一致）
		}
		caps := ToolCapabilitiesOf(a.tool)
		out = append(out, ToolSeed{
			Key:          k,
			Desc:         a.tool.Description(),
			Schema:       a.tool.InputSchema(),
			Agents:       agents,
			Capabilities: caps,
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// 缺省入参 get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (o *overriddenTool) Description() string            { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any    { return o.schema }
func (o *overriddenTool) Capabilities() ToolCapabilities { return ToolCapabilitiesOf(o.CoreTool) }

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills scalar parameter defaults declared in the (possibly edited)
// schema into the input JSON whenever the model omitted the field or left it empty/
// null. Structure (names/types/required) is untouched — only缺省值 are merged in.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
