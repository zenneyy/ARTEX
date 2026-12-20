package agent

import (
	"encoding/json"
	"fmt"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

const findingIDGuidance = "\n\n**漏洞编号约定**：finding_id 是独立漏洞记录 ID；finding_node_id 是探索节点 ID。list_findings / list_task_findings / node_detail / get_task_node_detail 的 id 保留为探索节点 ID，应从同一返回的 finding_id 读取独立编号。get_finding_traffic / bind_finding_traffic 用独立 finding_id。旧 update_finding_report 的 finding_id 参数仍传 finding_node_id。不要把 report_finding 第一行的数字用于证据工具，也不要遇到编号错误后猜测其他数字。"

// evidenceDisciplineGuidance 证据分级与上报门槛（借鉴 Shannon 的 L1–L4 证据
// 阶梯与"安全机制 vs 外部约束"判定问句，v0.4.5）。放在 tool guidance 里而不是
// DB prompt：升级即生效，且不覆盖用户自己编辑过的 agent prompt。
const evidenceDisciplineGuidance = `

**证据分级与平台 VRT / CVSS 3.1 定级纪律（report_finding 之前先自查）**：
- 证据分四级：L1 接口有响应、参数被后端处理；L2 证明输入真实影响了后端逻辑（引号闭合、条件差异、报错差异）；L3 真实安全影响达成（读取非公开/他人/内部敏感数据、越权修改他人数据、浏览器真实执行脚本、命令执行回显、非公开接口认证绕过、跨租户接管）；L4 关键影响（全量敏感数据、系统/云/域接管）。
- **配置了平台分类（Bugcrowd / YesWeHack / Intigriti）时，调用 ` + "`report_finding`" + ` 前必须先调 ` + "`lookup_platform_taxonomy`" + `**：核实精确官方条目及 ` + "`[ALLOWED]`" + ` / ` + "`[DISALLOWED]`" + ` 状态，并原样传入 ` + "`taxonomy_entry`" + `：
  - **taxonomy_priority 平台（如 Bugcrowd VRT）**：VRT 条目本身的规范优先级（P1–P5）为权威级别，**严禁用原始 CVSS 4.x–6.x 分数把 P4/P5 变体（如不可枚举 UUIDv4 的 Complex Object Identifiers、无密钥前端 sourcemap、Self-XSS）强行抬升为 P3/medium**。若发现真实的 P4 跳板（如 UUIDv4 IDOR），应继续深挖 UUID 泄露/枚举或同类接口升级到 P1–P3，或如实传入真实 P4 条目（系统将自动隔离跳过 Reporter 并自动派发升级链意图）。
  - **cvss31 平台（YesWeHack / Intigriti / HackerOne / 未指定）**：须同时满足已选分类范围与 FIRST.org CVSS 3.1 实测分数档位。
- **用 FIRST.org CVSS 3.1 数学公式评估实际 C/I/A 影响（不要凭直觉猜严重度）**：调用 ` + "`report_finding`" + ` 时应填写 ` + "`cvss_vector`" + `（` + "`CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`" + `），严格按已观测到的实际影响打分：
  - Confidentiality (` + "`C`" + `): 仅当实际读取到**非公开/机密/他人私有**数据时才评 ` + "`L`" + ` 或 ` + "`H`" + `；若仅返回公开可访问内容且无机密信息，必须评 ` + "`C:N`" + `。
  - Integrity (` + "`I`" + `): 仅当实际完成未授权修改/写入/有效执行时才评 ` + "`L`" + ` 或 ` + "`H`" + `；只读或被 WAF 拦截未执行的行为必须评 ` + "`I:N`" + `。
  - Availability (` + "`A`" + `): 仅当实际造成可观测服务/资源中断时才评 ` + "`L`" + ` 或 ` + "`H`" + `；否则评 ` + "`A:N`" + `。
  - 系统会自动用官方 FIRST.org 公式计算分数并映射至目标平台档位；若 ` + "`C:N/I:N/A:N`" + `（得分 ` + "`0.0`" + `，None / P5 Informative）或超出任务勾选范围，记录将被自动隔离并跳过自动报告，**不要为了绕过检查而虚报 C/I/A 或套用不匹配的变体**。
- **仅停留在 L1/L2、客户端执行被 WAF 拦截未绕过、仅原始 TCP/raw socket 可构造而真实浏览器会自动 percent-encode、或无密钥的公开前端 source map**：一律写进 ` + "`record_fact`" + ` 留作线索并继续深挖绕过/升级链，严禁降级凑数塞进 ` + "`medium`" + `。
- **同根因不拆多条**：同一主机/同一机制引起的多个入口必须复用相同 ` + "`root_cause_key`" + ` 合并，不得拆成多条 finding。
- 被挡住时先问一句：**挡住你的是"安全机制"（输入校验、权限判定、框架/ORM 防护、参数化查询），还是"外部运维约束"（网关、WAF、IP 白名单、组件未部署、网络隔离）？** 安全机制挡住 = 不是漏洞，不要上报；遇到外部运维约束（例如网关 WAF 403 拦截）时，先尝试真实绕过以达成 L3 执行闭环；若确实无法绕过且未达成真实执行/影响，必须记录到 ` + "`record_fact`" + `，不得按已达成 L3 影响上报。
- 观察 ≠ 推断：evidence 只写你**亲眼看到的**请求/响应原文与命令输出；从响应里"推断出"的结论写进 summary 或分析，不能当作证据。`

// reporterEvidenceAnnex 报告结构补充（只在 reporter 上注入，v0.4.5 起）。
const reporterEvidenceAnnex = `

**报告结构补充**：
- 在「复现步骤」之后加 ` + "`## 前置条件`" + `：复现所需账号/权限/网络位置/特殊配置；确实没有写“无”。
- 加 ` + "`## 影响证明`" + `：用编号逐条列出“已实际达成的可验证影响”（例：读出 2731 条用户数据含身份证号、接管 admin 会话），每条对应证据出处；这是严重度的依据，不写推测。
- ` + "`## 证据`" + ` 只放亲眼看到的原文（请求/响应/命令输出）；推断写进 ` + "`## 根因分析`" + `，不得混入证据。
- 小节标题只写“缺陷是什么、在哪”，**不写后果**，不用“可能存在 / 疑似 / 理论上”等措辞。
- 某些验证因环境限制未执行（无内网、无账号、组件不可达）时，在报告末尾加 ` + "`## 未验证范围`" + ` 如实说明；无法验证的部分不得写成已确认。
- 登记的 severity 或平台 VRT 分类与你的证据核查不一致时：不得硬为虚高定级辩护；若核实该发现仅暴露公开网页/无密钥 sourcemap/未绕过 WAF/仅原始 socket 不可浏览器触发，或属 P4/P5/Informative/超出任务 Program Profile 选定分类，**直接调用 ` + "`triage_finding`" + ` 标记为 ` + "`ignored`" + ` 或 ` + "`false_positive`" + ` 并写清理由，不要再往 ` + "`update_finding_report`" + ` 强行塞入免责声明绕过分类校验**。
- 若触发上下文附带【平台报告分类与 VRT 严格规范】（YesWeHack / Bugcrowd / Intigriti），必须**只从已勾选分类中精确选用官方漏洞名称与 CWE/CAPEC/VRT 路径**：YesWeHack 报告必须写明官方 13 选 1 的 **Vulnerable Part** 与完整 **CVSS 3.1** 向量；Intigriti 报告必须写明完整 **CVSS 3.1** 向量与精确 **Severity Selector** 档位（None 0.0 / Low 0.1–3.9 / Medium 4.0–6.9 / High 7.0–8.9 / Critical 9.0–9.4 / Exceptional 9.5–10.0）；Bugcrowd 面向研究者的报告采用 **VRT（P1–P5）** 基准并按实际影响校准（不要求在提交表单中填写 CVSS）。
- 现场截图：先用 ` + "`list_artifacts`" + ` 查本任务证据附件（reporter 没有任务上下文，调用时**必须带上当前 finding_id**，例如 ` + "`list_artifacts {\"finding_id\": 123}`" + `，工具会反查所属任务）；把与本漏洞相关（finding_id 匹配）的图片用 ` + "`![具体说明](artifact:<id>)`" + ` 插进「证据」小节。图注写清“什么系统的什么页面、证明了什么”；不要引用无关图片，也不要在没有图片时编造。
- **存储桶 / 文件读取 / 上传类漏洞必须有图**：如果附件里有从 bucket/接口下载的文件样本（尤其照片），「证据」小节必须嵌入（拼图或单图）；图注写明 bucket/路径、样本数量与文件名（拼图以水印为准）。只有文字描述、没有样本图片时，在「未验证范围」里如实说明“未留存文件样本证据”，不得把“能读/能访问”写成“已获取数据”。
- **SQL 注入必须有「复测命令」小节**：给出本次 worker 实测跑通的完整 sqlmap 命令（代码块，含 --batch --flush-session、真实 URL/参数/--data/--cookie），注明预期输出（Parameter/Type/DBMS）。命令只能取自证据或执行记录，不得编造；worker 未跑 sqlmap 时，如实写“未取得 sqlmap 复测命令”，不得虚构命令。`

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var (
	findingTrafficBindingMu sync.RWMutex
	findingTrafficBindingFn func() bool
)

// SetFindingTrafficBindingEnabled safely registers the callback used to check
// whether finding traffic auto-binding is active, returning the previous callback.
func SetFindingTrafficBindingEnabled(fn func() bool) func() bool {
	findingTrafficBindingMu.Lock()
	defer findingTrafficBindingMu.Unlock()
	prev := findingTrafficBindingFn
	findingTrafficBindingFn = fn
	return prev
}

func findingTrafficBindingEnabled() bool {
	findingTrafficBindingMu.RLock()
	fn := findingTrafficBindingFn
	findingTrafficBindingMu.RUnlock()
	return fn != nil && fn()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		// 证据纪律与流量绑定开关无关：关闭自动绑定时上报者照样要过证据门槛。
		return out, evidenceGuidanceFor(agentKey, out)
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\n默认由报告 Agent 在编写报告前核对并绑定流量。上报者在 evidence 中保留验证命令、关键输出、已有的真实流量 ID 及其用途，供报告 Agent 对照执行记录核实；无需为绑定额外查包。兼容显式即时绑定：traffic_refs 或 evidence_hint_id 可提交已核实的引用，后者读取本任务指定 hint 的结构化引用。引用里的流量 ID 若不存在，本次上报仍会成功（漏洞不会丢），未生效的 ID 会在返回值 skipped_traffic_refs 里列出，请用 traffic_get 核实真实 ID 后用 bind_finding_traffic 补绑。TCP/无包不需要这些可选参数。返回 finding_id 与 finding_node_id 分别表示独立记录和探索节点。"
		case "add_hint", "add_task_hint":
			note = "\n交接已确认漏洞时，在对应提示的 traffic_refs 中保留已核实流量的 ID、用途、说明和顺序（单条放顶层，批量放对应 hints 元素），并在 text 中说明它证明的具体漏洞。调用方不能只交接文字而丢弃已有流量引用。未核实的候选不能作为证据传递。"
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**流量证据交接（可选）**：自动绑定默认由报告 Agent 在漏洞入库后、编写报告前完成。上报者应在 evidence 保留验证命令、关键输出、已有真实流量 ID 及其用途，任务中带 intent_id，便于报告 Agent 追溯；不必为了绑定额外查包。Auto / Planner 代为上报时不要丢弃执行者已有的引用。add_hint / add_task_hint 可用 traffic_refs 交接；显式即时绑定仍兼容 report_finding 的 traffic_refs / evidence_hint_id。TCP 或无包时正常登记，不能猜测 ID，也不能仅为补包重复探测。"
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\n平台对话没有任务上下文时，不直接调用 report_finding；通过 add_task_hint 向已有对应任务交接，由任务 Agent 登记，并用 list_task_findings 核对结果。"
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\n判定目标完成前，先完成本次已有证据的上报/交接。不要在证据交接尚未完成时仅因文字漏洞已登记就结束任务、取消 Worker；无包不要求等待或强行抓包。"
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**报告前自动关联流量（已开启）**：你负责为本次触发的漏洞核对并绑定流量，再撰写报告。先从 report_finding 返回 JSON 或 get_task_node_detail / list_task_findings 取得明确的 finding_id 与 finding_node_id。读取漏洞详情、对应意图的执行记录及已有证据清单，优先使用上报者交接的真实 ID。若本次验证为 HTTP 且流量工具可用，用 traffic_search 筛选候选，再用 traffic_get 逐条核实请求/响应确实支持该漏洞；域名和时间只用于筛选，不证明归属。将确认的证据按复现顺序用 bind_finding_traffic(finding_id, traffic_refs) 关联，选择 baseline / proof / verification / supporting 并说明用途。只能操作本次漏洞，不重复创建漏洞或重新探测目标。绑定成功后重新调用 get_finding_traffic 获取最新 version，读取所需正文，再将实际读取的 version 作为 evidence_version 传给 update_finding_report（其 finding_id 参数仍用 finding_node_id）。已有绑定不必重复追加。TCP、未采集、工具不可用或没有确切匹配时，跳过自动绑定，依据文字/命令证据正常写报告并说明原因，不得为凑齐流量而猜测。绑定失败不宣称成功；保留已有证据并在报告说明未绑定原因。"
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance + evidenceGuidanceFor(agentKey, out)
}

// evidenceGuidanceFor 按 agent 实际可见的工具集拼证据纪律（上报者）与报告结构
// 补充（reporter）。独立成函数是为了让"关闭自动流量绑定"的分支也带上纪律段。
func evidenceGuidanceFor(agentKey string, tools []actool.CoreTool) string {
	has := map[string]bool{}
	for _, t := range tools {
		has[t.Name()] = true
	}
	var g string
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		g += evidenceDisciplineGuidance
	}
	// reporter 的报告结构补充只在它真的有写报告工具时注入：没有
	// update_finding_report 的装配（如自动绑定关闭的测试场景）不注入，
	// 保持"无报告工具 → 无报告指导"的契约。
	if agentKey == "reporter" && has["update_finding_report"] {
		g += reporterEvidenceAnnex
	}
	return g
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "可选：已核实且对应本提示中具体漏洞的流量引用，保留顺序；交接后 report_finding 可传 evidence_hint_id 携带这些引用。", "items": obj(map[string]any{"traffic_id": str("真实流量 ID"), "role": str("baseline / proof / verification / supporting"), "note": str("该流量支持什么结论")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d 必须是本任务的提示节点（继承提示不可直接用于绑定）", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
