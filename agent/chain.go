package agent

// 攻击链自动续跳（v0.7.0）：report_finding 成功后，按漏洞类别自动派一条
// 「继续打穿」的意图，把「漏洞存在」推进到「拿到影响」。
//
// ## 为什么需要它
//
// 客户反馈的核心缺陷是「到瓶颈就放弃，不会自己想办法打出利用」。现场事实：
// worker 能确认漏洞（267 次 report_finding），但确认之后**没有下一步**——
// planner 下一轮看到的是「已有漏洞」，容易转去补覆盖面，而不是利用它。
//
// 这里做确定性续跳：高风险漏洞入库后立刻生成一条继任意图（维度=下一跳），
// 锚在该 finding 节点上。规划者仍然掌握全局（可 steer/kill/改编排），但
// 「从存在到影响」这一步不再取决于模型是否想起来。

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// chainNext 返回某维度对应的下一跳维度与目标描述（空=不续跳）。
func chainNext(dim string) (string, string) {
	switch dim {
	case dimInjection:
		return dimDataExport, "用已确认的注入点导出数据/凭据（只读取证）：拿到可交付的库表、账号或配置证据，并评估影响范围"
	case dimUpload, dimRCE:
		return dimCredReuse, "利用已确认的命令执行/上传点在目标主机收集凭据与配置（只读），确认权限级别与内网可达面"
	case dimAuthz:
		return dimDataExport, "围绕已确认的越权/BOLA 缺陷深度升级利用链（P4→P3→P2→P1）：(1) 查找对象 ID/UUID 泄露、枚举或可预测路径；(2) 验证部分字段更新回读（省略内容字段是否保留受害者敏感数据）与水平/垂直权限提升；(3) 全面排查同 API 族/同控制器的兄弟端点是否存在同类归属校验缺失"
	case dimSSRF:
		return dimRecon, "利用已确认的 SSRF 向纵深升级（P4→P2→P1）：探测内网高价值服务、云元数据凭据与可写内部控制面，找出下一跳可打目标"
	case dimCredReuse:
		return dimLateral, "用已拿到的凭据尝试横向下一个系统（先确认授权边界内的目标）"
	case dimPayment:
		return dimDataExport, "验证支付/订单状态机被篡改后能产生多少实际影响（测试订单、金额、回调），取证后停止"
	case dimPrivesc:
		return dimDataExport, "提权后只读取证：确认可访问的敏感数据与持久化位置，不做破坏性操作"
	case dimMemory:
		return dimRCE, "使用 forge_find_gadgets、forge_model_heap_layout、forge_solve_constraints 与 forge_concolic_solve_path 构建 ROP/堆风水可执行 PoV，并通过 sandbox_verify_deterministic_pov 10 连测"
	case dimInfoLeak:
		return dimCredReuse, "将泄露的密钥/Token/Sourcemaps/内存基址用于认证接管或 ASLR 绕过（web_burp_audit_jwt / auth_request / forge_synthesize_pov），打出 L3 影响"
	case dimRace:
		return dimDataExport, "对并发竞态触发点执行单包重复写/回读对照取证（严守自建测试对象与 AllowRace 约束），确认资金/配额/状态跃迁"
	case dimParserDiff:
		return dimAuthz, "利用路径规整化（..;/）、头覆盖或 JSON/XML 解析歧义绕过前置鉴权后，访问后台核心功能并取证"
	case dimXSS:
		return dimAuthz, "利用已验证的 XSS/DOM 执行能力向纵深升级（P3→P2→P1）：验证会话/Token 窃取、同源高权接口越权操作或管理员会话接管证明"
	case dimLateral:
		return dimDataExport, "基于横向移动获得的边界系统/内网服务访问权限，只读取证核心敏感数据或控制面影响范围"
	case dimMobile:
		return dimCredReuse, "提取 Android APK/沙箱动态分析暴露的硬编码凭据、Token、导出组件/ContentProvider 与 DeepLink，复用到后端 API 并验证跨账号/私有接口越权"
	case dimCloud:
		return dimLateral, "将已确认的云配置/IAM/K8s 控制面弱点向高权限角色、密文凭据与跨命名空间/跨账户横向推进（严守授权边界，禁越界探测）"
	case dimWAFBlocked:
		return dimInjection, "针对已确认存在注入/属性逃逸/解析差异但被 WAF/CSP/Pinning 拦截的候选点，先调 bypass_probe_oracle 与 payload_craft_adaptive 完成差分绕过，记录 WinningBypass 后用精准多态载荷打出实证执行影响"
	default:
		return "", ""
	}
}

func chainSpecialistForDim(dim string) string {
	switch dim {
	case dimRecon:
		return string(RoleRecon)
	case dimWAFBlocked:
		return string(RoleBypassSpecialist)
	case dimParserDiff:
		return string(RolePayloadCrafter)
	case dimMemory, dimPrivesc, dimRCE:
		return string(RoleExploitArchitect)
	case dimAuthz, dimDataExport, dimInjection, dimXSS, dimSSRF, dimCredReuse, dimPayment, dimUpload, dimRace, dimCloud, dimMobile:
		return string(RoleChaining)
	default:
		return ""
	}
}

// inferFindingDimension classifies a finding's primary dimension by checking its
// explicit vulnclass first so incidental prose words in summary (like "token" or
// "payment card" or "no leak found") cannot hijack dimAuthz/dimXSS/dimSSRF.
func inferFindingDimension(vulnclass, name, summary string) string {
	if vc := strings.TrimSpace(vulnclass); vc != "" {
		if d := normalizeDimension(vc); d != "" {
			// normalizeDimension returns known alias or clean token; check if it maps to a known chain dim.
			if next, _ := chainNext(d); next != "" {
				return d
			}
		}
		if d := inferDimension(vc); d != "" && d != dimRecon {
			return d
		}
	}
	return inferDimension(name + " " + summary)
}

// isChainEnablerDim reports whether a finding dimension represents a real broken-control
// security enabler capable of escalating P4/P3 findings upward into P3/P2/P1 chains.
func isChainEnablerDim(dim string) bool {
	return dim == dimInfoLeak || dim == dimSSRF || dim == dimCredReuse || dim == dimAuthz ||
		dim == dimParserDiff || dim == dimRace || dim == dimMemory || dim == dimLateral ||
		dim == dimInjection || dim == dimXSS || dim == dimMobile || dim == dimCloud ||
		dim == dimWAFBlocked
}

// dispatchChainIntent 生成继任意图。返回 (intentID, note)。intentID<=0 时 note 说明原因。
// missing 是 SRC 证据审查列出的缺口；有缺口时续跳目标优先补齐影响证明，而不是泛泛“再打穿”。
// Even when a genuine enabler (e.g. a P4/low GUID-UUID IDOR or internal SSRF) is quarantined
// to avoid spending Reporter credits, it still dispatches one focused escalation intent to
// hunt for the missing chain link (UUID leak, sibling APIs, privilege escalation) toward P1-P3.
func (t *ToolSet) dispatchChainIntent(vulnclass, name, summary, severity string, assetIDs []int64, findingNodeID, intentID int64, missing []string) (int64, string) {
	return t.dispatchChainIntentForPrimitive(vulnclass, name, summary, severity, assetIDs, findingNodeID, intentID, missing, "")
}

func (t *ToolSet) dispatchChainIntentForPrimitive(vulnclass, name, summary, severity string, assetIDs []int64, findingNodeID, intentID int64, missing []string, primID string) (int64, string) {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev == "info" || sev == "informative" || sev == "p5" || sev == "none" {
		return 0, ""
	}
	dim := inferFindingDimension(vulnclass, name, summary)
	if sev != "critical" && sev != "high" {
		enabler := isChainEnablerDim(dim)
		if (sev != "medium" && sev != "low") || !enabler {
			return 0, ""
		}
	}
	nextDim, goal := chainNext(dim)
	if nextDim == "" {
		if len(missing) > 0 {
			nextDim = dimDataExport
			goal = "补齐该漏洞的完整危害证据"
		} else if sev == "critical" || sev == "high" {
			// Open-world fallback: never drop chaining for high/critical novel, Cloud, K8s,
			// Web3, Crypto, AI/LLM, or business-logic findings outside the fixed dimension table.
			nextDim = dimDataExport
			goal = "针对已确认的新型/跨领域高危缺陷继续推进影响面验证与权限/资产关联取证（仅在授权边界内只读或自建对象验证），确认最大实际危害后落盘"
		} else {
			return 0, ""
		}
	}
	// Resolve associated single-step primitive ID when not explicitly passed, so
	// chain.go:dispatchChainIntent and Pass-1 ReadyChains / PromoteTaskExploitChain coordinate on one intent.
	primID = strings.TrimSpace(primID)
	if primID == "" && findingNodeID > 0 {
		if pg := t.PrimitiveGraph(); pg != nil {
			for _, p := range pg.List() {
				if p.SourceNode == findingNodeID {
					primID = p.ID
					break
				}
			}
		}
	}
	if primID != "" && t.taskID > 0 {
		tb := GetTaskBlackboard(t.taskID)
		if tb.IsChainSettled(primID) {
			return 0, fmt.Sprintf("原语 %s 利用链已在黑板完成结算，跳过重复续跳。", primID)
		}
		if existingIID, promoted := tb.IsChainPromoted(primID); promoted && existingIID > 0 && t.ts != nil {
			if n, nerr := t.ts.GetNode(existingIID); nerr == nil && n != nil {
				switch n.State {
				case "open", "running":
					return existingIID, fmt.Sprintf("原语 %s 利用链已由意图 #%d 推进，跳过重复派发。", primID, existingIID)
				case "done":
					tb.MarkChainSettled(primID)
					return 0, fmt.Sprintf("原语 %s 利用链意图 #%d 已完成，跳过重复派发。", primID, existingIID)
				}
			}
		}
	}
	if t.ts != nil && primID != "" {
		if existing, lerr := t.ts.ListByKind(db.KindIntent, 500); lerr == nil {
			marker := "primitive " + primID
			for _, n := range existing {
				if n == nil || (n.State != "open" && n.State != "running" && n.State != "done") {
					continue
				}
				var p struct {
					GoalPrimitiveID string `json:"goal_primitive_id"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				if p.GoalPrimitiveID == primID || strings.Contains(string(n.Payload), marker) {
					if n.State == "done" {
						if t.taskID > 0 {
							GetTaskBlackboard(t.taskID).MarkChainSettled(primID)
						}
						return 0, fmt.Sprintf("原语 %s 利用链意图 #%d 已完成，跳过重复派发。", primID, n.ID)
					}
					if t.taskID > 0 {
						GetTaskBlackboard(t.taskID).MarkChainPromoted(primID, n.ID)
					}
					return n.ID, fmt.Sprintf("原语 %s 利用链已由意图 #%d 推进，跳过重复派发。", primID, n.ID)
				}
			}
		}
	}

	// 证据缺口优先：高/危漏洞只有“存在性”时，续跳第一目标是把危害证明补齐。
	if len(missing) > 0 {
		goal = "补齐该漏洞的完整危害证据：" + strings.Join(missing, "、") +
			"；要求原始请求/响应、真实数据条数与敏感字段、权限矩阵或自建测试对象的写测试回读，不脱敏；补不齐就明确记录阻塞原因。"
	}
	specialist := chainSpecialistForDim(nextDim)
	if dim == dimWAFBlocked {
		specialist = string(RoleBypassSpecialist)
	}
	// If missing proof points to a WAF/CSP/pinning block, route the chain step directly through bypass_specialist
	// so Attempt -> Observe Exact Block -> Adapt -> Re-Execute closes automatically instead of dropping P4 blockers.
	missLow := strings.ToLower(strings.Join(missing, " "))
	if strings.Contains(missLow, "waf") || strings.Contains(missLow, "403") || strings.Contains(missLow, "csp") ||
		strings.Contains(missLow, "pinning") || strings.Contains(missLow, "阻断") || strings.Contains(missLow, "拦截") {
		if specialist != string(RoleBypassSpecialist) {
			specialist = string(RoleBypassSpecialist)
			goal += " [优先调 bypass_probe_oracle 与 payload_craft_adaptive 完成拦截差分绕过，再调 bypass_record_winning 固化策略并回传 exploit_architect/payload_crafter]"
		}
	}
	if t.EffectiveExploitationMode() == db.ExploitationModeMaximumDestructive {
		goal += " [mode=maximum_destructive: 在授权边界与自建测试对象前提下，允许执行状态改写回读、并发竞态与深度 PoV 验证]"
	}
	// 摘要必须具体：带上漏洞名与维度，避免和别的意图撞车被 dedupe 掉。
	// name 可能为空（模型只给了 summary），回落到 summary 前 40 字。
	label := strings.TrimSpace(name)
	if label == "" {
		label = trimForSummary(strings.TrimSpace(summary), 40)
	}
	sum := fmt.Sprintf("利用「%s」继续打穿：%s", trimForSummary(label, 40), goal)
	if primID != "" {
		sum += fmt.Sprintf(" (primitive %s)", primID)
	}
	it := intentItem{Summary: sum, Dimension: nextDim, Specialist: specialist, Priority: 8, GoalPrimitiveID: primID}
	for _, id := range assetIDs {
		if raw, err := json.Marshal(id); err == nil {
			it.AssetIDs = append(it.AssetIDs, raw)
		}
	}
	if findingNodeID > 0 {
		if raw, err := json.Marshal(findingNodeID); err == nil {
			it.ParentIDs = append(it.ParentIDs, raw)
		}
	}
	id, err := t.addOneIntent(it)
	if err != nil {
		return 0, "攻击链续跳未派： " + err.Error()
	}
	if primID != "" && t.taskID > 0 {
		GetTaskBlackboard(t.taskID).MarkChainPromoted(primID, id)
	}
	return id, fmt.Sprintf("已自动派继任意图 #%d（维度=%s）：从「漏洞存在」推进到「拿到影响」。", id, nextDim)
}

func trimForSummary(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
