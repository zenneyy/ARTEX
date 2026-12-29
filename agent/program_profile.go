package agent

// SRC/众测 program profile 的运行时支持（v0.4.112）。
//
// profile 是任务级元数据：平台/handle、公开 scope/excluded、允许的扫描器、
// 目标 RPS、dry-run/allow_race。它不是授权范围的替代品（真实范围仍由
// task_scope/task_constraints 决定），只做三件事：
//   1. 把 program 约束渲染进 planner/worker/mainagent 的 system prompt；
//   2. 给原生 HTTP 工具（http_request/session_login）注入 X-Bug-Bounty；
//   3. 对原生 HTTP 工具按 RPS 做进程内令牌桶限速；dry-run 拒绝 http_request 的
//      状态变更方法（session_login 仍允许，否则无法验证登录态）。
//
// 14-field ProgramProfile enforcement now covers native HTTP tools, Python/CLI
// runners, and all mcp__* servers uniformly via Guard + TaskBlackboard hooks.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

var (
	taskProgramProfilesMu sync.RWMutex
	taskProgramProfiles   = map[int64]*db.ProgramProfile{}
)

func cloneProgramProfile(p *db.ProgramProfile) *db.ProgramProfile {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Scope != nil {
		cp.Scope = append([]string(nil), p.Scope...)
	}
	if p.Excluded != nil {
		cp.Excluded = append([]string(nil), p.Excluded...)
	}
	if p.ScannersAllowed != nil {
		cp.ScannersAllowed = append([]string(nil), p.ScannersAllowed...)
	}
	if p.AllowedHosts != nil {
		cp.AllowedHosts = append([]string(nil), p.AllowedHosts...)
	}
	if p.DeniedHosts != nil {
		cp.DeniedHosts = append([]string(nil), p.DeniedHosts...)
	}
	if p.AllowedTaxonomyCategories != nil {
		cp.AllowedTaxonomyCategories = append([]string(nil), p.AllowedTaxonomyCategories...)
	}
	if p.AllowedSeverities != nil {
		cp.AllowedSeverities = append([]string(nil), p.AllowedSeverities...)
	}
	if p.ExcludedVulnClasses != nil {
		cp.ExcludedVulnClasses = append([]string(nil), p.ExcludedVulnClasses...)
	}
	return &cp
}

// RegisterTaskProgramProfile registers a task's active ProgramProfile so background
// restores (CRS checkpoint resume) enforce DryRun/RPS/Excluded rules immediately.
func RegisterTaskProgramProfile(taskID int64, p *db.ProgramProfile) {
	if taskID <= 0 {
		return
	}
	taskProgramProfilesMu.Lock()
	if p == nil {
		delete(taskProgramProfiles, taskID)
	} else {
		taskProgramProfiles[taskID] = cloneProgramProfile(p)
	}
	taskProgramProfilesMu.Unlock()
}

// GetTaskProgramProfile returns the registered ProgramProfile for taskID (or nil).
func GetTaskProgramProfile(taskID int64) *db.ProgramProfile {
	if taskID <= 0 {
		return nil
	}
	taskProgramProfilesMu.RLock()
	p := taskProgramProfiles[taskID]
	taskProgramProfilesMu.RUnlock()
	return cloneProgramProfile(p)
}

// EffectiveProgramExploitationMode resolves the enforced testing posture from ProgramProfile and dryRun flag.
func EffectiveProgramExploitationMode(p *db.ProgramProfile, dryRun bool) string {
	if dryRun || (p != nil && p.DryRun) {
		return db.ExploitationModeDryRun
	}
	if p != nil {
		return p.EffectiveExploitationMode()
	}
	return db.ExploitationModeNonDestructive
}

// EffectiveExploitationMode returns the active testing posture bound to this ToolSet.
func (t *ToolSet) EffectiveExploitationMode() string {
	if t == nil {
		return db.ExploitationModeNonDestructive
	}
	return EffectiveProgramExploitationMode(t.programProfile, t.dryRun)
}

// ProgramProfileBlock 渲染 program profile 提示块；空 profile 返回空串，
// 保证未配置 profile 的任务提示词逐字不变。
func ProgramProfileBlock(p *db.ProgramProfile) string {
	if p == nil || p.IsZero() {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【SRC/众测 Program Profile（任务级元数据；不是授权范围的替代品）】")
	if p.Platform != "" || p.Handle != "" {
		b.WriteString("\n- Program: ")
		if p.Platform != "" {
			b.WriteString(p.Platform)
		}
		if p.Handle != "" {
			if p.Platform != "" {
				b.WriteString(" / ")
			}
			b.WriteString(p.Handle)
		}
	}
	if p.RPS > 0 {
		b.WriteString(fmt.Sprintf("\n- 目标速率上限：%.2f req/s（原生 http_request/session_login 与 MCP 已按此限速；Bash 请按同样节奏自律，不要突发）。", p.RPS))
	}
	if p.DryRun {
		b.WriteString("\n- **dry-run**：只做只读验证，不执行状态变更。原生 http_request 的 POST/PUT/PATCH/DELETE 与状态变更型 MCP 工具会被拦截（session_login 例外，用于建立会话）；Bash 也必须自觉避免写/删/改。")
	}
	switch p.EffectiveExploitationMode() {
	case db.ExploitationModeDryRun:
		b.WriteString("\n- **测试模态（Exploitation Mode = dry_run）**：严格只读观察模式；禁止任何状态变更写操作、破坏性路径验证、并发竞态与后渗透操作。")
	case db.ExploitationModeMaximumDestructive:
		b.WriteString("\n- **测试模态（Exploitation Mode = maximum_destructive · 最大授权验证模式）**：操作员已明确开启最大验证强度。允许在严格 task_scope / excluded 边界内执行全深度状态变更验证、并发竞态检验、API 破坏性路径检测与授权后阶段验证；仍严禁越出范围、攻击未授权主机或破坏运行宿主环境。")
	case db.ExploitationModeNonDestructive:
		if p.ExploitationMode == db.ExploitationModeNonDestructive {
			b.WriteString("\n- **测试模态（Exploitation Mode = non_destructive · 最大非破坏性模式）**：全深度推进安全发现、注入/越权/SSRF/逻辑与多跳链验证，但使用可逆/只读证明；严禁删除/计费/不可逆数据破坏或导致服务不可用。")
		}
	}
	if p.AllowRace {
		b.WriteString("\n- 该 program 允许竞态/条件竞争类验证；仍要控制请求量并保留可复现证据。")
	} else {
		b.WriteString("\n- 未声明允许竞态：不要主动制造并发竞态或重复提交副作用请求。")
	}
	if len(p.Scope) > 0 {
		b.WriteString("\n- Program 公开 scope（仅作上下文，实际可测范围仍以 task_scope 为准）：")
		for i, s := range p.Scope {
			if i >= 30 {
				b.WriteString(fmt.Sprintf("\n  - …另有 %d 条（见任务 profile）", len(p.Scope)-i))
				break
			}
			b.WriteString("\n  - " + s)
		}
	}
	if len(p.Excluded) > 0 {
		b.WriteString("\n- **永不可测（excluded）**：")
		for i, s := range p.Excluded {
			if i >= 30 {
				b.WriteString(fmt.Sprintf("\n  - …另有 %d 条（见任务 profile）", len(p.Excluded)-i))
				break
			}
			b.WriteString("\n  - " + s)
		}
		b.WriteString("\n  即使 task_scope 里出现了匹配 excluded 的资产，也不得测试、不得为其派意图。")
	}
	if len(p.AllowedHosts) > 0 {
		b.WriteString("\n- HTTP / MCP 出口 allowlist（host）：" + strings.Join(p.AllowedHosts, ", ") +
			"；未列出的 host 会被硬拒绝。")
	}
	if len(p.DeniedHosts) > 0 {
		b.WriteString("\n- HTTP / MCP 出口 denylist（host）：" + strings.Join(p.DeniedHosts, ", ") +
			"；deny 优先于 allow，命中即拒绝。")
	}
	if p.WindowStart != "" && p.WindowEnd != "" {
		tz := p.Timezone
		if tz == "" {
			tz = "UTC"
		}
		b.WriteString(fmt.Sprintf("\n- 允许测试时间窗：%s-%s（%s）；窗口外 HTTP / MCP 请求会被拒绝。",
			p.WindowStart, p.WindowEnd, tz))
	}
	if p.MaxConcurrent > 0 {
		b.WriteString(fmt.Sprintf("\n- 原生 HTTP 并发上限：%d（超出会等待，不会丢弃请求）。", p.MaxConcurrent))
	}
	if len(p.ScannersAllowed) > 0 {
		b.WriteString("\n- 允许的扫描器/工具族：" + strings.Join(p.ScannersAllowed, ", ") +
			"；未列出的扫描器不要主动使用（手工 curl/单请求验证不受此限，但仍受速率与范围约束）。")
	}
	if allowedSev := p.EffectiveAllowedSeverities(); allowedSev != nil {
		keys := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
		if p.Platform == "intigriti" {
			keys = []string{"exceptional", db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
		}
		var list []string
		for _, s := range keys {
			if allowedSev[s] {
				list = append(list, db.PlatformSeverityLabel(p.Platform, s))
			}
		}
		if len(list) > 0 {
			if p.EffectiveScoringMode() == db.ScoringModeTaxonomyPriority {
				b.WriteString("\n- **允许上报严重度范围（平台原生档位 · taxonomy_priority 模式）**：" + strings.Join(list, ", ") +
					"；本平台以精确 VRT 条目对应的规范优先级（P1–P5）为权威级别，不可用原始 CVSS 4.x–6.x 抬升未勾选的 P4/P5 条目；超出上述勾选范围的条目将被自动隔离并跳过自动报告（低危跳板将自动派发升级链继续深挖）。")
			} else {
				b.WriteString("\n- **允许上报严重度范围（平台原生档位 · cvss31 模式）**：" + strings.Join(list, ", ") +
					"；数学计算的 CVSS 3.1 分数若为 0.0 或超出上述勾选范围，将被自动隔离并跳过自动报告。")
			}
		}
	}
	if len(p.ExcludedVulnClasses) > 0 {
		b.WriteString("\n- **排除的漏洞类别（excluded_vuln_classes，硬拦截）**：" + strings.Join(p.ExcludedVulnClasses, ", ") +
			"；命中将被 report_finding 直接拒绝。")
	}
	if tax, selected := db.SelectedTaxonomyCategories(p); tax != nil {
		if len(p.AllowedTaxonomyCategories) > 0 && len(selected) > 0 {
			labels := make([]string, 0, len(selected))
			for _, c := range selected {
				labels = append(labels, c.Label)
			}
			b.WriteString(fmt.Sprintf("\n- **%s 选定 VRT/分类范围**：仅限 %s；调用 report_finding 前**必须先调 `lookup_platform_taxonomy`** 查清精确条目名与 [ALLOWED]/[DISALLOWED] 标记，并传入 `taxonomy_entry`；未选中的分类/优先级禁止虚报。",
				tax.DisplayName, strings.Join(labels, " | ")))
		} else {
			b.WriteString(fmt.Sprintf("\n- **%s 分类工具**：调用 report_finding 前可用 `lookup_platform_taxonomy` 查询官方条目并传入精确 `taxonomy_entry`。", tax.DisplayName))
		}
		if tax.ScoringMode == db.ScoringModeTaxonomyPriority {
			b.WriteString(fmt.Sprintf("\n- **%s 优先级规范（taxonomy_priority）**：以该平台官方 VRT 条目对应的规范档位为准（例如不可枚举 UUIDv4 的 IDOR 属 P4 而非 Iterable P1–P3，无密钥前端 source map 属 P5）。若发现真实 P4 跳板，先寻找泄露/枚举/升级链，如实传入真实条目（超出范围将自动隔离跳过 Reporter 并触发升级链）。", tax.DisplayName))
		} else if p.Platform == "yeswehack" {
			b.WriteString("\n- **YesWeHack 上报规范（cvss31）**：先用 `lookup_platform_taxonomy` 确认官方漏洞名称与 CWE 编号并传入 `taxonomy_entry`，明确标注 Vulnerable Part（13 项官方下拉值之一）与完整 CVSS 3.1 特征向量，并满足全部证据要求（不得仅提交扫描器输出）。")
		} else if p.Platform == "intigriti" {
			b.WriteString("\n- **Intigriti 分类与 CVSS 3.1 定级规范（cvss31）**：先用 `lookup_platform_taxonomy` 确认对应的 CWE/CAPEC 条目并传入 `taxonomy_entry`，必须按实际验证场景给出完整 CVSS 3.1 特征向量，并对应 Intigriti 官方分数档位（None 0.0 / Low 0.1–3.9 / Medium 4.0–6.9 / High 7.0–8.9 / Critical 9.0–9.4 / Exceptional 9.5–10.0）。")
		}
	} else if p.Platform == "hackerone" {
		b.WriteString("\n- **HackerOne CVSS 3.1 定级规范**：按实际验证场景填写完整 CVSS 3.1 特征向量与对应 CWE 分类，并严格对应 HackerOne 严重度档位（None 0.0 / Low 0.1–3.9 / Medium 4.0–6.9 / High 7.0–8.9 / Critical 9.0–10.0）。")
	}
	lang := p.EffectiveReportLanguage()
	b.WriteString("\n- **报告输出语言（report_language）**：`" + lang + "`（`" + map[string]string{"en": "English", "zh": "中文"}[lang] + "`）；`update_finding_report` 必须严格使用该语言输出纯提交正文（直接从 Executive Summary / 漏洞概述开始，禁止在正文中夹带评分卡表或内部标记）。")
	return b.String()
}

// RenderReporterTaxonomyBlock renders the exact, filtered platform reporting taxonomy
// (YesWeHack / Bugcrowd / Intigriti / HackerOne) and report language directive injected
// into Reporter runs so the final Markdown strictly adheres to language and platform rules.
func RenderReporterTaxonomyBlock(p *db.ProgramProfile) string {
	if p == nil || p.IsZero() {
		return ""
	}
	tax, selected := db.SelectedTaxonomyCategories(p)
	lang := p.EffectiveReportLanguage()
	if tax == nil && len(p.ExcludedVulnClasses) == 0 && p.EffectiveAllowedSeverities() == nil && p.ReportLanguage == "" && p.Platform == "" {
		return ""
	}
	var b strings.Builder
	if lang == db.ReportLangEN {
		b.WriteString("\n\n[Strict Platform Taxonomy, Severity & Report Language Directive (Enforced by Task Program Profile)]")
		b.WriteString("\n- Required Report Language: **English (en)** — write ALL headings and prose strictly in professional English, starting directly at `## Executive Summary`.")
		if p.Platform != "" {
			b.WriteString("\n- Target Platform: " + p.Platform)
			if p.Handle != "" {
				b.WriteString(" (" + p.Handle + ")")
			}
		}
		if allowedSev := p.EffectiveAllowedSeverities(); allowedSev != nil {
			keys := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
			if p.Platform == "intigriti" {
				keys = []string{"exceptional", db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
			}
			var list []string
			for _, s := range keys {
				if allowedSev[s] {
					list = append(list, db.PlatformSeverityLabel(p.Platform, s))
				}
			}
			b.WriteString("\n- Allowed Severity / Priority Tiers: " + strings.Join(list, ", ") + " (never inflate non-sensitive metadata IDORs or unverified findings; if verified impact is outside allowed tiers, call `triage_finding` to mark ignored/false_positive instead of writing an inflated report).")
		}
		if len(p.ExcludedVulnClasses) > 0 {
			b.WriteString("\n- Excluded Vulnerability Classes: " + strings.Join(p.ExcludedVulnClasses, ", "))
		}
		if tax != nil && len(selected) > 0 {
			b.WriteString(fmt.Sprintf("\n\n### Allowed %s Categories & Canonical Entries (Choose ONLY from selected entries below)\n", tax.DisplayName))
			for _, cat := range selected {
				b.WriteString(fmt.Sprintf("\n#### %s\n", cat.Label))
				for i, e := range cat.Entries {
					if e.CWE != "" && !strings.Contains(strings.ToLower(e.Name), strings.ToLower(e.CWE)) {
						b.WriteString(fmt.Sprintf("%d. %s — %s\n", i+1, e.Name, e.CWE))
					} else {
						b.WriteString(fmt.Sprintf("%d. %s\n", i+1, e.Name))
					}
				}
			}
			if p.Platform == "yeswehack" {
				b.WriteString("\n### YesWeHack Mandatory Structured Fields (Pass via update_finding_report parameters)\n")
				b.WriteString("1. **taxonomy_entry & cwe_id**: Pass the exact official taxonomy name and CWE above.\n")
				b.WriteString("2. **vulnerable_part (Exact 1 of 13)**: " + strings.Join(tax.VulnerableParts, " | ") + "\n")
				b.WriteString("3. **cvss_vector (Full `CVSS:3.1/...` vector matching verified CIA)**:\n")
				for _, m := range tax.CVSS31Metrics {
					b.WriteString(fmt.Sprintf("   - %s (%s): %s\n", m.Name, m.Code, strings.Join(m.Values, ", ")))
				}
				b.WriteString("4. **Evidence Requirements (Must be satisfied in Reproduction / Evidence sections)**:\n")
				for _, req := range tax.EvidenceRequirements {
					b.WriteString("   - " + req + "\n")
				}
			} else if p.Platform == "bugcrowd" {
				b.WriteString("\n### Bugcrowd VRT Reporting Rules\n")
				b.WriteString("- Bugcrowd grades by **VRT Technical Severity (P1 Critical / P2 Severe / P3 Moderate / P4 Low / P5 Informational)** rather than CVSS.\n")
				b.WriteString("- Pass the exact matching Bugcrowd VRT entry in `update_finding_report.taxonomy_entry`; never misclassify `View Non-Sensitive Information (P5)` or unenumerated UUID IDORs (`P4`) as `P3 View Sensitive Information`.\n")
			} else if p.Platform == "intigriti" {
				b.WriteString("\n### Intigriti Mandatory Structured Fields (Pass via update_finding_report parameters)\n")
				b.WriteString("1. **taxonomy_entry & cwe_id**: Exact selected Intigriti entry above.\n")
				b.WriteString("2. **cvss_vector (`CVSS:3.1/...`) & Intigriti Severity Selector Bands**:\n")
				for _, band := range tax.SeverityBands {
					b.WriteString(fmt.Sprintf("   - %s (%s)\n", band.Label, band.Range))
				}
			}
		} else if p.Platform == "hackerone" {
			b.WriteString("\n### HackerOne Reporting Rules\n")
			b.WriteString("- Pass exact **CWE (`cwe_id`)** and verified **CVSS 3.1 (`cvss_vector`)** matching HackerOne bands (None 0.0 / Low 0.1–3.9 / Medium 4.0–6.9 / High 7.0–8.9 / Critical 9.0–10.0) in `update_finding_report` parameters.\n")
		}
		return b.String()
	}

	b.WriteString("\n\n【平台报告分类、VRT 与输出语言严格规范（由任务 Program Profile 强制生效）】")
	b.WriteString("\n- 报告输出语言：**中文（zh）** — 全部章节标题与正文均须使用专业中文撰写，直接从 `## 漏洞概述` 开始。")
	if p.Platform != "" {
		b.WriteString("\n- 目标平台: " + p.Platform)
		if p.Handle != "" {
			b.WriteString(" (" + p.Handle + ")")
		}
	}
	if allowedSev := p.EffectiveAllowedSeverities(); allowedSev != nil {
		keys := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
		if p.Platform == "intigriti" {
			keys = []string{"exceptional", db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "info"}
		}
		var list []string
		for _, s := range keys {
			if allowedSev[s] {
				list = append(list, db.PlatformSeverityLabel(p.Platform, s))
			}
		}
		b.WriteString("\n- 允许上报严重度（平台原生档位）: " + strings.Join(list, ", ") + "（若实测 C/I/A 影响对应分数为 0.0 或超出上述勾选级别，请改用 `triage_finding` 标记并写清理由，切勿硬为虚高定级辩护）。")
	}
	if len(p.ExcludedVulnClasses) > 0 {
		b.WriteString("\n- 排除漏洞类型: " + strings.Join(p.ExcludedVulnClasses, ", "))
	}
	if tax != nil && len(selected) > 0 {
		b.WriteString(fmt.Sprintf("\n\n### %s 允许使用的分类与精确条目（仅允许从以下已勾选分类中选择，禁止选用未勾选分类）\n", tax.DisplayName))
		for _, cat := range selected {
			b.WriteString(fmt.Sprintf("\n#### %s\n", cat.Label))
			for i, e := range cat.Entries {
				if e.CWE != "" && !strings.Contains(strings.ToLower(e.Name), strings.ToLower(e.CWE)) {
					b.WriteString(fmt.Sprintf("%d. %s — %s\n", i+1, e.Name, e.CWE))
				} else {
					b.WriteString(fmt.Sprintf("%d. %s\n", i+1, e.Name))
				}
			}
		}
		if p.Platform == "yeswehack" {
			b.WriteString("\n### YesWeHack 必填字段（通过 update_finding_report 结构化参数传回，勿塞入报告正文表格）\n")
			b.WriteString("1. **taxonomy_entry & cwe_id**：逐字使用上方官方漏洞名称与 CWE 编号。\n")
			b.WriteString("2. **vulnerable_part（从以下 13 项精确选 1）**：" + strings.Join(tax.VulnerableParts, " | ") + "\n")
			b.WriteString("3. **cvss_vector（完整 CVSS:3.1/... 向量，严禁虚高）**：\n")
			for _, m := range tax.CVSS31Metrics {
				b.WriteString(fmt.Sprintf("   - %s (%s): %s\n", m.Name, m.Code, strings.Join(m.Values, ", ")))
			}
			b.WriteString("4. **证据要求**：\n")
			for _, req := range tax.EvidenceRequirements {
				b.WriteString("   - " + req + "\n")
			}
		} else if p.Platform == "bugcrowd" {
			b.WriteString("\n### Bugcrowd VRT 报告规范\n")
			b.WriteString("- Bugcrowd 采用 **VRT（Technical Severity: P1 Critical / P2 Severe / P3 Moderate / P4 Low / P5 Informational）** 作为基准（不强求填写 CVSS；严禁将普通非敏感元数据 `View Non-Sensitive Information (P5)` 或无枚举 UUID IDOR `P4` 强行抬升为 `P3`）。\n")
			b.WriteString("- 请在 `update_finding_report.taxonomy_entry` 传回精确匹配的 Bugcrowd VRT 条目，正文中保持纯漏洞报告叙事。\n")
		} else if p.Platform == "intigriti" {
			b.WriteString("\n### Intigriti 必填字段（通过 update_finding_report 结构化参数传回）\n")
			b.WriteString("1. **taxonomy_entry & cwe_id**：逐字传回上方已选 Intigriti 条目与 CWE/CAPEC 编号。\n")
			b.WriteString("2. **cvss_vector & Severity Selector**：\n")
			for _, band := range tax.SeverityBands {
				b.WriteString(fmt.Sprintf("   - %s (%s)\n", band.Label, band.Range))
			}
		}
	} else if p.Platform == "hackerone" {
		b.WriteString("\n### HackerOne 报告规范\n")
		b.WriteString("1. 通过 `update_finding_report` 的 `cwe_id` 与 `cvss_vector` 传入精确 CWE 与 `CVSS:3.1/...` 向量，严重度按实际影响对应（None 0.0 / Low 0.1–3.9 / Medium 4.0–6.9 / High 7.0–8.9 / Critical 9.0–10.0）。\n")
	}
	return b.String()
}

// ---- 原生 HTTP 出口硬边界（P2-4 第一批） ----

// hostMatchesPattern matches an exact host or a leading "*." wildcard. Host is
// already lowercased and port-stripped by the caller.
func hostMatchesPattern(host, pattern string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(host, suffix)
	}
	return host == pattern
}

func hostInList(host string, list []string) bool {
	for _, p := range list {
		if hostMatchesPattern(host, p) {
			return true
		}
	}
	return false
}

// checkProgramEgress applies the native-HTTP host allow/deny lists and the time
// window. It is called in doHTTP before any request bytes are sent. Empty
// profile fields mean “no restriction”.
func checkProgramEgress(host string, now time.Time, allowed, denied []string, start, end string, loc *time.Location) error {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return fmt.Errorf("目标 host 为空")
	}
	if hostInList(host, denied) {
		return fmt.Errorf("目标 host %s 命中 program denylist，已拒绝（原生 HTTP 硬边界）", host)
	}
	if len(allowed) > 0 && !hostInList(host, allowed) {
		return fmt.Errorf("目标 host %s 不在 program allowlist 内，已拒绝（原生 HTTP 硬边界）", host)
	}
	if start != "" && end != "" {
		if loc == nil {
			loc = time.UTC
		}
		if !inTimeWindow(now.In(loc), start, end) {
			return fmt.Errorf("当前不在 program 允许的测试时间窗 %s-%s（%s），已拒绝原生 HTTP 请求", start, end, loc.String())
		}
	}
	return nil
}

// inTimeWindow supports overnight windows (start > end), e.g. 22:00-06:00.
// start == end is treated as all-day.
func inTimeWindow(now time.Time, start, end string) bool {
	st, err1 := time.Parse("15:04", start)
	et, err2 := time.Parse("15:04", end)
	if err1 != nil || err2 != nil {
		return true // 校验层已拒绝非法值；宁放行不误杀
	}
	cur := now.Hour()*60 + now.Minute()
	s := st.Hour()*60 + st.Minute()
	e := et.Hour()*60 + et.Minute()
	if s == e {
		return true
	}
	if s < e {
		return cur >= s && cur < e
	}
	return cur >= s || cur < e
}

type programSlotHeldKey struct{}

// WithProgramSlotHeld marks ctx as already holding one ProgramProfile concurrency slot
// so nested internal follow-up probes (e.g. GET persistence check or WS upgrade inside executeProbe)
// still enforce scope/dry-run/RPS without self-deadlocking when max_concurrent == 1.
func WithProgramSlotHeld(ctx context.Context) context.Context {
	return context.WithValue(ctx, programSlotHeldKey{}, true)
}

func isProgramSlotHeld(ctx context.Context) bool {
	return ctx != nil && ctx.Value(programSlotHeldKey{}) == true
}

type programSemaphore struct {
	mu       sync.Mutex
	inFlight int
	max      int
	notify   chan struct{}
}

var programSemaphores sync.Map // int64 taskID -> *programSemaphore

// acquireProgramSlot limits concurrent native-HTTP requests per task using a
// race-free dynamic semaphore (no channel replacement splitting, re-entrant safe via ctx).
func acquireProgramSlot(ctx context.Context, taskID int64, max int) (func(), error) {
	if taskID <= 0 || max <= 0 {
		return func() {}, nil
	}
	if ctx != nil && ctx.Value(programSlotHeldKey{}) == true {
		return func() {}, nil
	}
	v, _ := programSemaphores.LoadOrStore(taskID, &programSemaphore{})
	sem := v.(*programSemaphore)
	for {
		sem.mu.Lock()
		sem.max = max
		if sem.inFlight < sem.max {
			sem.inFlight++
			sem.mu.Unlock()
			var released int32
			return func() {
				if !atomic.CompareAndSwapInt32(&released, 0, 1) {
					return
				}
				sem.mu.Lock()
				if sem.inFlight > 0 {
					sem.inFlight--
				}
				if sem.notify != nil {
					close(sem.notify)
					sem.notify = nil
				}
				sem.mu.Unlock()
			}, nil
		}
		if sem.notify == nil {
			sem.notify = make(chan struct{})
		}
		waitCh := sem.notify
		sem.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// ---- 进程内 RPS 令牌桶 ----

type programBucket struct {
	mu     sync.Mutex
	rps    float64
	tokens float64
	last   time.Time
}

var programBuckets sync.Map // int64 taskID -> *programBucket

// ConfigureProgramRPS updates the bucket for one task. rps<=0 removes the limit.
func ConfigureProgramRPS(taskID int64, rps float64) {
	if taskID <= 0 {
		return
	}
	if rps <= 0 {
		programBuckets.Delete(taskID)
		return
	}
	if v, ok := programBuckets.Load(taskID); ok {
		b := v.(*programBucket)
		b.mu.Lock()
		if math.Abs(b.rps-rps) <= 1e-9 {
			b.mu.Unlock()
			return
		}
		b.rps = rps
		b.last = time.Now()
		if b.tokens > 1 {
			b.tokens = 1
		}
		b.mu.Unlock()
		return
	}
	programBuckets.Store(taskID, &programBucket{rps: rps, tokens: 1, last: time.Now()})
}

// waitProgramRPS blocks until the task's next token is available. A missing
// bucket or rps<=0 returns immediately (zero behavior change).
func waitProgramRPS(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	v, ok := programBuckets.Load(taskID)
	if !ok {
		return nil
	}
	b := v.(*programBucket)
	for {
		b.mu.Lock()
		now := time.Now()
		if b.rps <= 0 {
			b.mu.Unlock()
			return nil
		}
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * b.rps
			if b.tokens > 1 {
				b.tokens = 1
			}
			b.last = now
		}
		if b.tokens >= 1 {
			b.tokens -= 1
			b.mu.Unlock()
			return nil
		}
		wait := time.Duration((1 - b.tokens) / b.rps * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		b.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// isSafeHTTPMethod 用于 dry-run：只有这些方法不改变目标状态。
func isSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// CheckProgramEgressProfile is the exported policy check used by server-side
// replay/regression checks. It applies the same deny/allow/window semantics as
// native HTTP tools; empty fields mean no restriction.
func CheckProgramEgressProfile(host string, p *db.ProgramProfile, now time.Time) error {
	if p == nil {
		return nil
	}
	loc := db.ResolveLocationOrUTC(p.Timezone)
	return checkProgramEgress(host, now, p.AllowedHosts, p.DeniedHosts, p.WindowStart, p.WindowEnd, loc)
}

// checkProgramExcluded reports whether targetURL hits any ProgramProfile.Excluded rule (host, wildcard domain, CIDR, or URL/path substring).
func checkProgramExcluded(targetURL string, excluded []string) string {
	if len(excluded) == 0 {
		return ""
	}
	lowURL := strings.ToLower(strings.TrimSpace(targetURL))
	var host string
	if u, err := url.Parse(targetURL); err == nil {
		host = strings.ToLower(strings.TrimSuffix(stripHostPort(u.Host), "."))
	}
	hostIP := net.ParseIP(host)
	for _, pat := range excluded {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			if _, cidr, err := net.ParseCIDR(p); err == nil && hostIP != nil && cidr.Contains(hostIP) {
				return pat
			}
		}
		if host != "" && hostMatchesPattern(host, p) {
			return pat
		}
		if strings.Contains(lowURL, p) {
			return pat
		}
	}
	return ""
}

// SyncTaskStealthRPS recomputes the effective RPS bucket for taskID from its ProgramProfile
// and active CapabilityProfile (e.g., when stealth_mode toggles back to off mid-task).
func SyncTaskStealthRPS(taskID int64) {
	if taskID <= 0 {
		return
	}
	effRPS := 0.0
	if pp := GetTaskProgramProfile(taskID); pp != nil && pp.RPS > 0 {
		effRPS = pp.RPS
	}
	if capProf := EffectiveCapabilityProfile(taskID); capProf.StealthMaxRPS > 0 && (effRPS <= 0 || capProf.StealthMaxRPS < effRPS) {
		effRPS = capProf.StealthMaxRPS
	}
	ConfigureProgramRPS(taskID, effRPS)
}

// acquireStealthProgramPacing enforces unified ProgramProfile + CapabilityProfile concurrency,
// RPS rate-limiting (restoring ProgramProfile.RPS or 0 if stealth toggles back to off), and single
// randomized stealth jitter without re-sleeping or self-deadlocking on nested WithProgramSlotHeld calls.
func (t *ToolSet) acquireStealthProgramPacing(ctx context.Context) (func(), error) {
	if t == nil {
		return func() {}, nil
	}
	capProf := EffectiveCapabilityProfile(t.taskID)
	maxConc := t.programMaxConcurrent
	if capProf.StealthMaxConcurrent > 0 && (maxConc <= 0 || capProf.StealthMaxConcurrent < maxConc) {
		maxConc = capProf.StealthMaxConcurrent
	}
	rel, err := acquireProgramSlot(ctx, t.taskID, maxConc)
	if err != nil {
		return nil, fmt.Errorf("等待并发配额被取消: %w", err)
	}
	effRPS := 0.0
	if t.programProfile != nil && t.programProfile.RPS > 0 {
		effRPS = t.programProfile.RPS
	}
	if capProf.StealthMaxRPS > 0 && (effRPS <= 0 || capProf.StealthMaxRPS < effRPS) {
		effRPS = capProf.StealthMaxRPS
	}
	ConfigureProgramRPS(t.taskID, effRPS)
	if err := waitProgramRPS(ctx, t.taskID); err != nil {
		if rel != nil {
			rel()
		}
		return nil, fmt.Errorf("等待 RPS 令牌被取消: %w", err)
	}
	if capProf.StealthJitterPct > 0 && !isProgramSlotHeld(ctx) {
		if jErr := WaitStealthJitter(ctx, t.taskID, 0); jErr != nil {
			if rel != nil {
				rel()
			}
			return nil, fmt.Errorf("潜行抖动等待被取消: %w", jErr)
		}
	}
	return rel, nil
}

// preflightProgramHTTP enforces unified authorization, ProgramProfile Excluded/DryRun/Egress/Concurrency/RPS,
// and BountyScopeGovernor rate limits across native HTTP tools, returning a release callback cleanly.
func (t *ToolSet) preflightProgramHTTP(ctx context.Context, method, rawURL string) (func(), error) {
	if t == nil {
		return func() {}, nil
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	if t.dryRun && !isSafeHTTPMethod(m) {
		return nil, fmt.Errorf("dry-run 模式禁止状态变更方法: %s", m)
	}
	if allowed, reason := t.authorizeWebTarget(ctx, rawURL); !allowed {
		return nil, fmt.Errorf("%s", reason)
	}
	if t.programProfile != nil {
		if ex := checkProgramExcluded(rawURL, t.programProfile.Excluded); ex != "" {
			return nil, fmt.Errorf("目标命中 Program Profile excluded 规则 (%s)，已拒绝", ex)
		}
		if u, err := url.Parse(rawURL); err == nil {
			if err := checkProgramEgress(u.Hostname(), time.Now(), t.programAllowedHosts, t.programDeniedHosts, t.programWindowStart, t.programWindowEnd, t.programLoc); err != nil {
				return nil, fmt.Errorf("Program Profile 出口拦截: %w", err)
			}
		}
	}
	if err := WaitTargetGuard(ctx, t.taskID, rawURL); err != nil {
		return nil, fmt.Errorf("目标反封锁保护等待被取消: %w", err)
	}
	return t.acquireStealthProgramPacing(ctx)
}

// buildScopedRedirectCheck returns a CheckRedirect validator for session-backed HTTP clients
// so 3xx redirects cannot pivot out of scope, bypass ProgramProfile, or evade proxied SSRF protections.
func (t *ToolSet) buildScopedRedirectCheck(ctx context.Context, proxyURL string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if req == nil || req.URL == nil {
			return nil
		}
		nextURL := req.URL.String()
		if allowed, reason := t.checkTaskScope(nextURL); !allowed {
			return fmt.Errorf("redirect scope violation: %s", reason)
		}
		if t.programProfile != nil {
			if ex := checkProgramExcluded(nextURL, t.programProfile.Excluded); ex != "" {
				return fmt.Errorf("redirect excluded by program profile: %s", ex)
			}
			if err := checkProgramEgress(req.URL.Hostname(), time.Now(), t.programAllowedHosts, t.programDeniedHosts, t.programWindowStart, t.programWindowEnd, t.programLoc); err != nil {
				return fmt.Errorf("redirect egress violation: %w", err)
			}
		}
		if proxyURL != "" || envProxyActive(req) {
			if err := verifyProxiedTargetIPs(ctx, t.taskID, nextURL); err != nil {
				return fmt.Errorf("redirect proxy SSRF violation: %w", err)
			}
		}
		stripCrossOriginRedirectHeaders(req, via)
		return nil
	}
}

// ExportProgramProfileEnv serializes active ProgramProfile policy fields into ARTEX_PROGRAM_*
// environment variables so Python scripts, Bash commands, and Playwright bridges enforce full 14-field parity.
func ExportProgramProfileEnv(p *db.ProgramProfile, dryRun bool) []string {
	var env []string
	if p != nil {
		if strings.TrimSpace(p.Platform) != "" {
			env = append(env, "ARTEX_PROGRAM_PLATFORM="+strings.TrimSpace(p.Platform))
		}
		if strings.TrimSpace(p.Handle) != "" {
			env = append(env, "ARTEX_PROGRAM_HANDLE="+strings.TrimSpace(p.Handle))
		}
		if len(p.Scope) > 0 {
			env = append(env, "ARTEX_PROGRAM_SCOPE="+strings.Join(p.Scope, ","))
		}
		if len(p.Excluded) > 0 {
			env = append(env, "ARTEX_PROGRAM_EXCLUDED="+strings.Join(p.Excluded, ","))
		}
		if len(p.ScannersAllowed) > 0 {
			env = append(env, "ARTEX_PROGRAM_SCANNERS_ALLOWED="+strings.Join(p.ScannersAllowed, ","))
		}
		if len(p.AllowedHosts) > 0 {
			env = append(env, "ARTEX_PROGRAM_ALLOWED_HOSTS="+strings.Join(p.AllowedHosts, ","))
		}
		if len(p.DeniedHosts) > 0 {
			env = append(env, "ARTEX_PROGRAM_DENIED_HOSTS="+strings.Join(p.DeniedHosts, ","))
		}
		if p.WindowStart != "" && p.WindowEnd != "" {
			env = append(env, "ARTEX_PROGRAM_WINDOW_START="+p.WindowStart, "ARTEX_PROGRAM_WINDOW_END="+p.WindowEnd)
		}
		if strings.TrimSpace(p.Timezone) != "" {
			env = append(env, "ARTEX_PROGRAM_TIMEZONE="+strings.TrimSpace(p.Timezone))
		}
		if p.AllowRace {
			env = append(env, "ARTEX_PROGRAM_ALLOW_RACE=1")
		} else {
			env = append(env, "ARTEX_PROGRAM_ALLOW_RACE=0")
		}
		if p.DryRun {
			dryRun = true
		}
		if p.RPS > 0 {
			env = append(env, "ARTEX_PROGRAM_MAX_RPS="+strconv.FormatFloat(p.RPS, 'f', -1, 64))
		}
		if p.MaxConcurrent > 0 {
			env = append(env, "ARTEX_PROGRAM_MAX_CONCURRENT="+strconv.Itoa(p.MaxConcurrent))
		}
	}
	mode := EffectiveProgramExploitationMode(p, dryRun)
	env = append(env, "ARTEX_PROGRAM_EXPLOITATION_MODE="+mode)
	if mode == db.ExploitationModeMaximumDestructive {
		env = append(env, "ARTEX_PROGRAM_ALLOW_DESTRUCTIVE=1")
	} else {
		env = append(env, "ARTEX_PROGRAM_ALLOW_DESTRUCTIVE=0")
	}
	if dryRun {
		env = append(env, "ARTEX_PROGRAM_DRY_RUN=1")
	}
	return env
}

// checkProgramScannerAllowed validates a scanner/tool name against ProgramProfile.ScannersAllowed when non-empty.
func (t *ToolSet) checkProgramScannerAllowed(scanner string) error {
	if t == nil || t.programProfile == nil || len(t.programProfile.ScannersAllowed) == 0 {
		return nil
	}
	target := strings.ToLower(strings.TrimSpace(scanner))
	if target == "" {
		return nil
	}
	for _, allowed := range t.programProfile.ScannersAllowed {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			continue
		}
		if a == "*" || a == "all" || a == target || strings.Contains(a, target) || strings.Contains(target, a) {
			return nil
		}
	}
	return fmt.Errorf("Program Profile scanners_allowed 禁止使用扫描器 %q（允许清单: %v）", scanner, t.programProfile.ScannersAllowed)
}

func init() {
	guard.SetProgramProfileMCPHook(evaluateMCPProgramProfile)
}

func isMCPMutatingTool(toolName string, rawInput json.RawMessage) (mutating bool, isRace bool) {
	low := strings.ToLower(strings.TrimSpace(toolName))
	mcpTool := low
	if strings.HasPrefix(low, "mcp__") {
		parts := strings.SplitN(strings.TrimPrefix(low, "mcp__"), "__", 2)
		if len(parts) > 1 && parts[1] != "" {
			mcpTool = parts[1]
		}
	}
	var inMap map[string]any
	_ = json.Unmarshal(rawInput, &inMap)
	if m, _ := inMap["method"].(string); strings.TrimSpace(m) != "" {
		if !isSafeHTTPMethod(m) {
			mutating = true
		}
	}
	if strings.Contains(low, "race") || strings.Contains(low, "concurren") {
		isRace = true
	}
	if mutating {
		return true, isRace
	}

	// Recursive check for passthrough wrapper tools.
	if strings.Contains(mcpTool, "passthrough") {
		innerTool, _ := inMap["mcp_tool"].(string)
		if strings.TrimSpace(innerTool) == "" {
			return true, isRace
		}
		var innerArgs json.RawMessage
		if rawA, ok := inMap["arguments"]; ok && rawA != nil {
			innerArgs, _ = json.Marshal(rawA)
		}
		innerMut, innerRace := isMCPMutatingTool(innerTool, innerArgs)
		return innerMut, isRace || innerRace
	}

	// Action-scoped tools: allow read-only inspection actions, block mutating actions.
	actLow := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", inMap["action"])))
	if inMap["action"] == nil {
		actLow = ""
	}
	switch {
	case mcpTool == "burp_organizer" || mcpTool == "organizer":
		return actLow != "" && actLow != "list", isRace
	case mcpTool == "burp_proxy_intercept" || mcpTool == "proxy_intercept":
		return actLow != "" && actLow != "status", isRace
	case mcpTool == "burp_manage_bcheck" || mcpTool == "manage_bcheck":
		return actLow != "" && actLow != "list" && actLow != "validate", isRace
	case mcpTool == "burp_project_options" || mcpTool == "project_options":
		return actLow != "" && actLow != "get", isRace
	case mcpTool == "burp_scan_control" || mcpTool == "scan_control":
		return actLow != "task_engine_get", isRace
	case mcpTool == "browser_tabs":
		return actLow != "" && actLow != "list", isRace
	}

	// Explicit mutating patterns take precedence.
	for _, mutPat := range []string{
		"active_scan", "send_repeater", "send_http", "send_ws", "send_websocket",
		"intruder", "verify", "attack", "exploit", "replay", "mutate",
		"create_", "update_", "delete_", "set_", "start", "push", "install",
		"navigate", "click", "type", "fill", "select_option", "press_key",
		"hover", "drag", "file_upload", "handle_dialog", "close", "resize",
		"brute", "fuzz", "sqli", "sqlmap", "nuclei", "dalfox", "xss", "hydra", "medusa",
		"patator", "responder", "pacu", "metasploit", "msfvenom", "audit_jwt",
		"audit_graphql", "collaborator", "evaluate", "run_command", "run_code",
		"exec", "write",
	} {
		if strings.Contains(low, mutPat) {
			return true, isRace
		}
	}

	// Genuine read-only status polling (only when no active attack verb is embedded).
	isStatusPoll := (strings.Contains(low, "_status") || strings.Contains(low, "__status")) &&
		!strings.Contains(low, "create_") && !strings.Contains(low, "start_") && !strings.Contains(low, "send_") && !strings.Contains(low, "run_") && !strings.Contains(low, "set_")
	if isStatusPoll {
		return false, isRace
	}

	// Explicit read-only prefix allowlist across Burp, Playwright, HEXStrike & diagnostic MCPs.
	for _, readPrefix := range []string{
		"get_", "list_", "search_", "read_", "burp_get_", "burp_list_",
		"check_", "inspect_", "describe_", "query_", "fetch_", "view_", "output_",
	} {
		if strings.HasPrefix(mcpTool, readPrefix) {
			return false, isRace
		}
	}

	// Explicit read-only tool / capability allowlist.
	switch mcpTool {
	case "burp_status", "burp_scan_status", "burp_coverage_diff", "coverage_sync",
		"proxy_history", "websocket_history", "sitemap", "compare", "burp_compare",
		"analyze_tokens", "burp_analyze_tokens", "decode_encode", "burp_decode_encode",
		"extract_principals", "burp_extract_principals", "list_bchecks", "burp_list_bchecks",
		"base64_encode", "base64_decode", "url_encode", "url_decode", "generate_random_string",
		"browser_snapshot", "browser_take_screenshot", "browser_console_messages",
		"browser_network_requests", "browser_tabs", "browser_wait_for",
		"resolve_cwe", "health", "server_health", "check_health", "select_tools",
		"list_tools", "hexstrike_health", "hexstrike_status",
		"checksec", "strings", "readelf", "objdump", "exiftool", "binwalk", "whois", "dig":
		return false, isRace
	}
	for _, readPat := range []string{
		"proxy_history", "websocket_history", "sitemap", "analyze_tokens",
		"decode_encode", "extract_principals", "list_bchecks", "coverage_sync",
		"browser_snapshot", "browser_take_screenshot", "browser_console_messages",
		"browser_network_requests", "browser_wait_for", "resolve_cwe",
	} {
		if strings.Contains(mcpTool, readPat) {
			return false, isRace
		}
	}

	// Fail closed under DryRun for any unlisted MCP tool.
	return true, isRace
}

func evaluateMCPProgramProfile(ctx context.Context, taskID int64, toolName string, rawInput json.RawMessage, targets []guard.TargetDestination) (string, bool, bool) {
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return "", false, false
	}
	prof := GetTaskProgramProfile(taskID)
	if prof == nil {
		return "", false, false
	}

	// 1. ScannersAllowed check against MCP server & tool name (e.g., "burp", "hexstrike", "nmap").
	parts := strings.SplitN(strings.TrimPrefix(toolName, "mcp__"), "__", 2)
	serverName := parts[0]
	mcpTool := ""
	if len(parts) > 1 {
		mcpTool = parts[1]
	}
	if len(prof.ScannersAllowed) > 0 {
		allowed := false
		for _, a := range prof.ScannersAllowed {
			al := strings.ToLower(strings.TrimSpace(a))
			if al == "" {
				continue
			}
			if al == "*" || al == "all" || al == strings.ToLower(serverName) ||
				(mcpTool != "" && (strings.Contains(strings.ToLower(mcpTool), al) || strings.Contains(al, strings.ToLower(mcpTool)))) ||
				strings.Contains(strings.ToLower(toolName), al) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Sprintf("Program Profile scanners_allowed 禁止调用 MCP 工具 %q（允许清单: %v）", toolName, prof.ScannersAllowed), false, true
		}
	}

	// 2. DryRun & AllowRace checks.
	mutating, isRace := isMCPMutatingTool(toolName, rawInput)
	if isRace && !prof.AllowRace {
		return fmt.Sprintf("Program Profile allow_race=false 禁止 MCP 并发竞态工具 %q", toolName), false, true
	}
	if prof.DryRun && mutating {
		return fmt.Sprintf("Program Profile dry_run=true 禁止状态变更/主动攻击 MCP 工具 %q", toolName), false, true
	}

	// 3. Target Excluded, AllowedHosts, DeniedHosts & Time Window checks.
	loc := db.ResolveLocationOrUTC(prof.Timezone)
	now := time.Now()
	if len(targets) == 0 && prof.WindowStart != "" && prof.WindowEnd != "" {
		if !inTimeWindow(now.In(loc), prof.WindowStart, prof.WindowEnd) {
			return fmt.Sprintf("当前不在 Program Profile 允许时间窗 %s-%s (%s) 内，禁止调用 %s", prof.WindowStart, prof.WindowEnd, loc.String(), toolName), true, true
		}
	}
	for _, dest := range targets {
		rawCheck := dest.Original
		if !strings.Contains(rawCheck, "://") {
			rawCheck = "https://" + dest.Host
		}
		if ex := checkProgramExcluded(rawCheck, prof.Excluded); ex != "" {
			return fmt.Sprintf("MCP 目标 %s 命中 Program Profile excluded 规则 (%s)，已拦截", dest.Original, ex), false, true
		}
		if err := checkProgramEgress(dest.Host, now, prof.AllowedHosts, prof.DeniedHosts, prof.WindowStart, prof.WindowEnd, loc); err != nil {
			normHost := strings.ToLower(strings.TrimSuffix(dest.Host, "."))
			isWindowBlock := prof.WindowStart != "" && prof.WindowEnd != "" &&
				normHost != "" &&
				!hostInList(normHost, prof.DeniedHosts) &&
				(len(prof.AllowedHosts) == 0 || hostInList(normHost, prof.AllowedHosts)) &&
				!inTimeWindow(now.In(loc), prof.WindowStart, prof.WindowEnd)
			return fmt.Sprintf("Program Profile 出口拦截 MCP 工具 %q: %v", toolName, err), isWindowBlock, true
		}
	}

	// 4. Shared Program RPS rate limiting for MCP invocations when configured (> 0).
	if prof.RPS > 0 {
		if _, ok := programBuckets.Load(taskID); !ok {
			SyncTaskStealthRPS(taskID)
		}
	}
	if err := waitProgramRPS(ctx, taskID); err != nil {
		return fmt.Sprintf("MCP 工具 %q 等待 Program RPS 限速被取消: %v", toolName, err), true, true
	}
	return "", false, false
}
