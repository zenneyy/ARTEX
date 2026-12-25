package report

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ResolveLang determines the active report language ("en" or "zh"):
// explicit caller override wins, then finding's stored ReportLang, then ProgramProfile.EffectiveReportLanguage(),
// falling back to "zh" for legacy untagged/internal deliverables.
func ResolveLang(explicit string, p *db.ProgramProfile, findings ...*db.DBFinding) string {
	if norm, ok := db.NormalizeReportLanguage(explicit); ok && norm != "" {
		return norm
	}
	for _, f := range findings {
		if f != nil {
			if norm, ok := db.NormalizeReportLanguage(f.ReportLang); ok && norm != "" {
				return norm
			}
		}
	}
	if p != nil && !p.IsZero() {
		return p.EffectiveReportLanguage()
	}
	return db.ReportLangZH
}

type langPack struct {
	Lang                   string
	DocTitlePrefix         string
	UnnamedTask            string
	GeneratedAt            string
	TaskGoal               string
	Client                 string
	TestWindow             string
	Classification         string
	ClassificationDefault  string
	TotalFindings          string
	Summary                string
	ConfirmedFindings      string
	Assets                 string
	GoalStatus             string
	GoalsTotalMet          string
	GoalsIncompleteNote    string
	GoalMet                string
	GoalUnmet              string
	AcceptanceCriteria     string
	CoverageTitle          string
	CoverageStatsFmt       string
	CoverageColDim         string
	CoverageColType        string
	CoverageColUntested    string
	CoverageColSamples     string
	None                   string
	FindingsSection        string
	NoFindings             string
	FindingsSummaryTitle   string
	ExecSummaryHeading     string
	TargetScopeHeading     string
	PoCHeading             string
	ReproHeading           string
	EvidenceHeading        string
	TrafficContrastsSub    string
	RawExcerptsSub         string
	ScreenshotsSub         string
	ImpactHeading          string
	RootCauseHeading       string
	RemediationHeading     string
	TargetLabel            string
	MethodLabel            string
	ParamLabel             string
	PreconditionsLabel     string
	CategoryLabel          string
	AssetsAffectedLabel    string
	EvalOverviewTitle      string
	SevDistTitle           string
	ClassDistTitle         string
	AssetTypeCol           string
	CountCol               string
	SevCol                 string
	ClassCol               string
	AffectedAssetsCol      string
	ScopeMethodologyTitle  string
	TestWindowHeading      string
	TestScopeHeading       string
	MethodologyHeading     string
	MethodologyBody1       string
	MethodologyBody2       string
	FindingsDetailTitle    string
	RoadmapTitle           string
	ImmediateTitle         string
	ImmediateAdvice        string
	PlannedTitle           string
	PlannedAdvice          string
	BacklogTitle           string
	BacklogAdvice          string
	NoneInTier             string
	VulnCol                string
	StatusCol              string
	AppendixTitle          string
	AssetCol               string
	OmittedAssetsFmt       string
	RetestSectionTitle     string
	RetestLatestPrefix     string
	RetestHistoryFmt       string
	TrafficSectionTitle    string
	TrafficBindFmt         string
	StaleWarning           string
	PageFooterPrefix       string
	SearchPlaceholder      string
	AllLabel               string
	AffectedPrefix         string
	StatusPrefix           string
}

func getLangPack(lang string) langPack {
	if lang == db.ReportLangEN {
		return langPack{
			Lang:                  db.ReportLangEN,
			DocTitlePrefix:        "Security Assessment Report",
			UnnamedTask:           "Untitled Task",
			GeneratedAt:           "Generated",
			TaskGoal:              "Objective",
			Client:                "Client",
			TestWindow:            "Test Window",
			Classification:        "Classification",
			ClassificationDefault: "Confidential · Authorized Engagement Only",
			TotalFindings:         "Total Findings",
			Summary:               "Summary",
			ConfirmedFindings:     "Confirmed Findings",
			Assets:                "Assets",
			GoalStatus:            "Goal Verification",
			GoalsTotalMet:         "Goals Total: %d; Verified Met: %d",
			GoalsIncompleteNote:   " (incomplete targets recorded transparently)",
			GoalMet:               "Met",
			GoalUnmet:             "Unmet",
			AcceptanceCriteria:    "Criteria",
			CoverageTitle:         "Coverage & Exclusions",
			CoverageStatsFmt:      "In-Scope Assets: %d · Probed: %d · In Progress: %d · Confirmed Findings: %d",
			CoverageColDim:        "Untested Dimension",
			CoverageColType:       "Asset Type",
			CoverageColUntested:   "Untested Count",
			CoverageColSamples:    "Samples",
			None:                  "None",
			FindingsSection:       "Findings",
			NoFindings:            "No confirmed vulnerabilities were identified during this assessment.",
			FindingsSummaryTitle:  "Vulnerability Findings Summary",
			ExecSummaryHeading:    "## Executive Summary",
			TargetScopeHeading:    "## Target Scope & Preconditions",
			PoCHeading:            "## Proof of Concept",
			ReproHeading:          "## Step-by-Step Reproduction",
			EvidenceHeading:       "## Evidence & Annotated Traffic Artifacts",
			TrafficContrastsSub:   "### Observed Request/Response Contrasts",
			RawExcerptsSub:        "### Observed Raw Excerpts",
			ScreenshotsSub:        "### Supporting Screenshots",
			ImpactHeading:         "## Verified Security Impact",
			RootCauseHeading:      "## Root Cause Analysis",
			RemediationHeading:    "## Remediation Guidance",
			TargetLabel:           "Target URL / Component",
			MethodLabel:           "HTTP Method / Transport",
			ParamLabel:            "Controllable Input(s)",
			PreconditionsLabel:    "Required Authentication / State",
			CategoryLabel:         "Category",
			AssetsAffectedLabel:   "Affected Assets",
			EvalOverviewTitle:     "1. Assessment Overview",
			SevDistTitle:          "Severity Distribution",
			ClassDistTitle:        "Category Distribution",
			AssetTypeCol:          "Asset Type",
			CountCol:              "Count",
			SevCol:                "Severity",
			ClassCol:              "Category",
			AffectedAssetsCol:     "Assets",
			ScopeMethodologyTitle: "2. Scope & Methodology",
			TestWindowHeading:     "Test Window",
			TestScopeHeading:      "Test Scope",
			MethodologyHeading:    "Methodology",
			MethodologyBody1:      "This security assessment was conducted using the ARTEX autonomous testing platform combining reconnaissance, endpoint discovery, traffic recording, and exploit verification across authorized targets. All reported findings require reproducible request/response or command proof.",
			MethodologyBody2:      "Severity calibration strictly follows the task's configured Program Profile (CVSS v3.1 or platform VRT priorities). See Section 4 for prioritized remediation guidance.",
			FindingsDetailTitle:   "3. Vulnerability Findings",
			RoadmapTitle:          "4. Remediation Roadmap",
			ImmediateTitle:        "Immediate Action (Recommended within 7 days)",
			ImmediateAdvice:       "Directly exploitable or high-impact risks; prioritize code fixes and interim containment (WAF/ACL hardening).",
			PlannedTitle:          "Planned Remediation (Recommended within 30 days)",
			PlannedAdvice:         "Conditional or medium-impact weaknesses; schedule in the next engineering sprint and verify via retest.",
			BacklogTitle:          "Scheduled Hardening",
			BacklogAdvice:         "Low-severity weaknesses and defense-in-depth hardening.",
			NoneInTier:            "None in this tier.",
			VulnCol:               "Finding",
			StatusCol:             "Status",
			AppendixTitle:         "Appendix A. In-Scope Asset Inventory",
			AssetCol:              "Asset",
			OmittedAssetsFmt:      "(%d additional items omitted; view full inventory in the platform.)",
			RetestSectionTitle:    "Retest Verification",
			RetestLatestPrefix:    "Latest Retest",
			RetestHistoryFmt:      "%d historical retest runs recorded.",
			TrafficSectionTitle:   "Observed HTTP Exchanges",
			TrafficBindFmt:        "Evidence v%d · %d recorded exchange(s)",
			StaleWarning:          "Evidence updated after report draft; review before submission.",
			PageFooterPrefix:      "ARTEX Security Report",
			SearchPlaceholder:     "Search findings, assets, endpoints...",
			AllLabel:              "All",
			AffectedPrefix:        "Affected Assets",
			StatusPrefix:          "Status",
		}
	}
	return langPack{
		Lang:                  db.ReportLangZH,
		DocTitlePrefix:        "渗透测试报告",
		UnnamedTask:           "未命名任务",
		GeneratedAt:           "生成时间",
		TaskGoal:              "任务目标",
		Client:                "委托方",
		TestWindow:            "测试窗口",
		Classification:        "密级",
		ClassificationDefault: "内部资料 · 仅限授权方",
		TotalFindings:         "总发现",
		Summary:               "摘要",
		ConfirmedFindings:     "确认发现",
		Assets:                "资产",
		GoalStatus:            "目标达成情况",
		GoalsTotalMet:         "目标总数：%d；已证明达成：%d",
		GoalsIncompleteNote:   "（未全部达成，任务按「未完成」记录）",
		GoalMet:               "已达成",
		GoalUnmet:             "未达成",
		AcceptanceCriteria:    "验收标准",
		CoverageTitle:         "覆盖与排除",
		CoverageStatsFmt:      "范围内资产 %d 个，已触达 %d 个，进行中 %d 个，确认漏洞 %d 个。",
		CoverageColDim:        "未测维度",
		CoverageColType:       "资产类型",
		CoverageColUntested:   "未测数量",
		CoverageColSamples:    "样本",
		None:                  "无",
		FindingsSection:       "漏洞明细",
		NoFindings:            "本次未确认漏洞。",
		FindingsSummaryTitle:  "漏洞发现汇总报告",
		ExecSummaryHeading:    "## 漏洞概述",
		TargetScopeHeading:    "## 目标范围与前置条件",
		PoCHeading:            "## 快速验证 PoC",
		ReproHeading:          "## 分步复现步骤",
		EvidenceHeading:       "## 实证证据与请求对照",
		TrafficContrastsSub:   "### 请求对照序列",
		RawExcerptsSub:        "### 原始报文与输出摘录",
		ScreenshotsSub:        "### 辅助截图附件",
		ImpactHeading:         "## 已证实影响与危害",
		RootCauseHeading:      "## 根因分析",
		RemediationHeading:    "## 修复建议",
		TargetLabel:           "目标 URL / 组件",
		MethodLabel:           "请求方法 / 协议",
		ParamLabel:            "可控输入参数",
		PreconditionsLabel:    "前置权限与环境",
		CategoryLabel:         "类别",
		AssetsAffectedLabel:   "影响资产",
		EvalOverviewTitle:     "一、评估概览",
		SevDistTitle:          "漏洞严重度分布",
		ClassDistTitle:        "漏洞类别分布",
		AssetTypeCol:          "资产类型",
		CountCol:              "数量",
		SevCol:                "严重度",
		ClassCol:              "漏洞类别",
		AffectedAssetsCol:     "涉及资产数",
		ScopeMethodologyTitle: "二、测试范围与方法论",
		TestWindowHeading:     "测试窗口",
		TestScopeHeading:      "测试范围",
		MethodologyHeading:    "方法论",
		MethodologyBody1:      "本次评估由 AI 多 Agent 自主渗透平台 ARTEX 执行：规划 Agent 依据目标与资产态势派发探测意图，执行 Agent 以真实工具与流量代理完成侦察、漏洞验证与利用留痕；漏洞结论均要求可复现证据支撑。",
		MethodologyBody2:      "严重度与分类严格遵循任务所配置的平台规范（CVSS v3.1 或 Bugcrowd VRT 优先级体系）；修复优先级建议见第四章。",
		FindingsDetailTitle:   "三、漏洞明细",
		RoadmapTitle:          "四、修复优先级路线图",
		ImmediateTitle:        "立即整改(建议 7 天内)",
		ImmediateAdvice:       "存在被直接利用/造成数据泄露风险，建议立即安排修复并临时缓解(WAF 规则/下线/访问控制收紧)。",
		PlannedTitle:          "近期计划(建议 30 天内)",
		PlannedAdvice:         "需特定条件利用或影响有限，纳入常规迭代修复，修复后走复测验证。",
		BacklogTitle:          "择机安排",
		BacklogAdvice:         "风险较低或为加固建议，随版本迭代处理；涉及配置类项目可先行调整。",
		NoneInTier:            "本档暂无。",
		VulnCol:               "漏洞",
		StatusCol:             "当前状态",
		AppendixTitle:         "附录 A 资产清单",
		AssetCol:              "资产",
		OmittedAssetsFmt:      "（其余 %d 条略，可在平台「资产」页查看全部。）",
		RetestSectionTitle:    "复测记录",
		RetestLatestPrefix:    "最近复测",
		RetestHistoryFmt:      "历史复测共 %d 次（可在平台「发现 → 复测」查看全过程）。",
		TrafficSectionTitle:   "请求对照证据",
		TrafficBindFmt:        "证据版本：%d；绑定数量：%d。",
		StaleWarning:          "证据已变更，详细报告待更新。",
		PageFooterPrefix:      "ARTEX",
		SearchPlaceholder:     "搜索漏洞名称、资产、PoC...",
		AllLabel:              "全部",
		AffectedPrefix:        "影响资产",
		StatusPrefix:          "状态",
	}
}

func severityLabel(sev, lang string) string {
	if lang == db.ReportLangEN {
		switch strings.ToLower(strings.TrimSpace(sev)) {
		case "exceptional":
			return "Exceptional"
		case "critical":
			return "Critical"
		case "high":
			return "High"
		case "medium":
			return "Medium"
		case "low":
			return "Low"
		case "info", "informative", "none":
			return "Informational"
		default:
			return strings.ToUpper(nz(sev, "INFO"))
		}
	}
	return SeverityCN(sev)
}

func assetTypeLabel(ty, lang string) string {
	if lang == db.ReportLangEN {
		switch ty {
		case "root_domain":
			return "Root Domain"
		case "subdomain":
			return "Subdomain"
		case "ip":
			return "IP"
		case "service":
			return "Service"
		case "endpoint":
			return "Endpoint"
		case "app":
			return "Application"
		case "domain":
			return "Domain"
		case "url":
			return "URL"
		default:
			return ty
		}
	}
	return assetTypeCN(ty)
}

func triageStatusLabel(s, lang string) string {
	if lang == db.ReportLangEN {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "pending":
			return "Pending"
		case "in_progress":
			return "In Progress"
		case "confirmed":
			return "Confirmed"
		case "resolved":
			return "Resolved"
		case "fixed":
			return "Fixed"
		case "false_positive":
			return "False Positive"
		case "ignored":
			return "Ignored"
		case "duplicate":
			return "Duplicate"
		case "risk_accepted":
			return "Risk Accepted"
		default:
			return nz(s, "-")
		}
	}
	return statusCN(s)
}

func trafficRoleLabel(role, lang string) string {
	if lang == db.ReportLangEN {
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "baseline":
			return "Baseline Control"
		case "proof":
			return "Exploit Proof"
		case "verification":
			return "Repeatability Verification"
		case "supporting":
			return "Supporting Context"
		default:
			return nz(role, "-")
		}
	}
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "baseline":
		return "正常对照"
	case "proof":
		return "漏洞证明"
	case "verification":
		return "补充验证"
	case "supporting":
		return "辅助证据"
	default:
		return nz(role, "-")
	}
}

func retestVerdictLabel(v, lang string) string {
	if lang == db.ReportLangEN {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "reproduced":
			return "Reproduced"
		case "fixed":
			return "Fixed"
		case "inconclusive":
			return "Inconclusive"
		default:
			return nz(v, "-")
		}
	}
	return retestVerdictCN(v)
}
