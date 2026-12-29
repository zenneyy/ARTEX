package report

// 报告导出的 docx 组装:任务总报告 + 单漏洞报告。
// 数据从 findings 表(ListFindingsForExport/GetFinding,含 report 正文与证据)来,
// 这里只负责排版;内置模板的两套版式见 BuildTaskDocx / BuildFindingDocx。

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TaskDocxInput configures full task report rendering (DOCX / HTML / PDF).
type TaskDocxInput struct {
	TaskID           int64
	Title            string
	Goal             string
	GeneratedAt      time.Time
	AssetCounts      map[string]int
	Findings         []*db.DBFinding
	Goals            []GoalLine
	AssetNames       map[int64]string
	ArtifactNames    map[int64]string
	Retests          map[int64][]*db.FindingRetest
	Customer         string
	TestWindow       string
	AppendixAssets   map[string][]string
	AppendixAssetCap int // 0 = unbounded (default, non-destructive); >0 caps appendix items per asset type
	PDFBodyMaxChars  int // 0 = unbounded (default, non-destructive); >0 caps per-finding body chars in PDF
	Classification   string
	PageHeader       string
	ArtifactImage    func(id int64) (data []byte, caption string, ok bool)
	Coverage         *CoverageSection
	ProgramProfile   *db.ProgramProfile
	Lang             string
}

func sevRankKey(f *db.DBFinding) int {
	if f == nil {
		return 7
	}
	return severityRank(f.Severity)
}

// BuildTaskDocx 渲染任务总报告:
// 封面页（居中标题/委托方/密级/日期）→ 目录页（TOC 字段）→ 一、评估概览 →
// 二、测试范围与方法论 → 三、漏洞明细（按类别折叠分组+着色+复测+流量证据）→
// 四、修复优先级路线图 → 附录 A 资产清单。
// 同类漏洞×多主机的重复上报在类别层折叠呈现。
func BuildTaskDocx(in TaskDocxInput) *Docx {
	lang := ResolveLang(in.Lang, in.ProgramProfile, in.Findings...)
	lp := getLangPack(lang)

	d := NewDocx()
	d.SetLang(lang)
	embedGongwenFonts(d)
	d.SetArtifactImageResolver(in.ArtifactImage)
	if in.PageHeader != "" {
		d.SetHeaderText(in.PageHeader)
	} else {
		d.SetHeaderText(lp.DocTitlePrefix + " — " + nz(in.Title, lp.UnnamedTask))
	}

	// Cover Page
	for i := 0; i < 6; i++ {
		d.CoverLine("", 0, false)
	}
	d.CoverLine(nz(in.Title, lp.DocTitlePrefix), 52, true)
	d.CoverLine("", 0, false)
	if in.Customer != "" {
		d.CoverLine(lp.Client+":"+in.Customer, 28, false)
	}
	classification := in.Classification
	if classification == "" {
		classification = lp.ClassificationDefault
	}
	d.CoverLine(classification, 24, false)
	d.CoverLine("", 0, false)
	d.CoverLine(lp.GeneratedAt+":"+FormatTimeUTC(in.GeneratedAt), 24, false)
	excepN := countSev(in.Findings, "exceptional")
	if lang == db.ReportLangEN {
		excepPrefix := ""
		if excepN > 0 {
			excepPrefix = fmt.Sprintf("Exceptional %d / ", excepN)
		}
		d.CoverLine(fmt.Sprintf("%s: %d (%sCritical %d / High %d / Medium %d / Low %d)",
			lp.TotalFindings, len(in.Findings), excepPrefix, countSev(in.Findings, "critical"), countSev(in.Findings, "high"),
			countSev(in.Findings, "medium"), countSev(in.Findings, "low")), 24, false)
	} else {
		excepPrefix := ""
		if excepN > 0 {
			excepPrefix = fmt.Sprintf("超危 %d / ", excepN)
		}
		d.CoverLine(fmt.Sprintf("漏洞总数:%d(%s严重 %d / 高危 %d / 中危 %d / 低危 %d)",
			len(in.Findings), excepPrefix, countSev(in.Findings, "critical"), countSev(in.Findings, "high"),
			countSev(in.Findings, "medium"), countSev(in.Findings, "low")), 24, false)
	}
	d.PageBreak()

	// Table of Contents
	d.TOC()
	d.PageBreak()

	// Section 1: Assessment Overview
	d.H1(lp.EvalOverviewTitle)
	if len(in.AssetCounts) > 0 {
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		rows := make([][]string, 0, len(types))
		total := 0
		for _, ty := range types {
			rows = append(rows, []string{assetTypeLabel(ty, lang), fmt.Sprint(in.AssetCounts[ty])})
			total += in.AssetCounts[ty]
		}
		d.Table([]string{lp.AssetTypeCol, lp.CountCol}, rows)
		if lang == db.ReportLangEN {
			d.P(fmt.Sprintf("Total Assets: %d", total))
		} else {
			d.P(fmt.Sprintf("资产合计:%d", total))
		}
	}
	d.H2(lp.SevDistTitle)
	rows := make([][]string, 0, 6)
	fills := make([]string, 0, 6)
	for _, sev := range []string{"exceptional", "critical", "high", "medium", "low", "info"} {
		n := countSev(in.Findings, sev)
		if n > 0 {
			rows = append(rows, []string{severityLabel(sev, lang), fmt.Sprint(n)})
			fills = append(fills, SeverityHexSoft(sev))
		}
	}
	d.TableFills([]string{lp.SevCol, lp.CountCol}, rows, fills)

	if groups := groupByClassLang(in.Findings, lang); len(groups) > 0 {
		d.H2(lp.ClassDistTitle)
		rows := make([][]string, 0, len(groups))
		for _, g := range groups {
			rows = append(rows, []string{g.class, fmt.Sprint(len(g.items)), fmt.Sprint(len(g.assets))})
		}
		d.Table([]string{lp.ClassCol, lp.CountCol, lp.AffectedAssetsCol}, rows)
	}
	d.PageBreak()

	// Section 2: Scope & Methodology
	d.H1(lp.ScopeMethodologyTitle)
	if in.Goal != "" {
		d.H2(lp.TaskGoal)
		d.P(in.Goal)
	}
	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		d.H2(lp.GoalStatus)
		d.P(fmt.Sprintf(lp.GoalsTotalMet, total, met) + func() string {
			if met < total {
				return lp.GoalsIncompleteNote
			}
			return ""
		}())
		rows := make([][]string, 0, len(in.Goals))
		for _, g := range in.Goals {
			state := lp.GoalUnmet
			if g.Met() {
				state = lp.GoalMet
			}
			rows = append(rows, []string{g.Text, state, nz(g.Criteria, "—")})
		}
		if lang == db.ReportLangEN {
			d.Table([]string{"Objective", lp.StatusCol, lp.AcceptanceCriteria}, rows)
		} else {
			d.Table([]string{"目标", "状态", "验收标准"}, rows)
		}
	}
	d.H2(lp.TestWindowHeading)
	if in.TestWindow != "" {
		d.P(lp.TestWindow + ":" + in.TestWindow)
	}
	d.P(lp.GeneratedAt + ":" + FormatTimeUTC(in.GeneratedAt))
	if c := in.Coverage; c != nil {
		d.H2(lp.CoverageTitle)
		d.P(fmt.Sprintf(lp.CoverageStatsFmt, c.Assets, c.Tested, c.InProgress, c.Findings))
		if len(c.Rows) > 0 {
			rows := make([][]string, 0, len(c.Rows))
			for _, r := range c.Rows {
				rows = append(rows, []string{r.Dimension, assetTypeLabel(r.AssetType, lang), fmt.Sprint(r.Untested), nz(r.Samples, "—")})
			}
			d.Table([]string{lp.CoverageColDim, lp.CoverageColType, lp.CoverageColUntested, lp.CoverageColSamples}, rows)
		}
		if c.Note != "" {
			d.P(c.Note)
		}
	}
	if len(in.AssetCounts) > 0 {
		d.H2(lp.TestScopeHeading)
		if lang == db.ReportLangEN {
			d.P("Assets covered in this assessment (see Appendix A for inventory):")
		} else {
			d.P("本次测试覆盖以下资产类型（明细见附录 A）:")
		}
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		parts := make([]string, 0, len(types))
		for _, ty := range types {
			parts = append(parts, fmt.Sprintf("%s ×%d", assetTypeLabel(ty, lang), in.AssetCounts[ty]))
		}
		sep := "；"
		if lang == db.ReportLangEN {
			sep = "; "
		}
		d.Bullet(strings.Join(parts, sep))
	}
	d.H2(lp.MethodologyHeading)
	d.P(lp.MethodologyBody1)
	d.P(lp.MethodologyBody2)
	d.PageBreak()

	// Section 3: Vulnerability Findings
	d.H1(lp.FindingsDetailTitle)
	isBounty := in.ProgramProfile != nil && in.ProgramProfile.IsBountyPlatform()
	groups := groupByClassLang(in.Findings, lang)
	for gi, g := range groups {
		if lang == db.ReportLangEN {
			d.H2(fmt.Sprintf("3.%d %s (%d)", gi+1, g.class, len(g.items)))
		} else {
			d.H2(fmt.Sprintf("3.%d %s(共 %d 条)", gi+1, g.class, len(g.items)))
		}
		for fi, f := range g.items {
			itemLang := lang
			if in.Lang == "" {
				itemLang = ResolveLang("", in.ProgramProfile, f)
			}
			itemLP := getLangPack(itemLang)
			if hex := SeverityHex(f.Severity); hex != "" {
				d.headingColored(fmt.Sprintf("3.%d.%d [%s] %s", gi+1, fi+1, severityLabel(f.Severity, itemLang), findingTitle(f)), 3, hex)
			} else {
				d.H3(fmt.Sprintf("3.%d.%d [%s] %s", gi+1, fi+1, severityLabel(f.Severity, itemLang), findingTitle(f)))
			}
			d.P(fmt.Sprintf("%s:%s", itemLP.CategoryLabel, nz(f.VulnClass, itemLP.None)))
			if len(f.AssetIDs) > 0 {
				d.P(fmt.Sprintf("%s:%s", itemLP.AssetsAffectedLabel, assetNames(f.AssetIDs, in.AssetNames)))
			}
			if itemLang == db.ReportLangEN {
				d.P(fmt.Sprintf("Discovered:%s · Worker:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
			} else {
				d.P(fmt.Sprintf("发现时间:%s · 发现者:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
			}
			cleanBody := RenderCleanFindingBodyPreservingArtifacts(f, in.ArtifactNames, itemLang)
			if cleanBody != "" {
				writeMarkdownishWithContext(d, cleanBody, itemLang, in.ArtifactNames)
			}
			if strings.TrimSpace(f.Report) == "" {
				writeTrafficEvidenceDocxLang(d, f, itemLang)
			}
			if !isBounty {
				writeRetestDocxLang(d, f, in.Retests, itemLang)
			}
			d.P("")
		}
	}
	d.PageBreak()

	// Section 4: Remediation Roadmap
	d.H1(lp.RoadmapTitle)
	writeRemediationRoadmapLang(d, in.Findings, lang)

	// Appendix A: Asset Inventory
	if len(in.AppendixAssets) > 0 {
		d.PageBreak()
		d.H1(lp.AppendixTitle)
		types := make([]string, 0, len(in.AppendixAssets))
		for k := range in.AppendixAssets {
			types = append(types, k)
		}
		sort.Strings(types)
		appendixCap := in.AppendixAssetCap
		for _, ty := range types {
			names := in.AppendixAssets[ty]
			if len(names) == 0 {
				continue
			}
			if lang == db.ReportLangEN {
				d.H2(assetTypeLabel(ty, lang) + fmt.Sprintf(" (%d)", len(names)))
			} else {
				d.H2(assetTypeLabel(ty, lang) + fmt.Sprintf("(共 %d)", len(names)))
			}
			shown := names
			if appendixCap > 0 && len(shown) > appendixCap {
				shown = shown[:appendixCap]
			}
			rows := make([][]string, 0, len(shown))
			for i, n := range shown {
				rows = append(rows, []string{fmt.Sprint(i + 1), n})
			}
			d.Table([]string{"#", lp.AssetCol}, rows)
			if appendixCap > 0 && len(names) > appendixCap {
				d.P(fmt.Sprintf(lp.OmittedAssetsFmt, len(names)-appendixCap))
			}
		}
	}
	return d
}

func writeRemediationRoadmapLang(d *Docx, fs []*db.DBFinding, lang string) {
	lp := getLangPack(lang)
	tiers := []struct {
		title  string
		sevs   []string
		advice string
	}{
		{lp.ImmediateTitle, []string{"exceptional", "critical", "high"}, lp.ImmediateAdvice},
		{lp.PlannedTitle, []string{"medium"}, lp.PlannedAdvice},
		{lp.BacklogTitle, []string{"low", "info", "informative", "none"}, lp.BacklogAdvice},
	}
	for _, tier := range tiers {
		var items []*db.DBFinding
		for _, f := range fs {
			for _, s := range tier.sevs {
				if strings.EqualFold(f.Severity, s) {
					items = append(items, f)
					break
				}
			}
		}
		d.H2(tier.title)
		if len(items) == 0 {
			d.P(lp.NoneInTier)
			continue
		}
		d.P(tier.advice)
		sort.SliceStable(items, func(i, j int) bool { return sevRankKey(items[i]) < sevRankKey(items[j]) })
		rows := make([][]string, 0, len(items))
		for i, f := range items {
			rows = append(rows, []string{fmt.Sprint(i + 1), findingTitle(f), severityLabel(f.Severity, lang), triageStatusLabel(f.Status, lang)})
		}
		d.TableFills([]string{"#", lp.VulnCol, lp.SevCol, lp.StatusCol}, rows, nil)
	}
}

// statusCN 分拣状态中文（路线图表用）。
func statusCN(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending":
		return "待处理"
	case "in_progress":
		return "处理中"
	case "confirmed":
		return "已确认"
	case "resolved":
		return "已处理"
	case "fixed":
		return "已修复"
	case "false_positive":
		return "误报"
	case "ignored":
		return "忽略"
	case "duplicate":
		return "重复"
	case "risk_accepted":
		return "风险接受"
	default:
		return nz(s, "-")
	}
}

// assetNames 资产 id 列表 → 可读名（A8）。缺映射的回退 "id:N"。
func assetNames(ids []int64, names map[int64]string) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if n, ok := names[id]; ok && strings.TrimSpace(n) != "" {
			parts = append(parts, n)
			continue
		}
		parts = append(parts, fmt.Sprintf("id:%d", id))
	}
	return strings.Join(parts, ", ")
}

// retestVerdictCN 复测结论中文（A9）。
func retestVerdictCN(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "reproduced":
		return "已复现"
	case "fixed":
		return "已修复"
	case "inconclusive":
		return "无法定论"
	default:
		return nz(v, "-")
	}
}

func retestDetailText(rt *db.FindingRetest) string {
	if rt == nil {
		return ""
	}
	summary := strings.TrimSpace(rt.Summary)
	notes := strings.TrimSpace(rt.Notes)
	switch {
	case summary != "" && notes != "" && summary != notes:
		return summary + " — " + notes
	case summary != "":
		return summary
	default:
		return notes
	}
}

func writeRetestDocxLang(d *Docx, f *db.DBFinding, retests map[int64][]*db.FindingRetest, lang string) {
	rs := retests[f.ID]
	if len(rs) == 0 {
		return
	}
	lp := getLangPack(lang)
	latest := rs[0]
	d.H4(lp.RetestSectionTitle)
	line := fmt.Sprintf("%s:%s · %s", lp.RetestLatestPrefix, retestVerdictLabel(latest.Verdict, lang), FormatTimeUTC(latest.CreatedAt))
	if detail := retestDetailText(latest); detail != "" {
		line += " · " + detail
	}
	d.P(line)
	if len(rs) > 1 {
		d.P(fmt.Sprintf(lp.RetestHistoryFmt, len(rs)))
	}
}

func writeTrafficEvidenceDocxLang(d *Docx, f *db.DBFinding, lang string) {
	if len(f.TrafficBindings) == 0 {
		return
	}
	lp := getLangPack(lang)
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	d.H4(lp.TrafficSectionTitle)
	d.P(fmt.Sprintf(lp.TrafficBindFmt, f.EvidenceVersion, len(f.TrafficBindings)))
	if stale {
		d.P("⚠ " + lp.StaleWarning)
	}
	for i, b := range f.TrafficBindings {
		if lang == db.ReportLangEN {
			d.P(fmt.Sprintf("%d. Evidence #%d · %s — %s %s · Status %d",
				i+1, b.ID, trafficRoleLabel(b.Role, lang), nz(b.Snapshot.Method, "GET"), b.Snapshot.URL, b.Snapshot.Status))
		} else {
			d.P(fmt.Sprintf("%d. 证据 #%d · %s — %s %s · 状态码 %d",
				i+1, b.ID, trafficRoleLabel(b.Role, lang), nz(b.Snapshot.Method, "GET"), b.Snapshot.URL, b.Snapshot.Status))
		}
		if n := strings.TrimSpace(b.Note); n != "" {
			if lang == db.ReportLangEN {
				d.PRich("   Note: " + n)
			} else {
				d.PRich("   说明:" + n)
			}
		}
		if h := strings.TrimSpace(b.Snapshot.ReqHead); h != "" {
			if lang == db.ReportLangEN {
				d.P("Request Headers:")
			} else {
				d.P("请求头:")
			}
			d.Code(h)
		}
		if h := strings.TrimSpace(b.Snapshot.RespHead); h != "" {
			if lang == db.ReportLangEN {
				d.P("Response Headers:")
			} else {
				d.P("响应头:")
			}
			d.Code(h)
		}
	}
}

// classGroup 同一漏洞类别的发现聚合(含去重资产集合)。
// 归一用 db.NormalizeVulnClass:写入层已归一新记录,历史变体(SQLi vs 注入)
// 在读取侧同样折叠,总报告不因旧数据开天窗。
type classGroup struct {
	class  string
	items  []*db.DBFinding
	assets map[int64]struct{}
}

func groupByClass(fs []*db.DBFinding) []classGroup {
	return groupByClassLang(fs, db.ReportLangZH)
}

func groupByClassLang(fs []*db.DBFinding, lang string) []classGroup {
	idx := map[string]*classGroup{}
	var order []string
	for _, f := range fs {
		c := db.NormalizeVulnClass(f.VulnClass)
		if c == "" {
			if lang == db.ReportLangEN {
				c = "Uncategorized"
			} else {
				c = "未分类"
			}
		}
		g, ok := idx[c]
		if !ok {
			g = &classGroup{class: c, assets: map[int64]struct{}{}}
			idx[c] = g
			order = append(order, c)
		}
		g.items = append(g.items, f)
		for _, a := range f.AssetIDs {
			g.assets[a] = struct{}{}
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		gi, gj := idx[order[i]], idx[order[j]]
		// 条数降序,同条数按类别名字典序保证稳定
		if len(gi.items) != len(gj.items) {
			return len(gi.items) > len(gj.items)
		}
		return gi.class < gj.class
	})
	out := make([]classGroup, 0, len(order))
	for _, c := range order {
		g := idx[c]
		sort.SliceStable(g.items, func(i, j int) bool { return sevRankKey(g.items[i]) < sevRankKey(g.items[j]) })
		out = append(out, *g)
	}
	return out
}

// FindingDocxInput configures single-finding DOCX/HTML/PDF deliverable generation.
type FindingDocxInput struct {
	Finding        *db.DBFinding
	ArtifactImage  func(id int64) (data []byte, caption string, ok bool)
	GeneratedAt    time.Time
	AssetNameMap   map[int64]string
	ArtifactNames  map[int64]string
	Retests        []*db.FindingRetest
	Customer       string
	Classification string
	ProgramProfile *db.ProgramProfile
	Lang           string
}

// BuildFindingDocx renders a standalone single-finding DOCX report in EN or ZH.
func BuildFindingDocx(in FindingDocxInput) *Docx {
	f := in.Finding
	lang := ResolveLang(in.Lang, in.ProgramProfile, f)
	lp := getLangPack(lang)
	isBounty := in.ProgramProfile != nil && in.ProgramProfile.IsBountyPlatform()

	generatedAt := in.GeneratedAt
	d := NewDocx()
	d.SetLang(lang)
	embedGongwenFonts(d)
	d.SetArtifactImageResolver(in.ArtifactImage)
	d.SetHeaderText(lp.DocTitlePrefix + " — " + findingTitle(f))

	// Cover Page
	for i := 0; i < 6; i++ {
		d.CoverLine("", 0, false)
	}
	if hex := SeverityHex(f.Severity); hex != "" {
		d.CoverLineColored(fmt.Sprintf("[%s] %s", severityLabel(f.Severity, lang), findingTitle(f)), 44, hex, true)
	} else {
		d.CoverLine(fmt.Sprintf("[%s] %s", severityLabel(f.Severity, lang), findingTitle(f)), 44, true)
	}
	d.CoverLine("", 0, false)
	if in.Customer != "" {
		d.CoverLine(lp.Client+":"+in.Customer, 28, false)
	}
	classification := in.Classification
	if classification == "" {
		classification = lp.ClassificationDefault
	}
	d.CoverLine(classification, 24, false)
	d.CoverLine("", 0, false)
	d.CoverLine(lp.GeneratedAt+":"+FormatTimeUTC(generatedAt), 24, false)
	d.PageBreak()

	// TOC
	d.TOC()
	d.PageBreak()

	d.P(fmt.Sprintf("%s:%s · %s:%s · %s:%s",
		lp.CategoryLabel, nz(f.VulnClass, lp.None),
		lp.SevCol, severityLabel(f.Severity, lang),
		lp.StatusCol, triageStatusLabel(f.Status, lang)))
	if len(f.AssetIDs) > 0 {
		d.P(fmt.Sprintf("%s:%s", lp.AssetsAffectedLabel, assetNames(f.AssetIDs, in.AssetNameMap)))
	}
	if lang == db.ReportLangEN {
		d.P(fmt.Sprintf("Discovered:%s · Worker:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
	} else {
		d.P(fmt.Sprintf("发现时间:%s · 发现者:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
	}
	cleanBody := RenderCleanFindingBodyPreservingArtifacts(f, in.ArtifactNames, lang)
	if cleanBody != "" {
		writeMarkdownishWithContext(d, cleanBody, lang, in.ArtifactNames)
	}
	if strings.TrimSpace(f.Report) == "" {
		writeTrafficEvidenceDocxLang(d, f, lang)
	}
	if !isBounty && len(in.Retests) > 0 {
		writeRetestDocxLang(d, f, map[int64][]*db.FindingRetest{f.ID: in.Retests}, lang)
	}
	return d
}

// writeMarkdownish 把 finding.report 的 Markdown 排进 Word（A5 富渲染）：
// - '# '/'## '/'### ' → H3/H4/H4（漏洞标题已是 H3，正文小节不再压平）
// - '- '/'* ' → 项目符号（numbering.xml 修复后真实渲染）
// - '```' 围栏 → 代码块
// - '| |' 表格块 → 真 OOXML 表格（第二行分隔行自动剔除）
// - '**加粗**' → 富文本 run（段落与列表项都支持）
// 其余按段落。不追求 Markdown 完整性——报告正文是模型产物，覆盖常用子集即可。
func writeMarkdownish(d *Docx, md string) {
	writeMarkdownishWithContext(d, md, d.lang, nil)
}

func writeMarkdownishWithContext(d *Docx, md, lang string, artifactNames map[int64]string) {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inCode := false
	// 表格块收集：连续的 | 开头行
	var tableBuf []string
	flushTable := func() {
		if len(tableBuf) == 0 {
			return
		}
		rows := make([][]string, 0, len(tableBuf))
		for _, ln := range tableBuf {
			cells := splitMarkdownRow(ln)
			if isTableSeparator(cells) {
				continue // |---|---| 分隔行
			}
			rows = append(rows, cells)
		}
		if len(rows) > 0 {
			header := rows[0]
			body := rows[1:]
			if len(body) == 0 {
				// 只有表头一行的退化表格按普通段落打出来
				d.P(strings.Join(header, " | "))
			} else {
				d.Table(header, body)
			}
		}
		tableBuf = tableBuf[:0]
	}
	// 围栏代码块收集：整块一个 Code 段落（行间 w:br）——逐行成段会让长
	// JSON/curl 被拆成几十个独立段落堆成一片（v0.4.1）。
	var codeBuf []string
	flushCode := func() {
		if len(codeBuf) > 0 {
			d.Code(strings.Join(codeBuf, "\n"))
			codeBuf = codeBuf[:0]
		}
	}
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "```") {
			flushTable()
			flushCode()
			inCode = !inCode
			continue
		}
		if inCode {
			codeBuf = append(codeBuf, ln)
			continue
		}
		if strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") {
			tableBuf = append(tableBuf, trimmed)
			continue
		}
		flushTable()
		// 证据附件图片：![说明](artifact:<id>) → 内嵌截图 + 图注（v0.5.0）。
		if artRe.MatchString(trimmed) {
			m := artRe.FindStringSubmatch(trimmed)
			alt, rawID := strings.TrimSpace(m[1]), m[2]
			id, _ := strconv.ParseInt(rawID, 10, 64)
			inserted := false
			if id > 0 && d.artifactImage != nil {
				if data, caption, ok := d.artifactImage(id); ok {
					if caption == "" {
						caption = alt
					}
					inserted = d.Image(data, caption)
				}
			}
			if !inserted {
				// 附件缺失/非图片/环境不支持：降级成一行说明，不中断报告。
				label := alt
				if label == "" && id > 0 && artifactNames != nil {
					label = strings.TrimSpace(artifactNames[id])
				}
				if lang == db.ReportLangEN {
					if label == "" {
						label = fmt.Sprintf("artifact:%d", id)
					}
					d.P(fmt.Sprintf("(Evidence image: %s — attachment missing or non-embeddable)", label))
				} else {
					d.P("（证据图片：" + label + "，附件缺失或不可嵌入）")
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "### "):
			d.H4(strings.TrimPrefix(trimmed, "### "))
		case strings.HasPrefix(trimmed, "## "):
			// 公文二级标题：楷体三号（v0.4.3 对齐参考件）
			d.Kai2(strings.TrimPrefix(trimmed, "## "))
		case strings.HasPrefix(trimmed, "# "):
			// 公文一级标题：黑体三号（v0.4.3 对齐参考件）
			d.Hei1(strings.TrimPrefix(trimmed, "# "))
		case strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* "):
			// 嵌套列表：行首每 2 个空格一级（reporter 常写二级清单），ilvl 交给
			// numbering.xml 的多级定义；压平会让层级关系全丢（v0.4.0）。
			indent := len(ln) - len(strings.TrimLeft(ln, " 	"))
			lvl := indent / 2
			if lvl > 2 {
				lvl = 2
			}
			fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:numPr><w:ilvl w:val="%d"/><w:numId w:val="1"/></w:numPr><w:ind w:firstLine="0" w:left="%d"/><w:jc w:val="both"/></w:pPr>`, lvl, 720+lvl*360)
			d.buf.WriteString(runsXML(parseRich(strings.TrimPrefix(strings.TrimPrefix(trimmed, "- "), "* "))))
			d.buf.WriteString(`</w:p>`)
		case trimmed == "":
			// 段间空行,段落间距已由样式给,跳过
		default:
			// 公文序号标题识别（v0.4.3 对齐参考件）：reporter 正文里常出现
			// 「一、排查经过」（黑体一级）与「（一）现场证据采集。」（楷体二级），
			// 短行按标题排版，长行仍按正文（避免误伤带内容的段落）。
			if gongwenHeiRe.MatchString(trimmed) && len([]rune(trimmed)) <= 40 {
				d.Hei1(trimmed)
				continue
			}
			if gongwenKaiRe.MatchString(trimmed) && len([]rune(trimmed)) <= 30 {
				d.Kai2(trimmed)
				continue
			}
			d.PRich(trimmed)
		}
	}
	flushTable()
	flushCode()
}

// 公文序号标题识别：一、/二、… 开头（黑体一级）、（一）/（二）… 开头（楷体二级）。
// 只对【整行短语】生效——带正文内容的段落不误伤。
var (
	gongwenHeiRe = regexp.MustCompile(`^[一二三四五六七八九十]{1,3}、`)
	gongwenKaiRe = regexp.MustCompile(`^（[一二三四五六七八九十]{1,3}）`)
	// artRe 匹配报告里的证据图片引用：![说明](artifact:12)
	artRe = regexp.MustCompile(`^!\[(.*?)\]\(artifact:(\d+)\)$`)
)

// splitMarkdownRow 拆一行 | a | b | → [a, b]。
func splitMarkdownRow(ln string) []string {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ln), "|"), "|")
	parts := strings.Split(trimmed, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// isTableSeparator 识别 |---|:---:| 分隔行。
func isTableSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		t := strings.TrimSpace(c)
		if t == "" {
			return false
		}
		for _, r := range t {
			if r != '-' && r != ':' && r != ' ' {
				return false
			}
		}
	}
	return true
}

func countSev(fs []*db.DBFinding, sev string) int {
	n := 0
	for _, f := range fs {
		if strings.EqualFold(f.Severity, sev) {
			n++
		}
	}
	return n
}

// assetTypeCN 资产类型中文(概览表用)。
func assetTypeCN(ty string) string {
	switch ty {
	case "root_domain":
		return "根域名"
	case "subdomain":
		return "子域名"
	case "ip":
		return "IP"
	case "service":
		return "服务"
	case "endpoint":
		return "端点"
	case "app":
		return "应用"
	default:
		return ty
	}
}
