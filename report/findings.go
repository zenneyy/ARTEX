package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// RenderOptions configures language, ProgramProfile taxonomy calibration, and
// resolved asset/artifact display names for finding Markdown/CSV exports.
type RenderOptions struct {
	Lang             string
	ProgramProfile   *db.ProgramProfile
	AssetNames       map[int64]string
	ArtifactNames    map[int64]string
	ZipEvidenceLinks bool
}

func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

func findingTitle(f *db.DBFinding) string {
	if f == nil {
		return "Untitled Finding"
	}
	return nz(f.Name, nz(f.VulnClass, "Untitled Finding"))
}

// FindingsMarkdown renders a multi-finding Markdown dossier (respecting each
// finding's ReportLang / inferred language).
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	return FindingsMarkdownWithOptions(fs, generatedAt, RenderOptions{})
}

// FindingsMarkdownWithOptions renders a multi-finding Markdown dossier with
// explicit language, ProgramProfile, and artifact-filename resolution.
func FindingsMarkdownWithOptions(fs []*db.DBFinding, generatedAt time.Time, opt RenderOptions) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	lang := ResolveLang(opt.Lang, opt.ProgramProfile, items...)
	lp := getLangPack(lang)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", lp.FindingsSummaryTitle)
	fmt.Fprintf(&b, "- **%s:** %s\n", lp.GeneratedAt, FormatTimeUTC(generatedAt))
	fmt.Fprintf(&b, "- **%s:** %d\n\n", lp.TotalFindings, len(items))

	counts := map[string]int{}
	for _, f := range items {
		sev := strings.ToLower(strings.TrimSpace(nz(f.Severity, "info")))
		if sev == "informative" || sev == "none" {
			sev = "info"
		}
		counts[sev]++
	}
	fmt.Fprintf(&b, "## %s\n\n", lp.Summary)
	fmt.Fprintf(&b, "| %s | %s |\n| --- | ---: |\n", lp.SevCol, lp.CountCol)
	if counts["exceptional"] > 0 {
		fmt.Fprintf(&b, "| %s | %d |\n", severityLabel("exceptional", lang), counts["exceptional"])
	}
	for _, s := range []string{"critical", "high", "medium", "low"} {
		fmt.Fprintf(&b, "| %s | %d |\n", severityLabel(s, lang), counts[s])
	}
	if counts["info"] > 0 {
		fmt.Fprintf(&b, "| %s | %d |\n", severityLabel("info", lang), counts["info"])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		fmt.Fprintf(&b, "_%s_\n", lp.NoFindings)
		return cleanText(b.String())
	}

	fmt.Fprintf(&b, "## %s\n\n", lp.FindingsSection)
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		itemLang := lang
		if opt.Lang == "" {
			itemLang = ResolveLang("", opt.ProgramProfile, f)
		}
		body := RenderCleanFindingBody(f, opt.ArtifactNames, itemLang)
		if body != "" {
			b.WriteString(demoteMarkdownHeadings(body, 2))
			b.WriteString("\n\n")
		}
		if i < len(items)-1 {
			b.WriteString("---\n\n")
		}
	}
	return cleanText(b.String())
}

// SingleFindingMarkdown renders one finding as a clean, copy-ready Markdown
// report body starting directly at `## Executive Summary` / `## 漏洞概述`.
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	return SingleFindingMarkdownWithOptions(f, generatedAt, RenderOptions{})
}

// SingleFindingMarkdownWithOptions renders one finding using the universal
// clean 8-section bug-bounty structure (no Scorecard header table, no raw
// finding.evidence dump when f.Report is populated, no internal markers).
func SingleFindingMarkdownWithOptions(f *db.DBFinding, _ time.Time, opt RenderOptions) string {
	if f == nil {
		return ""
	}
	lang := ResolveLang(opt.Lang, opt.ProgramProfile, f)
	out := RenderCleanFindingBody(f, opt.ArtifactNames, lang)
	if opt.ZipEvidenceLinks && len(f.TrafficBindings) > 0 {
		var b strings.Builder
		b.WriteString(strings.TrimRight(out, "\n"))
		if lang == db.ReportLangEN {
			b.WriteString("\n\n### Bundled Raw Traffic Attachments\n\n")
		} else {
			b.WriteString("\n\n### 随包附带原始流量文件\n\n")
		}
		for _, tb := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, tb.ID)
			fmt.Fprintf(&b, "- #%d (%s): [%srequest.http](%srequest.http) · [%sresponse.http](%sresponse.http) · [%sresponse.bin](%sresponse.bin)\n",
				tb.ID, nz(tb.Role, "supporting"), prefix, prefix, prefix, prefix, prefix, prefix)
		}
		b.WriteByte('\n')
		out = b.String()
	}
	return out
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename generates a safe `.md` filename for per-finding zip archives.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	name = path.Base(name)
	name = truncateUTF8(name, 120)
	return name + ".md"
}

func sanitizeCSVCell(s string) string {
	trimmed := strings.TrimLeft(s, " ")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

// FindingsCSV renders structured triage and finding fields to UTF-8-BOM CSV.
func FindingsCSV(fs []*db.DBFinding) []byte {
	return FindingsCSVWithOptions(fs, RenderOptions{})
}

// FindingsCSVWithOptions renders localized CSV with full platform/triage metadata columns.
func FindingsCSVWithOptions(fs []*db.DBFinding, opt RenderOptions) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	lang := ResolveLang(opt.Lang, opt.ProgramProfile, items...)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)
	if lang == db.ReportLangEN {
		_ = w.Write([]string{
			"ID", "Title", "VulnClass", "Taxonomy / VRT", "CWE", "CVSS Score", "CVSS Vector",
			"Severity", "Status", "Target Endpoint", "HTTP Method", "Parameter", "Report Language",
			"Task", "Discovered At", "Summary", "Traffic Count", "Traffic IDs",
		})
	} else {
		_ = w.Write([]string{
			"ID", "名称", "类别", "平台分类 / VRT", "CWE", "CVSS 评分", "CVSS 向量",
			"严重等级", "状态", "受影响端点", "请求方法", "可控参数", "报告语言",
			"所属任务", "发现时间", "概述", "流量证据数量", "流量证据ID",
		})
	}
	for _, f := range items {
		cvssScore := ""
		if f.CVSSScore > 0 {
			cvssScore = fmt.Sprintf("%.1f", f.CVSSScore)
		}
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			sanitizeCSVCell(findingTitle(f)),
			sanitizeCSVCell(f.VulnClass),
			sanitizeCSVCell(f.TaxonomyEntry),
			sanitizeCSVCell(f.CWEID),
			cvssScore,
			sanitizeCSVCell(f.CVSSVector),
			sanitizeCSVCell(nz(f.Severity, "info")),
			sanitizeCSVCell(nz(f.Status, "pending")),
			sanitizeCSVCell(f.TargetEndpoint),
			sanitizeCSVCell(f.HTTPMethod),
			sanitizeCSVCell(f.Parameter),
			sanitizeCSVCell(ResolveLang("", opt.ProgramProfile, f)),
			sanitizeCSVCell(f.TaskDescription),
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			sanitizeCSVCell(strings.TrimSpace(f.Summary)),
			fmt.Sprint(len(f.TrafficBindings)),
			findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}
