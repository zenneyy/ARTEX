package report

import (
	"bytes"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var (
	reInlineBold = regexp.MustCompile(`\*\*(.+?)\*\*`)
	reInlineCode = regexp.MustCompile("`([^`]+)`")
)

// BuildTaskHTML renders a standalone interactive self-contained HTML5 penetration test report
// with bilingual EN/ZH UI localization, severity filtering, search, clean 8-section finding
// bodies, coverage matrix, goal verification, and appendix asset inventory.
func BuildTaskHTML(in TaskDocxInput) []byte {
	genAt := in.GeneratedAt
	if genAt.IsZero() {
		genAt = time.Now()
	}

	items := append([]*db.DBFinding(nil), in.Findings...)
	sortFindingsForExport(items)

	lang := ResolveLang(in.Lang, in.ProgramProfile, items...)
	lp := getLangPack(lang)

	counts := map[string]int{"exceptional": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range items {
		sev := strings.ToLower(strings.TrimSpace(nz(f.Severity, "info")))
		if sev == "informative" || sev == "none" {
			sev = "info"
		}
		counts[sev]++
	}

	htmlLangAttr := "zh-CN"
	if lang == db.ReportLangEN {
		htmlLangAttr = "en"
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, `<!DOCTYPE html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`, htmlLangAttr)
	fmt.Fprintf(&b, `<title>%s — ARTEX %s</title>`, html.EscapeString(nz(in.Title, lp.UnnamedTask)), html.EscapeString(lp.DocTitlePrefix))
	b.WriteString(`<style>
:root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;--excep:#f43f5e;--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#38bdf8;--info:#a78bfa;--ok:#10b981}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text);line-height:1.65}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px}
header{background:linear-gradient(135deg,#1e293b,#0f172a);border:1px solid var(--border);border-radius:12px;padding:24px;margin-bottom:20px}
h1{margin:0 0 8px;font-size:24px}h2{margin:0 0 12px;font-size:18px;border-bottom:1px solid var(--border);padding-bottom:8px}
.md-body h3{margin:16px 0 8px;font-size:15px;color:#f8fafc;border-bottom:1px dashed var(--border);padding-bottom:4px}
.md-body h4{margin:12px 0 6px;font-size:13.5px;color:#cbd5e1}
.md-body p{margin:6px 0 10px}.md-body ul,.md-body ol{margin:6px 0 12px;padding-left:22px}.md-body li{margin:3px 0}
.md-body code{background:#020617;border:1px solid var(--border);border-radius:4px;padding:1px 5px;font-size:12px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.md-body pre code{border:none;padding:0;background:transparent}
.meta{color:var(--muted);font-size:13px;display:flex;gap:16px;flex-wrap:wrap}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px;text-align:center}
.kpi b{font-size:24px;display:block}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px;align-items:center}
.btn{background:var(--card);border:1px solid var(--border);color:var(--text);padding:6px 12px;border-radius:99px;cursor:pointer;font-size:12px}
.btn.active,.btn:hover{border-color:#38bdf8;color:#38bdf8}
input[type=search]{flex:1;min-width:220px;background:var(--card);border:1px solid var(--border);color:var(--text);padding:7px 12px;border-radius:8px}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:18px;margin-bottom:14px}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;text-transform:uppercase;margin-right:8px}
.sev-exceptional{background:rgba(244,63,94,.24);color:var(--excep);border:1px solid rgba(244,63,94,.45)}.sev-critical{background:rgba(239,68,68,.2);color:var(--crit)}.sev-high{background:rgba(249,115,22,.2);color:var(--high)}
.sev-medium{background:rgba(234,179,8,.2);color:var(--med)}.sev-low{background:rgba(56,189,248,.2);color:var(--low)}.sev-info,.sev-informative,.sev-none{background:rgba(167,139,250,.2);color:var(--info)}
.pill{display:inline-block;background:#0f172a;border:1px solid var(--border);border-radius:6px;padding:2px 8px;font-size:12px;color:var(--muted);margin-right:6px;margin-bottom:4px}
pre{background:#020617;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-word}
.goal{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px dashed var(--border)}.goal:last-child{border-bottom:none}
.met{color:var(--ok);font-weight:600}.unmet{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left}th{color:var(--muted);font-weight:600}
</style></head><body><div class="wrap">`)

	b.WriteString(`<header>`)
	fmt.Fprintf(&b, `<h1>%s</h1>`, html.EscapeString(nz(in.Title, "ARTEX "+lp.DocTitlePrefix)))
	b.WriteString(`<div class="meta">`)
	fmt.Fprintf(&b, `<span>%s: %s</span>`, html.EscapeString(lp.GeneratedAt), html.EscapeString(FormatTimeUTC(genAt)))
	if cust := strings.TrimSpace(in.Customer); cust != "" {
		fmt.Fprintf(&b, `<span>%s: %s</span>`, html.EscapeString(lp.Client), html.EscapeString(cust))
	}
	if tw := strings.TrimSpace(in.TestWindow); tw != "" {
		fmt.Fprintf(&b, `<span>%s: %s</span>`, html.EscapeString(lp.TestWindow), html.EscapeString(tw))
	}
	if cls := strings.TrimSpace(in.Classification); cls != "" {
		fmt.Fprintf(&b, `<span>%s: %s</span>`, html.EscapeString(lp.Classification), html.EscapeString(cls))
	}
	if goal := strings.TrimSpace(in.Goal); goal != "" {
		fmt.Fprintf(&b, `<span>%s: %s</span>`, html.EscapeString(lp.TaskGoal), html.EscapeString(cleanText(goal)))
	}
	b.WriteString(`</div></header>`)

	b.WriteString(`<div class="kpis">`)
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>%s</span></div>`, len(items), html.EscapeString(lp.TotalFindings))
	kpiSevs := []struct{ key, col string }{
		{"critical", "var(--crit)"}, {"high", "var(--high)"},
		{"medium", "var(--med)"}, {"low", "var(--low)"}, {"info", "var(--info)"},
	}
	if counts["exceptional"] > 0 {
		kpiSevs = append([]struct{ key, col string }{{"exceptional", "var(--excep)"}}, kpiSevs...)
	}
	for _, s := range kpiSevs {
		fmt.Fprintf(&b, `<div class="kpi"><b style="color:%s">%d</b><span>%s</span></div>`, s.col, counts[s.key], html.EscapeString(severityLabel(s.key, lang)))
	}
	b.WriteString(`</div>`)

	if len(in.AssetCounts) > 0 {
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		assetCardTitle := "资产统计"
		if lang == db.ReportLangEN {
			assetCardTitle = "Asset Summary"
		}
		fmt.Fprintf(&b, `<div class="card"><h2>%s</h2><div>`, assetCardTitle)
		for _, k := range types {
			fmt.Fprintf(&b, `<span class="pill">%s: %d</span>`, html.EscapeString(cleanText(assetTypeLabel(k, lang))), in.AssetCounts[k])
		}
		b.WriteString(`</div></div>`)
	}

	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		fmt.Fprintf(&b, `<div class="card"><h2>%s`, html.EscapeString(lp.GoalStatus))
		fmt.Fprintf(&b, ` <small style="color:var(--muted)">(%d/%d)</small></h2>`, met, total)
		for i, g := range in.Goals {
			cls, label := "unmet", lp.GoalUnmet
			if g.Met() {
				cls, label = "met", lp.GoalMet
			}
			text := g.Text
			if strings.TrimSpace(g.Criteria) != "" {
				if lang == db.ReportLangEN {
					text += " (" + lp.AcceptanceCriteria + ": " + strings.TrimSpace(g.Criteria) + ")"
				} else {
					text += "（" + lp.AcceptanceCriteria + ": " + strings.TrimSpace(g.Criteria) + "）"
				}
			}
			fmt.Fprintf(&b, `<div class="goal"><span>%d. %s</span><span class="%s">%s</span></div>`, i+1, html.EscapeString(cleanText(text)), cls, html.EscapeString(label))
		}
		b.WriteString(`</div>`)
	}

	if c := in.Coverage; c != nil {
		covHeading := lp.CoverageTitle
		if lang == db.ReportLangZH {
			covHeading = "测试覆盖与排除说明"
		}
		fmt.Fprintf(&b, `<div class="card"><h2>%s</h2>`, html.EscapeString(covHeading))
		if lang == db.ReportLangEN {
			fmt.Fprintf(&b, `<div style="margin-bottom:8px"><span class="pill">In-Scope: %d</span><span class="pill">Probed: %d</span><span class="pill">In Progress: %d</span><span class="pill">Confirmed: %d</span></div>`,
				c.Assets, c.Tested, c.InProgress, c.Findings)
		} else {
			fmt.Fprintf(&b, `<div style="margin-bottom:8px"><span class="pill">范围内资产: %d</span><span class="pill">已触达: %d</span><span class="pill">进行中: %d</span><span class="pill">确认漏洞: %d</span></div>`,
				c.Assets, c.Tested, c.InProgress, c.Findings)
		}
		if len(c.Rows) > 0 {
			fmt.Fprintf(&b, `<table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>`,
				html.EscapeString(lp.CoverageColDim), html.EscapeString(lp.CoverageColType),
				html.EscapeString(lp.CoverageColUntested), html.EscapeString(lp.CoverageColSamples))
			for _, r := range c.Rows {
				fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
					html.EscapeString(cleanText(nz(r.Dimension, "-"))),
					html.EscapeString(cleanText(assetTypeLabel(nz(r.AssetType, "-"), lang))),
					r.Untested,
					html.EscapeString(cleanText(nz(r.Samples, lp.None))))
			}
			b.WriteString(`</tbody></table>`)
		}
		if note := strings.TrimSpace(c.Note); note != "" {
			fmt.Fprintf(&b, `<p style="color:var(--muted);margin-bottom:0">%s</p>`, html.EscapeString(cleanText(note)))
		}
		b.WriteString(`</div>`)
	}

	b.WriteString(`<div class="controls">`)
	fmt.Fprintf(&b, `<button class="btn active" onclick="filterSev('all',this)">%s</button>`, html.EscapeString(lp.AllLabel))
	filterSevs := []string{"critical", "high", "medium", "low", "info"}
	if counts["exceptional"] > 0 {
		filterSevs = append([]string{"exceptional"}, filterSevs...)
	}
	for _, s := range filterSevs {
		fmt.Fprintf(&b, `<button class="btn" onclick="filterSev('%s',this)">%s (%d)</button>`, s, html.EscapeString(severityLabel(s, lang)), counts[s])
	}
	fmt.Fprintf(&b, `<input type="search" id="q" placeholder="%s" oninput="applyFilters()"></div>`, html.EscapeString(lp.SearchPlaceholder))

	b.WriteString(`<div id="findings">`)
	if len(items) == 0 {
		fmt.Fprintf(&b, `<div class="card">%s</div>`, html.EscapeString(lp.NoFindings))
	}
	isBounty := in.ProgramProfile != nil && in.ProgramProfile.IsBountyPlatform()
	for i, f := range items {
		rawSev := strings.ToLower(strings.TrimSpace(nz(f.Severity, "info")))
		filterBucket := rawSev
		if filterBucket == "informative" || filterBucket == "none" {
			filterBucket = "info"
		}
		title := findingTitle(f)
		var assetLabels []string
		for _, aid := range f.AssetIDs {
			if name := strings.TrimSpace(in.AssetNames[aid]); name != "" {
				assetLabels = append(assetLabels, name)
			}
		}
		itemLang := lang
		if in.Lang == "" {
			itemLang = ResolveLang("", in.ProgramProfile, f)
		}
		fmt.Fprintf(&b, `<div class="card finding" data-sev="%s">`, html.EscapeString(filterBucket))
		fmt.Fprintf(&b, `<div><span class="badge sev-%s">%s</span><b>#%d %s</b>`, html.EscapeString(rawSev), html.EscapeString(severityLabel(rawSev, itemLang)), i+1, html.EscapeString(cleanText(title)))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, ` <span style="color:var(--muted);font-size:12px">(%s)</span>`, html.EscapeString(cleanText(f.VulnClass)))
		}
		if f.CWEID != "" {
			fmt.Fprintf(&b, ` <span class="pill">%s</span>`, html.EscapeString(cleanText(f.CWEID)))
		}
		if f.CVSSScore > 0 {
			fmt.Fprintf(&b, ` <span class="pill">CVSS %.1f</span>`, f.CVSSScore)
		}
		if st := strings.TrimSpace(f.Status); st != "" {
			fmt.Fprintf(&b, ` <span class="pill">%s: %s</span>`, html.EscapeString(lp.StatusPrefix), html.EscapeString(cleanText(triageStatusLabel(st, itemLang))))
		}
		b.WriteString(`</div>`)
		if len(assetLabels) > 0 {
			fmt.Fprintf(&b, `<div style="margin-top:6px"><span class="pill">%s: %s</span></div>`, html.EscapeString(lp.AffectedPrefix), html.EscapeString(cleanText(strings.Join(assetLabels, ", "))))
		}
		cleanBody := RenderCleanFindingBody(f, in.ArtifactNames, itemLang)
		if cleanBody != "" {
			b.WriteString(`<div class="md-body" style="margin-top:10px">`)
			b.WriteString(renderMarkdownToSafeHTML(cleanBody))
			b.WriteString(`</div>`)
		}
		if !isBounty {
			if rts := in.Retests[f.ID]; len(rts) > 0 {
				noteCol := "Notes"
				verdictCol := "Verdict"
				timeCol := "Time"
				if itemLang == db.ReportLangZH {
					noteCol, verdictCol, timeCol = "说明", "结论", "时间"
				}
				fmt.Fprintf(&b, `<details open><summary>%s</summary><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>`,
					html.EscapeString(lp.RetestSectionTitle), verdictCol, timeCol, noteCol)
				for _, rt := range rts {
					fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%s</td></tr>`,
						html.EscapeString(cleanText(retestVerdictLabel(rt.Verdict, itemLang))),
						html.EscapeString(FormatTimeUTC(rt.CreatedAt)),
						html.EscapeString(cleanText(retestDetailText(rt))))
				}
				b.WriteString(`</tbody></table></details>`)
			}
		}
		b.WriteString(`</div>`)
	}
	b.WriteString(`</div>`)

	if len(in.AppendixAssets) > 0 {
		types := make([]string, 0, len(in.AppendixAssets))
		for k := range in.AppendixAssets {
			types = append(types, k)
		}
		sort.Strings(types)
		fmt.Fprintf(&b, `<div class="card"><h2>%s</h2>`, html.EscapeString(lp.AppendixTitle))
		for _, k := range types {
			vals := in.AppendixAssets[k]
			fmt.Fprintf(&b, `<details><summary>%s (%d)</summary><pre>%s</pre></details>`,
				html.EscapeString(cleanText(assetTypeLabel(k, lang))), len(vals), html.EscapeString(cleanText(strings.Join(vals, "\n"))))
		}
		b.WriteString(`</div>`)
	}

	b.WriteString(`</div><script>
let curSev='all';
function filterSev(s,btn){curSev=s;document.querySelectorAll('.btn').forEach(x=>x.classList.remove('active'));btn.classList.add('active');applyFilters();}
function applyFilters(){const q=(document.getElementById('q').value||'').toLowerCase();document.querySelectorAll('.finding').forEach(el=>{const okS=curSev==='all'||el.dataset.sev===curSev;const okQ=!q||el.innerText.toLowerCase().includes(q);el.style.display=(okS&&okQ)?'':'none';});}
</script></body></html>`)
	return b.Bytes()
}

// BuildFindingHTML renders a self-contained single-finding interactive HTML report.
func BuildFindingHTML(in FindingDocxInput) []byte {
	lang := ResolveLang(in.Lang, in.ProgramProfile, in.Finding)
	if in.Finding == nil {
		return BuildTaskHTML(TaskDocxInput{
			Title:          "Single Finding Report",
			GeneratedAt:    in.GeneratedAt,
			Customer:       in.Customer,
			Classification: in.Classification,
			Lang:           lang,
			ProgramProfile: in.ProgramProfile,
		})
	}
	var retests map[int64][]*db.FindingRetest
	if len(in.Retests) > 0 {
		retests = map[int64][]*db.FindingRetest{in.Finding.ID: in.Retests}
	}
	defaultGoal := "单漏洞验证与复现交付报告"
	if lang == db.ReportLangEN {
		defaultGoal = "Single-finding security assessment and reproduction deliverable"
	}
	return BuildTaskHTML(TaskDocxInput{
		Title:          findingTitle(in.Finding),
		Goal:           nz(in.Finding.TaskDescription, defaultGoal),
		GeneratedAt:    in.GeneratedAt,
		Findings:       []*db.DBFinding{in.Finding},
		AssetNames:     in.AssetNameMap,
		ArtifactNames:  in.ArtifactNames,
		Retests:        retests,
		Customer:       in.Customer,
		Classification: in.Classification,
		Lang:           lang,
		ProgramProfile: in.ProgramProfile,
	})
}

func renderInlineSafeHTML(raw string) string {
	esc := html.EscapeString(cleanText(raw))
	esc = reInlineCode.ReplaceAllString(esc, `<code>$1</code>`)
	esc = reInlineBold.ReplaceAllString(esc, `<strong>$1</strong>`)
	return esc
}

func renderMarkdownToSafeHTML(md string) string {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var out strings.Builder
	inCode := false
	inUL := false
	inOL := false
	var codeBuf []string
	var tableBuf []string

	closeLists := func() {
		if inUL {
			out.WriteString(`</ul>`)
			inUL = false
		}
		if inOL {
			out.WriteString(`</ol>`)
			inOL = false
		}
	}
	flushTable := func() {
		if len(tableBuf) == 0 {
			return
		}
		rows := make([][]string, 0, len(tableBuf))
		for _, ln := range tableBuf {
			cells := splitMarkdownRow(ln)
			if isTableSeparator(cells) {
				continue
			}
			rows = append(rows, cells)
		}
		if len(rows) > 0 {
			header := rows[0]
			body := rows[1:]
			out.WriteString(`<table><thead><tr>`)
			for _, h := range header {
				fmt.Fprintf(&out, `<th>%s</th>`, renderInlineSafeHTML(h))
			}
			out.WriteString(`</tr></thead>`)
			if len(body) > 0 {
				out.WriteString(`<tbody>`)
				for _, r := range body {
					out.WriteString(`<tr>`)
					for i := range header {
						cell := ""
						if i < len(r) {
							cell = r[i]
						}
						fmt.Fprintf(&out, `<td>%s</td>`, renderInlineSafeHTML(cell))
					}
					out.WriteString(`</tr>`)
				}
				out.WriteString(`</tbody>`)
			}
			out.WriteString(`</table>`)
		}
		tableBuf = tableBuf[:0]
	}
	flushCode := func() {
		if len(codeBuf) > 0 {
			out.WriteString(`<pre><code>`)
			out.WriteString(html.EscapeString(cleanText(strings.Join(codeBuf, "\n"))))
			out.WriteString(`</code></pre>`)
			codeBuf = codeBuf[:0]
		}
	}

	for _, ln := range lines {
		tr := strings.TrimSpace(ln)
		if strings.HasPrefix(tr, "```") {
			closeLists()
			flushTable()
			if inCode {
				flushCode()
				inCode = false
			} else {
				inCode = true
			}
			continue
		}
		if inCode {
			codeBuf = append(codeBuf, ln)
			continue
		}
		if strings.HasPrefix(tr, "|") && strings.HasSuffix(tr, "|") {
			closeLists()
			tableBuf = append(tableBuf, tr)
			continue
		}
		flushTable()
		if tr == "" {
			closeLists()
			continue
		}
		if strings.HasPrefix(tr, "### ") {
			closeLists()
			fmt.Fprintf(&out, `<h4>%s</h4>`, renderInlineSafeHTML(strings.TrimSpace(tr[4:])))
			continue
		}
		if strings.HasPrefix(tr, "## ") || strings.HasPrefix(tr, "# ") {
			closeLists()
			txt := strings.TrimSpace(strings.TrimLeft(tr, "#"))
			fmt.Fprintf(&out, `<h3>%s</h3>`, renderInlineSafeHTML(txt))
			continue
		}
		if strings.HasPrefix(tr, "- ") || strings.HasPrefix(tr, "* ") {
			if inOL {
				out.WriteString(`</ol>`)
				inOL = false
			}
			if !inUL {
				out.WriteString(`<ul>`)
				inUL = true
			}
			fmt.Fprintf(&out, `<li>%s</li>`, renderInlineSafeHTML(strings.TrimSpace(tr[2:])))
			continue
		}
		if dot := strings.Index(tr, ". "); dot > 0 && dot <= 3 && isAllDigits(tr[:dot]) {
			if inUL {
				out.WriteString(`</ul>`)
				inUL = false
			}
			if !inOL {
				out.WriteString(`<ol>`)
				inOL = true
			}
			fmt.Fprintf(&out, `<li>%s</li>`, renderInlineSafeHTML(strings.TrimSpace(tr[dot+2:])))
			continue
		}
		closeLists()
		fmt.Fprintf(&out, `<p>%s</p>`, renderInlineSafeHTML(tr))
	}
	closeLists()
	flushTable()
	if inCode {
		flushCode()
	}
	return out.String()
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
