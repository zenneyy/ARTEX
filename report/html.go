package report

import (
	"bytes"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// BuildTaskHTML renders a standalone interactive self-contained HTML5 penetration test report
// with severity filtering, search, coverage matrix, goal verification, retest audit trail,
// and appendix asset inventory parity.
func BuildTaskHTML(in TaskDocxInput) []byte {
	genAt := in.GeneratedAt
	if genAt.IsZero() {
		genAt = time.Now()
	}

	items := append([]*db.DBFinding(nil), in.Findings...)
	sortFindingsForExport(items)

	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range items {
		counts[strings.ToLower(nz(f.Severity, "info"))]++
	}

	var b bytes.Buffer
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	fmt.Fprintf(&b, `<title>%s — ARTEX 渗透测试报告</title>`, html.EscapeString(nz(in.Title, "ARTEX 渗透测试报告")))
	b.WriteString(`<style>
:root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#38bdf8;--info:#a78bfa;--ok:#10b981}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text);line-height:1.6}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px}
header{background:linear-gradient(135deg,#1e293b,#0f172a);border:1px solid var(--border);border-radius:12px;padding:24px;margin-bottom:20px}
h1{margin:0 0 8px;font-size:24px}h2{margin:0 0 12px;font-size:18px;border-bottom:1px solid var(--border);padding-bottom:8px}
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
.sev-critical{background:rgba(239,68,68,.2);color:var(--crit)}.sev-high{background:rgba(249,115,22,.2);color:var(--high)}
.sev-medium{background:rgba(234,179,8,.2);color:var(--med)}.sev-low{background:rgba(56,189,248,.2);color:var(--low)}.sev-info{background:rgba(167,139,250,.2);color:var(--info)}
.pill{display:inline-block;background:#0f172a;border:1px solid var(--border);border-radius:6px;padding:2px 8px;font-size:12px;color:var(--muted);margin-right:6px;margin-bottom:4px}
pre{background:#020617;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-word}
.goal{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px dashed var(--border)}.goal:last-child{border-bottom:none}
.met{color:var(--ok);font-weight:600}.unmet{color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left}th{color:var(--muted);font-weight:600}
</style></head><body><div class="wrap">`)

	b.WriteString(`<header>`)
	fmt.Fprintf(&b, `<h1>%s</h1>`, html.EscapeString(nz(in.Title, "ARTEX 渗透测试报告")))
	b.WriteString(`<div class="meta">`)
	fmt.Fprintf(&b, `<span>生成时间: %s</span>`, html.EscapeString(genAt.Format("2006-01-02 15:04:05")))
	if cust := strings.TrimSpace(in.Customer); cust != "" {
		fmt.Fprintf(&b, `<span>委托方: %s</span>`, html.EscapeString(cust))
	}
	if tw := strings.TrimSpace(in.TestWindow); tw != "" {
		fmt.Fprintf(&b, `<span>测试窗口: %s</span>`, html.EscapeString(tw))
	}
	if cls := strings.TrimSpace(in.Classification); cls != "" {
		fmt.Fprintf(&b, `<span>密级: %s</span>`, html.EscapeString(cls))
	}
	if goal := strings.TrimSpace(in.Goal); goal != "" {
		fmt.Fprintf(&b, `<span>目标: %s</span>`, html.EscapeString(cleanText(goal)))
	}
	b.WriteString(`</div></header>`)

	b.WriteString(`<div class="kpis">`)
	fmt.Fprintf(&b, `<div class="kpi"><b>%d</b><span>总发现</span></div>`, len(items))
	for _, s := range []struct{ key, label, col string }{
		{"critical", "严重", "var(--crit)"}, {"high", "高危", "var(--high)"},
		{"medium", "中危", "var(--med)"}, {"low", "低危", "var(--low)"}, {"info", "信息", "var(--info)"},
	} {
		fmt.Fprintf(&b, `<div class="kpi"><b style="color:%s">%d</b><span>%s</span></div>`, s.col, counts[s.key], s.label)
	}
	b.WriteString(`</div>`)

	if len(in.AssetCounts) > 0 {
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		b.WriteString(`<div class="card"><h2>资产统计</h2><div>`)
		for _, k := range types {
			fmt.Fprintf(&b, `<span class="pill">%s: %d</span>`, html.EscapeString(cleanText(k)), in.AssetCounts[k])
		}
		b.WriteString(`</div></div>`)
	}

	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		b.WriteString(`<div class="card"><h2>目标达成情况`)
		fmt.Fprintf(&b, ` <small style="color:var(--muted)">(%d/%d)</small></h2>`, met, total)
		for i, g := range in.Goals {
			cls, label := "unmet", "未达成"
			if g.Met() {
				cls, label = "met", "已达成"
			}
			text := g.Text
			if strings.TrimSpace(g.Criteria) != "" {
				text += "（验收标准: " + strings.TrimSpace(g.Criteria) + "）"
			}
			fmt.Fprintf(&b, `<div class="goal"><span>%d. %s</span><span class="%s">%s</span></div>`, i+1, html.EscapeString(cleanText(text)), cls, label)
		}
		b.WriteString(`</div>`)
	}

	if c := in.Coverage; c != nil {
		b.WriteString(`<div class="card"><h2>测试覆盖与排除说明</h2>`)
		fmt.Fprintf(&b, `<div style="margin-bottom:8px"><span class="pill">范围内资产: %d</span><span class="pill">已触达: %d</span><span class="pill">进行中: %d</span><span class="pill">确认漏洞: %d</span></div>`,
			c.Assets, c.Tested, c.InProgress, c.Findings)
		if len(c.Rows) > 0 {
			b.WriteString(`<table><thead><tr><th>未测维度</th><th>资产类型</th><th>未测数量</th><th>样本</th></tr></thead><tbody>`)
			for _, r := range c.Rows {
				fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
					html.EscapeString(cleanText(nz(r.Dimension, "-"))),
					html.EscapeString(cleanText(nz(r.AssetType, "-"))),
					r.Untested,
					html.EscapeString(cleanText(nz(r.Samples, "无"))))
			}
			b.WriteString(`</tbody></table>`)
		}
		if note := strings.TrimSpace(c.Note); note != "" {
			fmt.Fprintf(&b, `<p style="color:var(--muted);margin-bottom:0">%s</p>`, html.EscapeString(cleanText(note)))
		}
		b.WriteString(`</div>`)
	}

	b.WriteString(`<div class="controls">`)
	b.WriteString(`<button class="btn active" onclick="filterSev('all',this)">全部</button>`)
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&b, `<button class="btn" onclick="filterSev('%s',this)">%s (%d)</button>`, s, strings.ToUpper(s), counts[s])
	}
	b.WriteString(`<input type="search" id="q" placeholder="搜索漏洞名称、资产、PoC..." oninput="applyFilters()"></div>`)

	b.WriteString(`<div id="findings">`)
	if len(items) == 0 {
		b.WriteString(`<div class="card">本次评估未确认漏洞。</div>`)
	}
	for i, f := range items {
		sev := strings.ToLower(nz(f.Severity, "info"))
		title := findingTitle(f)
		var assetLabels []string
		for _, aid := range f.AssetIDs {
			if name := strings.TrimSpace(in.AssetNames[aid]); name != "" {
				assetLabels = append(assetLabels, name)
			}
		}
		fmt.Fprintf(&b, `<div class="card finding" data-sev="%s">`, html.EscapeString(sev))
		fmt.Fprintf(&b, `<div><span class="badge sev-%s">%s</span><b>#%d %s</b>`, html.EscapeString(sev), html.EscapeString(sev), i+1, html.EscapeString(cleanText(title)))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, ` <span style="color:var(--muted);font-size:12px">(%s)</span>`, html.EscapeString(cleanText(f.VulnClass)))
		}
		if st := strings.TrimSpace(f.Status); st != "" {
			fmt.Fprintf(&b, ` <span class="pill">状态: %s</span>`, html.EscapeString(cleanText(st)))
		}
		b.WriteString(`</div>`)
		if len(assetLabels) > 0 {
			fmt.Fprintf(&b, `<div style="margin-top:6px"><span class="pill">影响资产: %s</span></div>`, html.EscapeString(cleanText(strings.Join(assetLabels, ", "))))
		}
		if sum := strings.TrimSpace(f.Summary); sum != "" {
			fmt.Fprintf(&b, `<p>%s</p>`, html.EscapeString(cleanText(sum)))
		}
		if ev := strings.TrimSpace(f.Evidence); ev != "" {
			fmt.Fprintf(&b, `<details open><summary>证据 / PoC</summary><pre>%s</pre></details>`, html.EscapeString(cleanText(ev)))
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			fmt.Fprintf(&b, `<details><summary>详细分析报告</summary><pre>%s</pre></details>`, html.EscapeString(cleanText(rep)))
		}
		if rts := in.Retests[f.ID]; len(rts) > 0 {
			b.WriteString(`<details open><summary>复测验证记录</summary><table><thead><tr><th>结论</th><th>时间</th><th>说明</th></tr></thead><tbody>`)
			for _, rt := range rts {
				fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%s</td></tr>`,
					html.EscapeString(cleanText(rt.Verdict)),
					html.EscapeString(rt.CreatedAt.Format("2006-01-02 15:04:05")),
					html.EscapeString(cleanText(strings.TrimSpace(rt.Notes))))
			}
			b.WriteString(`</tbody></table></details>`)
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
		b.WriteString(`<div class="card"><h2>附录：纳管资产清单</h2>`)
		for _, k := range types {
			vals := in.AppendixAssets[k]
			fmt.Fprintf(&b, `<details><summary>%s（%d 项）</summary><pre>%s</pre></details>`,
				html.EscapeString(cleanText(k)), len(vals), html.EscapeString(cleanText(strings.Join(vals, "\n"))))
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
	if in.Finding == nil {
		return BuildTaskHTML(TaskDocxInput{
			Title:          "Single Finding Report",
			GeneratedAt:    in.GeneratedAt,
			Customer:       in.Customer,
			Classification: in.Classification,
		})
	}
	var retests map[int64][]*db.FindingRetest
	if len(in.Retests) > 0 {
		retests = map[int64][]*db.FindingRetest{in.Finding.ID: in.Retests}
	}
	return BuildTaskHTML(TaskDocxInput{
		Title:          findingTitle(in.Finding),
		Goal:           nz(in.Finding.TaskDescription, "单漏洞验证与复现交付报告"),
		GeneratedAt:    in.GeneratedAt,
		Findings:       []*db.DBFinding{in.Finding},
		AssetNames:     in.AssetNameMap,
		Retests:        retests,
		Customer:       in.Customer,
		Classification: in.Classification,
	})
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
