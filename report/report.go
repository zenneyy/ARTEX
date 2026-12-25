// Package report renders a deliverable Markdown report from confirmed findings
// (docs §15 P5), supporting bilingual (en/zh) universal penetration-testing
// and bug-bounty formatting via ProgramProfile.ReportLanguage.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the task Markdown report needs.
type Input struct {
	Title          string
	Goal           string
	GeneratedAt    time.Time
	AssetCounts    map[string]int
	Findings       []*db.Node
	DBFindings     []*db.DBFinding
	Goals          []GoalLine
	Coverage       *CoverageSection
	ProgramProfile *db.ProgramProfile
	AssetNames     map[int64]string
	ArtifactNames  map[int64]string
	Lang           string
}

type CoverageRow struct {
	Dimension string
	AssetType string
	Untested  int
	Samples   string
}

type CoverageSection struct {
	Assets     int
	Tested     int
	InProgress int
	Findings   int
	Rows       []CoverageRow
	Note       string
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"exceptional": 0, "critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5, "informative": 5, "none": 6, "": 7}

func severityRank(sev string) int {
	k := strings.ToLower(strings.TrimSpace(sev))
	if r, ok := sevRank[k]; ok {
		return r
	}
	return 7
}

// Markdown renders the task-level Markdown report in EN or ZH.
func Markdown(in Input) string {
	lang := ResolveLang(in.Lang, in.ProgramProfile, in.DBFindings...)
	lp := getLangPack(lang)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", lp.DocTitlePrefix, nz(in.Title, lp.UnnamedTask))
	unspecified := "（未指定）"
	if lang == db.ReportLangEN {
		unspecified = "(Not specified)"
	}
	fmt.Fprintf(&b, "- **%s:** %s\n", lp.TaskGoal, nz(in.Goal, unspecified))
	fmt.Fprintf(&b, "- **%s:** %s\n\n", lp.GeneratedAt, FormatTimeUTC(in.GeneratedAt))

	totalFindings := len(in.DBFindings)
	if totalFindings == 0 {
		totalFindings = len(in.Findings)
	}

	// Summary
	fmt.Fprintf(&b, "## %s\n\n", lp.Summary)
	fmt.Fprintf(&b, "- **%s:** %d\n", lp.ConfirmedFindings, totalFindings)
	fmt.Fprintf(&b, "- **%s:** ", lp.Assets)
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	if len(types) == 0 {
		b.WriteString(lp.None)
	} else {
		sep := "、"
		if lang == db.ReportLangEN {
			sep = ", "
		}
		for i, t := range types {
			if i > 0 {
				b.WriteString(sep)
			}
			fmt.Fprintf(&b, "%s %d", assetTypeLabel(t, lang), in.AssetCounts[t])
		}
	}
	b.WriteString("\n\n")

	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		fmt.Fprintf(&b, "## %s\n\n", lp.GoalStatus)
		fmt.Fprintf(&b, "- "+lp.GoalsTotalMet, total, met)
		if met < total {
			b.WriteString(lp.GoalsIncompleteNote)
		}
		b.WriteString("\n\n")
		for i, g := range in.Goals {
			mark := lp.GoalUnmet
			if g.Met() {
				mark = lp.GoalMet
			}
			fmt.Fprintf(&b, "%d. [%s] %s", i+1, mark, g.Text)
			if g.Criteria != "" {
				if lang == db.ReportLangEN {
					fmt.Fprintf(&b, " (%s: %s)", lp.AcceptanceCriteria, g.Criteria)
				} else {
					fmt.Fprintf(&b, "（%s：%s）", lp.AcceptanceCriteria, g.Criteria)
				}
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if c := in.Coverage; c != nil {
		fmt.Fprintf(&b, "## %s\n\n", lp.CoverageTitle)
		if lang == db.ReportLangEN {
			fmt.Fprintf(&b, "- In-Scope Assets: **%d**; Probed: **%d**; In Progress: **%d**; Confirmed Findings: **%d**.\n\n", c.Assets, c.Tested, c.InProgress, c.Findings)
		} else {
			fmt.Fprintf(&b, "- 范围内资产：**%d** 个；已触达：**%d** 个；进行中：**%d** 个；确认漏洞：**%d** 个。\n\n", c.Assets, c.Tested, c.InProgress, c.Findings)
		}
		if len(c.Rows) > 0 {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n|---|---|---:|---|\n",
				lp.CoverageColDim, lp.CoverageColType, lp.CoverageColUntested, lp.CoverageColSamples)
			for _, r := range c.Rows {
				at := r.AssetType
				if lang == db.ReportLangEN {
					at = assetTypeLabel(r.AssetType, lang)
				}
				fmt.Fprintf(&b, "| %s | %s | %d | %s |\n", r.Dimension, at, r.Untested, nz(r.Samples, lp.None))
			}
			b.WriteString("\n")
		}
		if c.Note != "" {
			fmt.Fprintf(&b, "> %s\n\n", c.Note)
		}
	}

	// Findings
	fmt.Fprintf(&b, "## %s\n\n", lp.FindingsSection)
	if len(in.DBFindings) > 0 {
		items := append([]*db.DBFinding(nil), in.DBFindings...)
		sortFindingsForExport(items)
		for i, f := range items {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
			body := RenderCleanFindingBody(f, in.ArtifactNames, lang)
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

	if len(in.Findings) == 0 {
		fmt.Fprintf(&b, "_%s_\n\n", lp.NoFindings)
		return cleanText(b.String())
	}

	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}
	sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
	for i, f := range fs {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Untitled")))
		if strings.TrimSpace(f.Summary) != "" {
			fmt.Fprintf(&b, "%s\n\n", f.Summary)
		}
		if f.PoC != "" {
			if lang == db.ReportLangEN {
				fmt.Fprintf(&b, "**Proof / PoC:**\n\n```\n%s\n```\n\n", f.PoC)
			} else {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return cleanText(b.String())
}

func demoteMarkdownHeadings(md string, extraHashes int) string {
	if extraHashes <= 0 || md == "" {
		return md
	}
	prefix := strings.Repeat("#", extraHashes)
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inCode := false
	for i, ln := range lines {
		tr := strings.TrimSpace(ln)
		if strings.HasPrefix(tr, "```") {
			inCode = !inCode
			continue
		}
		if inCode {
			continue
		}
		if strings.HasPrefix(tr, "#") {
			// Cap heading level at ###### (H6).
			hashes := 0
			for hashes < len(tr) && tr[hashes] == '#' {
				hashes++
			}
			newLevel := hashes + extraHashes
			if newLevel > 6 {
				newLevel = 6
			}
			lines[i] = strings.Repeat("#", newLevel) + tr[hashes:]
			_ = prefix
		}
	}
	return strings.Join(lines, "\n")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
