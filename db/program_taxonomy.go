package db

import (
	"fmt"
	"regexp"
	"strings"
)

// TaxonomyEntry represents a single canonical vulnerability classification entry
// within a bug bounty platform taxonomy (YesWeHack, Bugcrowd VRT, Intigriti).
type TaxonomyEntry struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	CWE      string `json:"cwe,omitempty"`      // e.g. "CWE-639", "CAPEC-63"
	Priority string `json:"priority,omitempty"` // Bugcrowd P1..P5
}

// TaxonomyCategory groups entries for UI selection and prompt/report filtering.
type TaxonomyCategory struct {
	ID          string          `json:"id"`
	Label       string          `json:"label"`
	Priority    string          `json:"priority,omitempty"` // P1..P5 for Bugcrowd
	Description string          `json:"description,omitempty"`
	Entries     []TaxonomyEntry `json:"entries"`
}

// CVSSMetric describes one CVSS 3.1 base metric and its allowed options.
type CVSSMetric struct {
	Code   string   `json:"code"`
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// SeverityBand maps a platform-specific severity label + CVSS range to ARTEX severity.
type SeverityBand struct {
	Label            string `json:"label"`
	Range            string `json:"range"`
	InternalSeverity string `json:"internal_severity"`
}

// PlatformTaxonomy holds the full canonical reporting taxonomy for a platform.
type PlatformTaxonomy struct {
	Platform             string             `json:"platform"`
	DisplayName          string             `json:"display_name"`
	Categories           []TaxonomyCategory `json:"categories"`
	VulnerableParts      []string           `json:"vulnerable_parts,omitempty"`
	CVSS31Metrics        []CVSSMetric       `json:"cvss31_metrics,omitempty"`
	SeverityBands        []SeverityBand     `json:"severity_bands,omitempty"`
	EvidenceRequirements []string           `json:"evidence_requirements,omitempty"`
	DefaultSelectedIDs   []string           `json:"default_selected_ids,omitempty"`
}

// NormalizeProgramSeverity maps critical/high/medium/low/info, Bugcrowd P1..P5,
// and Intigriti Exceptional/None aliases to ARTEX canonical severities.
func NormalizeProgramSeverity(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "p1", "exceptional":
		return SeverityCritical, true
	case "high", "p2":
		return SeverityHigh, true
	case "medium", "p3":
		return SeverityMedium, true
	case "low", "p4":
		return SeverityLow, true
	case "info", "informative", "p5", "none":
		return "info", true
	default:
		return "", false
	}
}

// AllowsInformative reports whether the operator explicitly enabled Informative (P5) reporting.
func (p *ProgramProfile) AllowsInformative() bool {
	if p == nil {
		return false
	}
	for _, s := range p.AllowedSeverities {
		if norm, ok := NormalizeProgramSeverity(s); ok && norm == "info" {
			return true
		}
	}
	if p.Platform == "bugcrowd" {
		for _, c := range p.AllowedTaxonomyCategories {
			if strings.EqualFold(strings.TrimSpace(c), "P5") {
				return true
			}
		}
	}
	return false
}

// NormalizeAllowedSeverity normalizes an AllowedSeverities entry while preserving
// Intigriti's distinct "exceptional" (9.5-10.0) tier alongside critical/high/medium/low/info.
func NormalizeAllowedSeverity(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "exceptional":
		return "exceptional", true
	default:
		return NormalizeProgramSeverity(raw)
	}
}

// PlatformSeverityLabel returns the platform-native display label for a severity key.
func PlatformSeverityLabel(platform, key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "intigriti":
		switch k {
		case "exceptional":
			return "Exceptional (9.5 - 10.0)"
		case SeverityCritical:
			return "Critical (9.0 - 9.4)"
		case SeverityHigh:
			return "High (7.0 - 8.9)"
		case SeverityMedium:
			return "Medium (4.0 - 6.9)"
		case SeverityLow:
			return "Low (0.1 - 3.9)"
		default:
			return "None (0.0)"
		}
	case "yeswehack":
		switch k {
		case "exceptional", SeverityCritical:
			return "Critical (9.0 - 10.0)"
		case SeverityHigh:
			return "High (7.0 - 8.9)"
		case SeverityMedium:
			return "Medium (4.0 - 6.9)"
		case SeverityLow:
			return "Low (0.1 - 3.9)"
		default:
			return "Informative (0.0)"
		}
	case "hackerone":
		switch k {
		case "exceptional", SeverityCritical:
			return "Critical (9.0 - 10.0)"
		case SeverityHigh:
			return "High (7.0 - 8.9)"
		case SeverityMedium:
			return "Medium (4.0 - 6.9)"
		case SeverityLow:
			return "Low (0.1 - 3.9)"
		default:
			return "None (0.0)"
		}
	case "bugcrowd":
		switch k {
		case "exceptional", SeverityCritical, "p1":
			return "P1 (Critical)"
		case SeverityHigh, "p2":
			return "P2 (Severe)"
		case SeverityMedium, "p3":
			return "P3 (Moderate)"
		case SeverityLow, "p4":
			return "P4 (Low)"
		default:
			return "P5 (Informational)"
		}
	default:
		switch k {
		case "exceptional", SeverityCritical:
			return "Critical"
		case SeverityHigh:
			return "High"
		case SeverityMedium:
			return "Medium"
		case SeverityLow:
			return "Low"
		default:
			return "Informative"
		}
	}
}

// SeverityRank returns a numeric severity rank (exceptional=5, critical=4, high=3, medium=2, low=1, other=0).
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "exceptional":
		return 5
	case SeverityCritical, "p1":
		return 4
	case SeverityHigh, "p2":
		return 3
	case SeverityMedium, "p3":
		return 2
	case SeverityLow, "p4":
		return 1
	default:
		return 0
	}
}

// BugcrowdPriorityForSeverity maps ARTEX severity to Bugcrowd VRT priority label.
func BugcrowdPriorityForSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case SeverityCritical, "p1":
		return "P1"
	case SeverityHigh, "p2":
		return "P2"
	case SeverityMedium, "p3":
		return "P3"
	case SeverityLow, "p4":
		return "P4"
	default:
		return "P5"
	}
}

// EffectiveMinSeverity returns the lowest allowed severity rank (1=low..4=critical, 0=unrestricted)
// derived from MinReportSeverity, AllowedSeverities, and Bugcrowd P1..P5 category selection.
func (p *ProgramProfile) EffectiveAllowedSeverities() map[string]bool {
	if p == nil {
		return nil
	}
	allowed := map[string]bool{
		"exceptional":    true,
		SeverityCritical: true,
		SeverityHigh:     true,
		SeverityMedium:   true,
		SeverityLow:      true,
	}
	restricted := false

	if len(p.AllowedSeverities) > 0 {
		restricted = true
		allowed = map[string]bool{}
		for _, s := range p.AllowedSeverities {
			if norm, ok := NormalizeAllowedSeverity(s); ok {
				allowed[norm] = true
			}
		}
		// Backward compatibility: non-Intigriti profiles treat "critical" as covering 9.0-10.0.
		if p.Platform != "intigriti" && allowed[SeverityCritical] {
			allowed["exceptional"] = true
		}
	}

	if p.Platform == "bugcrowd" && len(p.AllowedTaxonomyCategories) > 0 {
		hasTierCat := false
		tierAllowed := map[string]bool{}
		for _, cat := range p.AllowedTaxonomyCategories {
			switch strings.ToUpper(strings.TrimSpace(cat)) {
			case "P1":
				hasTierCat = true
				tierAllowed[SeverityCritical] = true
			case "P2":
				hasTierCat = true
				tierAllowed[SeverityHigh] = true
			case "P3":
				hasTierCat = true
				tierAllowed[SeverityMedium] = true
			case "P4":
				hasTierCat = true
				tierAllowed[SeverityLow] = true
			case "P5":
				hasTierCat = true
				tierAllowed["info"] = true
			}
		}
		if hasTierCat {
			if !restricted {
				allowed = tierAllowed
				restricted = true
			} else {
				for k := range allowed {
					if !tierAllowed[k] {
						delete(allowed, k)
					}
				}
			}
		}
	}

	if minSev := strings.TrimSpace(p.MinReportSeverity); minSev != "" {
		minRank := SeverityRank(minSev)
		if minRank > 0 {
			restricted = true
			for k := range allowed {
				if SeverityRank(k) < minRank {
					delete(allowed, k)
				}
			}
		}
	}

	if !restricted {
		return nil
	}
	return allowed
}

// IsSeverityAllowed checks whether a finding severity satisfies the ProgramProfile's
// severity bounds (MinReportSeverity, AllowedSeverities, or Bugcrowd P1..P5 selection).
func (p *ProgramProfile) IsSeverityAllowed(sev string) (bool, string) {
	if p == nil {
		return true, ""
	}
	norm, ok := NormalizeAllowedSeverity(sev)
	if !ok {
		return false, fmt.Sprintf("severity %q 无效（仅支持 exceptional/critical/high/medium/low/info）", sev)
	}
	allowed := p.EffectiveAllowedSeverities()
	if allowed == nil {
		return true, ""
	}
	if allowed[norm] {
		return true, ""
	}
	// On Intigriti, a finding submitted as generic internal "critical" (without CVSS vector)
	// is allowed if either Critical (9.0-9.4) or Exceptional (9.5-10.0) is enabled.
	if p.Platform == "intigriti" && norm == SeverityCritical && allowed["exceptional"] {
		return true, ""
	}
	return false, fmt.Sprintf("严重度 %s 不在当前 Program Profile 允许上报范围内", PlatformSeverityLabel(p.Platform, norm))
}

// IsCVSSAllowed checks a mathematically computed CVSS 3.1 result against the ProgramProfile's
// platform-native severity selection (preserving Intigriti's Critical 9.0-9.4 vs Exceptional 9.5-10.0 split).
func (p *ProgramProfile) IsCVSSAllowed(res *CVSS31Result) (bool, string) {
	if p == nil || res == nil {
		return true, ""
	}
	key := res.PlatformBandKey
	if key == "" {
		key = res.InternalSeverity
	}
	allowed := p.EffectiveAllowedSeverities()
	if allowed == nil {
		if res.Score <= 0.0 && !p.AllowsInformative() {
			return false, fmt.Sprintf("严重度 %s 不在默认允许上报范围内", res.PlatformRating)
		}
		return true, ""
	}
	if allowed[key] {
		return true, ""
	}
	return false, fmt.Sprintf("严重度 %s 不在当前 Program Profile 允许上报范围内", PlatformSeverityLabel(p.Platform, key))
}

// IsVulnClassExcluded checks whether vulnclass / name / summary matches ExcludedVulnClasses.
func (p *ProgramProfile) IsVulnClassExcluded(vulnClass, name, summary string) (bool, string) {
	if p == nil || len(p.ExcludedVulnClasses) == 0 {
		return false, ""
	}
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	nm := strings.ToLower(strings.TrimSpace(name))
	sm := strings.ToLower(strings.TrimSpace(summary))
	for _, raw := range p.ExcludedVulnClasses {
		ex := strings.ToLower(strings.TrimSpace(raw))
		if ex == "" {
			continue
		}
		exNorm := strings.ReplaceAll(strings.ReplaceAll(ex, "_", " "), "-", " ")
		vcNorm := strings.ReplaceAll(strings.ReplaceAll(vc, "_", " "), "-", " ")
		nmNorm := strings.ReplaceAll(strings.ReplaceAll(nm, "_", " "), "-", " ")
		smNorm := strings.ReplaceAll(strings.ReplaceAll(sm, "_", " "), "-", " ")
		if vc == ex || vcNorm == exNorm ||
			(len(exNorm) >= 3 && (strings.Contains(vcNorm, exNorm) || strings.Contains(nmNorm, exNorm))) {
			return true, fmt.Sprintf("漏洞类型命中 Program Profile excluded_vuln_classes (%q)", raw)
		}
		// Match explicit multi-word phrases in summary too (e.g. "reflected xss", "request smuggling").
		if strings.Contains(exNorm, " ") && strings.Contains(smNorm, exNorm) {
			return true, fmt.Sprintf("漏洞摘要命中 Program Profile excluded_vuln_classes (%q)", raw)
		}
	}
	return false, ""
}

// IsBountyPlatform reports whether ProgramProfile targets a public/private bug bounty platform.
func (p *ProgramProfile) IsBountyPlatform() bool {
	if p == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(p.Platform)) {
	case "bugcrowd", "yeswehack", "intigriti", "hackerone":
		return true
	default:
		return false
	}
}

// PlatformTaxonomies returns all built-in platform taxonomies (YesWeHack, Bugcrowd, Intigriti).
func PlatformTaxonomies() []PlatformTaxonomy {
	return []PlatformTaxonomy{
		yesWeHackTaxonomy(),
		bugcrowdTaxonomy(),
		intigritiTaxonomy(),
	}
}

// GetPlatformTaxonomy returns the canonical taxonomy for a platform key, if built-in.
func GetPlatformTaxonomy(platform string) (*PlatformTaxonomy, bool) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "yeswehack":
		t := yesWeHackTaxonomy()
		return &t, true
	case "bugcrowd":
		t := bugcrowdTaxonomy()
		return &t, true
	case "intigriti":
		t := intigritiTaxonomy()
		return &t, true
	default:
		return nil, false
	}
}

// SelectedTaxonomyCategories filters a platform taxonomy down to the categories selected
// in ProgramProfile.AllowedTaxonomyCategories (or returns all categories if none specified).
func SelectedTaxonomyCategories(p *ProgramProfile) (*PlatformTaxonomy, []TaxonomyCategory) {
	if p == nil {
		return nil, nil
	}
	tax, ok := GetPlatformTaxonomy(p.Platform)
	if !ok {
		return nil, nil
	}
	if len(p.AllowedTaxonomyCategories) == 0 {
		return tax, tax.Categories
	}
	want := make(map[string]bool, len(p.AllowedTaxonomyCategories))
	for _, id := range p.AllowedTaxonomyCategories {
		k := strings.ToLower(strings.TrimSpace(id))
		if k != "" {
			want[k] = true
		}
	}
	selected := make([]TaxonomyCategory, 0, len(tax.Categories))
	for _, cat := range tax.Categories {
		if want[strings.ToLower(cat.ID)] || want[strings.ToLower(cat.Label)] ||
			(cat.Priority != "" && want[strings.ToLower(cat.Priority)]) {
			selected = append(selected, cat)
		}
	}
	return tax, selected
}

var (
	reCVSS31Vector  = regexp.MustCompile(`(?i)CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]`)
	reCVSS31Metrics = []*regexp.Regexp{
		regexp.MustCompile(`(?i)Attack Vector\s*\(AV\)|AV:[NALP]`),
		regexp.MustCompile(`(?i)Attack Complexity\s*\(AC\)|AC:[LH]`),
		regexp.MustCompile(`(?i)Privileges Required\s*\(PR\)|PR:[NLH]`),
		regexp.MustCompile(`(?i)User Interaction\s*\(UI\)|UI:[NR]`),
		regexp.MustCompile(`(?i)Scope\s*\(S\)|S:[UC]`),
		regexp.MustCompile(`(?i)Confidentiality\s*\(C\)|C:[NLH]`),
		regexp.MustCompile(`(?i)Integrity\s*\(I\)|I:[NLH]`),
		regexp.MustCompile(`(?i)Availability\s*\(A\)|A:[NLH]`),
	}
)

// ValidateReportAgainstTaxonomy verifies a Markdown report against the task's selected
// platform taxonomy when StrictTaxonomy or AllowedTaxonomyCategories is active.
// Returns a slice of human-readable violations; empty means compliant.
func ValidateReportAgainstTaxonomy(p *ProgramProfile, report string) []string {
	if p == nil || strings.TrimSpace(report) == "" {
		return nil
	}
	tax, selected := SelectedTaxonomyCategories(p)
	if tax == nil {
		return nil
	}
	// Only enforce hard report-write rejection when the operator enabled StrictTaxonomy
	// or explicitly selected platform categories.
	if !p.StrictTaxonomy && len(p.AllowedTaxonomyCategories) == 0 {
		return nil
	}
	if len(selected) == 0 {
		return []string{fmt.Sprintf("Program Profile (%s) 的 allowed_taxonomy_categories 未匹配任何有效分类", tax.DisplayName)}
	}

	lowerReport := strings.ToLower(report)
	var issues []string

	// 1. Check that at least one exact entry (Name or CWE+Name) from the SELECTED categories appears in the report.
	matchedEntry := false
	for _, cat := range selected {
		for _, e := range cat.Entries {
			nameLow := strings.ToLower(strings.TrimSpace(e.Name))
			cweLow := strings.ToLower(strings.TrimSpace(e.CWE))
			if nameLow != "" && strings.Contains(lowerReport, nameLow) {
				if cweLow == "" || p.Platform != "yeswehack" || strings.Contains(lowerReport, cweLow) {
					matchedEntry = true
					break
				}
			}
			// For Bugcrowd VRT entries like "Broken Access Control (BAC) > ... [variant]",
			// also match without the trailing " [variant]"/" [subcategory]" suffix.
			if p.Platform == "bugcrowd" {
				trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(nameLow, "[variant]"), "[subcategory]"))
				if trimmed != "" && strings.Contains(lowerReport, trimmed) {
					matchedEntry = true
					break
				}
			}
		}
		if matchedEntry {
			break
		}
	}
	if !matchedEntry {
		catLabels := make([]string, 0, len(selected))
		for _, c := range selected {
			catLabels = append(catLabels, c.Label)
		}
		if p.Platform == "yeswehack" {
			issues = append(issues, fmt.Sprintf(
				"报告未包含所选 YesWeHack 分类 [%s] 中的精确漏洞名称与对应 CWE 编号（必须逐字保留所选分类中的官方名称和 CWE-XXX）",
				strings.Join(catLabels, ", ")))
		} else {
			issues = append(issues, fmt.Sprintf(
				"报告未引用所选 %s 分类 [%s] 中的精确 VRT/分类条目名称",
				tax.DisplayName, strings.Join(catLabels, ", ")))
		}
	}

	// 2. YesWeHack & Intigriti CVSS 3.1 mandatory requirements (plus YesWeHack Vulnerable Part).
	if p.Platform == "yeswehack" || p.Platform == "intigriti" {
		if p.Platform == "yeswehack" {
			matchedPart := false
			for _, vp := range tax.VulnerableParts {
				if strings.Contains(lowerReport, strings.ToLower(vp)) {
					matchedPart = true
					break
				}
			}
			if !matchedPart {
				issues = append(issues, fmt.Sprintf(
					"YesWeHack 报告必须注明 Vulnerable Part（从官方 13 个下拉选项中精确选择：%s）",
					strings.Join(tax.VulnerableParts, " / ")))
			}
		}

		vec := ExtractCVSS31Vector(report)
		hasCVSS := vec != ""
		if !hasCVSS {
			allMetrics := true
			for _, re := range reCVSS31Metrics {
				if !re.MatchString(report) {
					allMetrics = false
					break
				}
			}
			hasCVSS = allMetrics
		}
		if !hasCVSS {
			issues = append(issues, fmt.Sprintf(
				"%s 报告必须包含完整的 CVSS 3.1 特征向量（CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:... 或全部 8 项指标 AV/AC/PR/UI/S/C/I/A）",
				tax.DisplayName))
		} else if vec != "" {
			if res, err := ParseAndScoreCVSS31(vec, p.Platform); err == nil {
				if okSev, reason := p.IsCVSSAllowed(res); !okSev {
					issues = append(issues, fmt.Sprintf(
						"%s 报告中的 CVSS 3.1 向量 %s 数学计算得分为 %.1f（%s），超出当前任务允许的严重度范围：%s",
						tax.DisplayName, res.Vector, res.Score, res.PlatformRating, reason))
				}
			}
		}
	}

	return issues
}
