package db

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/config"
)

const (
	// ScoringModeTaxonomyPriority indicates that a taxonomy's own canonical priority
	// tiers (e.g. P1-P5) govern finding severity rather than raw CVSS 3.1 base scores.
	ScoringModeTaxonomyPriority = "taxonomy_priority"
	// ScoringModeCVSS31 indicates that FIRST.org CVSS 3.1 mathematical scoring governs
	// severity banding alongside selected taxonomy categories.
	ScoringModeCVSS31 = "cvss31"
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
	ScoringMode          string             `json:"scoring_mode,omitempty"` // taxonomy_priority | cvss31
	Categories           []TaxonomyCategory `json:"categories"`
	VulnerableParts      []string           `json:"vulnerable_parts,omitempty"`
	CVSS31Metrics        []CVSSMetric       `json:"cvss31_metrics,omitempty"`
	SeverityBands        []SeverityBand     `json:"severity_bands,omitempty"`
	EvidenceRequirements []string           `json:"evidence_requirements,omitempty"`
	DefaultSelectedIDs   []string           `json:"default_selected_ids,omitempty"`
}

// EffectiveScoringMode returns the platform's scoring authority ("taxonomy_priority" or "cvss31").
// Platforms without a built-in taxonomy default to "cvss31".
func (p *ProgramProfile) EffectiveScoringMode() string {
	if p == nil {
		return ScoringModeCVSS31
	}
	if tax, ok := GetPlatformTaxonomy(p.Platform); ok && tax.ScoringMode != "" {
		return tax.ScoringMode
	}
	return ScoringModeCVSS31
}

// TaxonomyLookupMatch represents a ranked search hit across a platform's full taxonomy catalog.
type TaxonomyLookupMatch struct {
	Platform          string `json:"platform"`
	CategoryID        string `json:"category_id"`
	CategoryLabel     string `json:"category_label"`
	Priority          string `json:"priority,omitempty"`
	CanonicalSeverity string `json:"canonical_severity,omitempty"`
	Name              string `json:"name"`
	CWE               string `json:"cwe,omitempty"`
	Allowed           bool   `json:"allowed"`
	Tag               string `json:"tag"` // [ALLOWED] or [DISALLOWED]
	score             int
}

// TaxonomyResolution holds a resolved canonical taxonomy entry and whether it is permitted
// under the task's active ProgramProfile selection.
type TaxonomyResolution struct {
	Platform          string           `json:"platform"`
	ScoringMode       string           `json:"scoring_mode"`
	Entry             TaxonomyEntry    `json:"entry"`
	Category          TaxonomyCategory `json:"category"`
	InSelectedScope   bool             `json:"in_selected_scope"`
	CanonicalSeverity string           `json:"canonical_severity,omitempty"`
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

func stripTaxonomySuffix(s string) string {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	for _, suf := range []string{"[variant]", "[subcategory]"} {
		if strings.HasSuffix(lower, suf) {
			s = strings.TrimSpace(s[:len(s)-len(suf)])
			lower = strings.ToLower(s)
		}
	}
	return s
}

func normalizeTaxonomyKey(s string) string {
	s = stripTaxonomySuffix(s)
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "—", "-")
	s = strings.ReplaceAll(s, "–", "-")
	return strings.Join(strings.Fields(s), " ")
}

func taxonomyEntryCanonicalSeverity(cat TaxonomyCategory, e TaxonomyEntry) string {
	pri := strings.TrimSpace(e.Priority)
	if pri == "" {
		pri = strings.TrimSpace(cat.Priority)
	}
	if pri == "" {
		return ""
	}
	if norm, ok := NormalizeProgramSeverity(pri); ok {
		return norm
	}
	return ""
}

func taxonomyCategorySelectedMap(p *ProgramProfile) (*PlatformTaxonomy, map[string]bool) {
	tax, selected := SelectedTaxonomyCategories(p)
	if tax == nil {
		return nil, nil
	}
	selMap := make(map[string]bool, len(selected))
	for _, c := range selected {
		selMap[strings.ToLower(c.ID)] = true
	}
	return tax, selMap
}

func isTaxonomyEntryAllowed(p *ProgramProfile, cat TaxonomyCategory, e TaxonomyEntry, selMap map[string]bool) bool {
	if !selMap[strings.ToLower(cat.ID)] {
		return false
	}
	if p == nil {
		return true
	}
	if canonSev := taxonomyEntryCanonicalSeverity(cat, e); canonSev != "" {
		if ok, _ := p.IsSeverityAllowed(canonSev); !ok {
			return false
		}
	}
	return true
}

// ResolveTaxonomyEntry resolves rawEntry against the full catalog of p.Platform's built-in
// taxonomy (both selected and unselected categories) without platform-specific hardcoding.
func ResolveTaxonomyEntry(p *ProgramProfile, rawEntry string) (TaxonomyResolution, bool) {
	if p == nil || strings.TrimSpace(rawEntry) == "" {
		return TaxonomyResolution{}, false
	}
	tax, selMap := taxonomyCategorySelectedMap(p)
	if tax == nil {
		return TaxonomyResolution{}, false
	}
	mode := tax.ScoringMode
	if mode == "" {
		mode = ScoringModeCVSS31
	}
	normIn := normalizeTaxonomyKey(rawEntry)
	if normIn == "" {
		return TaxonomyResolution{}, false
	}
	// Strip optional trailing " - cwe-xxx" from input for flexible matching while preserving CWE check.
	inBase := normIn
	if idx := strings.LastIndex(inBase, " - cwe-"); idx > 0 {
		inBase = strings.TrimSpace(inBase[:idx])
	}
	for _, cat := range tax.Categories {
		for _, e := range cat.Entries {
			normName := normalizeTaxonomyKey(e.Name)
			cweLow := strings.ToLower(strings.TrimSpace(e.CWE))
			withCWE := normName
			if cweLow != "" && !strings.Contains(normName, cweLow) {
				withCWE = normName + " - " + cweLow
			}
			if normIn == normName || normIn == withCWE || inBase == normName {
				canonSev := taxonomyEntryCanonicalSeverity(cat, e)
				return TaxonomyResolution{
					Platform:          tax.Platform,
					ScoringMode:       mode,
					Entry:             e,
					Category:          cat,
					InSelectedScope:   isTaxonomyEntryAllowed(p, cat, e, selMap),
					CanonicalSeverity: canonSev,
				}, true
			}
		}
	}
	return TaxonomyResolution{}, false
}

var reTaxQuerySplit = regexp.MustCompile(`[^a-z0-9]+`)

// LookupTaxonomyEntries searches a platform's full built-in taxonomy (selected + unselected)
// and returns ranked matches tagged [ALLOWED] vs [DISALLOWED].
func LookupTaxonomyEntries(p *ProgramProfile, query string, limit int) []TaxonomyLookupMatch {
	if p == nil {
		return nil
	}
	tax, selMap := taxonomyCategorySelectedMap(p)
	if tax == nil {
		return nil
	}
	limit = resolveQueryLimit(limit, 15, 500)
	qNorm := normalizeTaxonomyKey(query)
	rawTokens := reTaxQuerySplit.Split(qNorm, -1)
	tokens := make([]string, 0, len(rawTokens))
	seenTok := map[string]bool{}
	for _, tok := range rawTokens {
		if len(tok) < 2 || seenTok[tok] {
			continue
		}
		seenTok[tok] = true
		tokens = append(tokens, tok)
	}

	var matches []TaxonomyLookupMatch
	for _, cat := range tax.Categories {
		for _, e := range cat.Entries {
			nameLow := normalizeTaxonomyKey(e.Name)
			cweLow := strings.ToLower(strings.TrimSpace(e.CWE))
			catLow := strings.ToLower(cat.ID + " " + cat.Label)
			hay := nameLow + " " + cweLow + " " + catLow

			score := 0
			if qNorm == "" {
				score = 1
			} else {
				if nameLow == qNorm || cweLow == qNorm {
					score += 100
				}
				if strings.Contains(nameLow, qNorm) {
					score += 60
				} else if cweLow != "" && strings.Contains(cweLow, qNorm) {
					score += 55
				} else if strings.Contains(catLow, qNorm) {
					score += 20
				}
				matchedToks := 0
				for _, tok := range tokens {
					if strings.Contains(nameLow, tok) {
						score += 18
						matchedToks++
					} else if cweLow != "" && strings.Contains(cweLow, tok) {
						score += 16
						matchedToks++
					} else if strings.Contains(hay, tok) {
						score += 8
						matchedToks++
					}
				}
				if len(tokens) > 1 && matchedToks == len(tokens) {
					score += 25
				}
			}
			if score <= 0 {
				continue
			}
			allowed := isTaxonomyEntryAllowed(p, cat, e, selMap)
			tag := "[DISALLOWED]"
			if allowed {
				tag = "[ALLOWED]"
			}
			pri := e.Priority
			if pri == "" {
				pri = cat.Priority
			}
			matches = append(matches, TaxonomyLookupMatch{
				Platform:          tax.Platform,
				CategoryID:        cat.ID,
				CategoryLabel:     cat.Label,
				Priority:          pri,
				CanonicalSeverity: taxonomyEntryCanonicalSeverity(cat, e),
				Name:              e.Name,
				CWE:               e.CWE,
				Allowed:           allowed,
				Tag:               tag,
				score:             score,
			})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		if matches[i].Allowed != matches[j].Allowed {
			return matches[i].Allowed
		}
		ri := SeverityRank(matches[i].CanonicalSeverity)
		rj := SeverityRank(matches[j].CanonicalSeverity)
		if ri != rj {
			return ri > rj
		}
		return matches[i].Name < matches[j].Name
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return matches
}

var (
	reReportDisclaimerLine = regexp.MustCompile(`(?i)(不建议提交|超出选定|超出.{0,12}范围|不在已勾选|不能套用|不满足.{0,12}限定|不属于|最接近已勾选|does\s+not\s+apply|not\s+applicable|do\s+not\s+submit|outside\s+(?:the\s+)?selected|does\s+not\s+qualify|non-qualifying|not\s+eligible|out\s+of\s+scope)`)
	reVulnPartMetaLine     = regexp.MustCompile(`(?im)(?:vulnerable\s*part|受影响部位|漏洞位置|受影响参数位置)\s*[:：|]\s*(.+)`)
	reDeclaredTaxonomyLine = regexp.MustCompile(`(?im)^(?:\|\s*|\s*[-*]\s*|\s*\*\*)?(?:bugcrowd\s+vrt|vrt(?:\s*匹配|\s*条目|\s*分类)?|taxonomy(?:\s*entry)?|vulnerability\s*type|漏洞分类|平台分类)\**(?:\s*[:：|]\s*)(.+)$`)
	reCVSS31Vector         = regexp.MustCompile(`(?i)CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]`)
	reCVSS31Metrics        = []*regexp.Regexp{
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

// containsUndisclaimedEntry reports whether needle appears in lowerReport outside a
// disclaimer/negation line (preventing "closest VRT X does NOT apply" from passing).
func containsUndisclaimedEntry(lowerReport, needle string) bool {
	if needle == "" {
		return false
	}
	lines := strings.Split(lowerReport, "\n")
	for i, line := range lines {
		if !strings.Contains(line, needle) {
			continue
		}
		// Check current line and immediately adjacent lines (for blockquote/table disclaimers).
		ctxWin := line
		if i > 0 {
			ctxWin = lines[i-1] + "\n" + ctxWin
		}
		if i+1 < len(lines) {
			ctxWin = ctxWin + "\n" + lines[i+1]
		}
		if reReportDisclaimerLine.MatchString(ctxWin) {
			continue
		}
		return true
	}
	return false
}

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
	// Only enforce hard report-write rejection when StrictTaxonomy (profile or global)
	// or explicit AllowedTaxonomyCategories is active.
	strictTax := p.StrictTaxonomy || config.Snapshot().StrictTaxonomy || config.Snapshot().Config.StrictTaxonomy
	if !strictTax && len(p.AllowedTaxonomyCategories) == 0 {
		return nil
	}
	if len(selected) == 0 {
		return []string{fmt.Sprintf("Program Profile (%s) 的 allowed_taxonomy_categories 未匹配任何有效分类", tax.DisplayName)}
	}

	lowerReport := strings.ToLower(report)
	var issues []string

	// 0. If the report explicitly declares a taxonomy entry in a metadata line that resolves
	// to an UNSELECTED category/priority, reject it immediately.
	for _, m := range reDeclaredTaxonomyLine.FindAllStringSubmatch(report, -1) {
		if len(m) < 2 {
			continue
		}
		val := strings.TrimSpace(m[1])
		// Strip Markdown backticks, bold markers, and trailing table pipe / arrow notes.
		val = strings.Trim(val, "|`* ")
		if arrow := strings.Index(val, "→"); arrow > 0 {
			val = strings.TrimSpace(val[:arrow])
		}
		if arrow := strings.Index(val, "->"); arrow > 0 {
			val = strings.TrimSpace(val[:arrow])
		}
		if sep := strings.Index(val, "——"); sep > 0 {
			val = strings.TrimSpace(val[:sep])
		}
		val = strings.Trim(val, "|`* ")
		if res, ok := ResolveTaxonomyEntry(p, val); ok && !res.InSelectedScope {
			issues = append(issues, fmt.Sprintf(
				"报告声明的分类条目 %q 属于未选中的 %s 分类 [%s]；若确认属未勾选级别，请改用 triage_finding 标记而不是写入报告",
				res.Entry.Name, tax.DisplayName, res.Category.Label))
		}
	}

	// 1. Check that at least one exact, UNDISCLAIMED entry from the SELECTED categories appears.
	matchedEntry := false
	for _, cat := range selected {
		for _, e := range cat.Entries {
			nameLow := strings.ToLower(strings.TrimSpace(e.Name))
			cweLow := strings.ToLower(strings.TrimSpace(e.CWE))
			if nameLow != "" && containsUndisclaimedEntry(lowerReport, nameLow) {
				if cweLow == "" || len(tax.VulnerableParts) == 0 || strings.Contains(lowerReport, cweLow) {
					matchedEntry = true
					break
				}
			}
			// Also match entries without trailing "[variant]"/"[subcategory]" suffix (e.g. Bugcrowd VRT).
			trimmed := strings.ToLower(stripTaxonomySuffix(e.Name))
			if trimmed != "" && trimmed != nameLow && containsUndisclaimedEntry(lowerReport, trimmed) {
				if cweLow == "" || len(tax.VulnerableParts) == 0 || strings.Contains(lowerReport, cweLow) {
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
		if len(tax.VulnerableParts) > 0 {
			issues = append(issues, fmt.Sprintf(
				"报告未包含所选 %s 分类 [%s] 中的精确漏洞名称与对应 CWE 编号（必须逐字保留所选分类中的官方名称和 CWE-XXX，不得用免责声明/否定句凑匹配）",
				tax.DisplayName, strings.Join(catLabels, ", ")))
		} else {
			issues = append(issues, fmt.Sprintf(
				"报告未引用所选 %s 分类 [%s] 中的有效（非否定/非免责声明）VRT/分类条目名称",
				tax.DisplayName, strings.Join(catLabels, ", ")))
		}
	}

	// 2. Schema-driven VulnerablePart validation (e.g. YesWeHack 13 official dropdown options)
	// strictly on structured metadata lines so generic prose ("path", "header", "others") cannot spoof it.
	if len(tax.VulnerableParts) > 0 {
		matchedPart := false
		for _, m := range reVulnPartMetaLine.FindAllStringSubmatch(report, -1) {
			if len(m) < 2 {
				continue
			}
			valLow := strings.ToLower(m[1])
			for _, vp := range tax.VulnerableParts {
				if strings.Contains(valLow, strings.ToLower(vp)) {
					matchedPart = true
					break
				}
			}
			if matchedPart {
				break
			}
		}
		if !matchedPart {
			issues = append(issues, fmt.Sprintf(
				"%s 报告必须在元数据行明确注明 Vulnerable Part（如 `Vulnerable Part: GET Parameter`，从官方选项中精确选择：%s）",
				tax.DisplayName, strings.Join(tax.VulnerableParts, " / ")))
		}
	}

	// 3. Schema-driven CVSS 3.1 mandatory validation for CVSS-scored platforms.
	// Requires a parseable canonical CVSS:3.1/... vector so mathematical IsCVSSAllowed cannot be bypassed.
	if tax.ScoringMode == ScoringModeCVSS31 && len(tax.CVSS31Metrics) > 0 {
		vec := ExtractCVSS31Vector(report)
		if vec == "" {
			issues = append(issues, fmt.Sprintf(
				"%s 报告必须包含可解析的官方 CVSS 3.1 特征向量（CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...）",
				tax.DisplayName))
		} else {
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

// ReportStructuredMeta carries structured platform/triage fields passed alongside
// update_finding_report (stored on findings columns so findings.report stays a clean
// Executive Summary -> Remediation body without internal scorecards).
type ReportStructuredMeta struct {
	Title           string
	Severity        string
	TaxonomyEntry   string
	VulnerablePart  string
	CVSSVector      string
	CWEID           string
	MetricRationale string
	TargetEndpoint  string
	HTTPMethod      string
	Parameter       string
	Preconditions   string
	ReportLang      string
}

var (
	reLeakInternalMarker = regexp.MustCompile(`(?i)\b(?:validate|povverify|pov|burpverify|burp|apifuzz|fuzz):[a-z0-9_.:-]+:[a-f0-9]{8,}:(?:pass|confirmed|verified)\b`)
	reLeakRootCauseKey   = regexp.MustCompile(`(?i)\broot_cause_key\b`)
	reLeakScorecardHead  = regexp.MustCompile(`(?im)^##+\s*(?:\d+\.\s*)?(?:Triage Scorecard|分诊评分卡|Verification,\s*Retests|复测记录与未验证边界)`)
	reLeakArtifactURI    = regexp.MustCompile(`(?i)\]\(artifact:\d+\)`)
	rePlaceholderToken   = regexp.MustCompile(`(?im)(?:\bTBD\b|\bTODO\b|<insert\b|\bplaceholder\b|\[insert\b)`)
	reFencedCodeBlock = regexp.MustCompile("(?s)```.*?```")
	reInlineCodeSpan  = regexp.MustCompile("`[^`\n]+`")
)

// SanitizeReportBody removes internal pipeline markers (povverify:/validate: lines,
// inline [Taxonomy:] / [CVSS 3.1:] bracket tags) and replaces artifact:<id> image
// links with uploaded filenames when resolved via artifactNames.
func SanitizeReportBody(md string, artifactNames map[int64]string) string {
	out := strings.ReplaceAll(md, "\r\n", "\n")
	if len(artifactNames) > 0 {
		reArt := regexp.MustCompile(`!\[([^\]]*)\]\(artifact:(\d+)\)`)
		out = reArt.ReplaceAllStringFunc(out, func(m string) string {
			sub := reArt.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			id, _ := strconv.ParseInt(sub[2], 10, 64)
			if name := strings.TrimSpace(artifactNames[id]); name != "" {
				return fmt.Sprintf("![%s](%s)", sub[1], name)
			}
			return m
		})
	}
	lines := strings.Split(out, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "[Taxonomy:") || strings.HasPrefix(trim, "[CVSS 3.1:") {
			continue
		}
		if reLeakInternalMarker.MatchString(trim) && (strings.Contains(strings.ToLower(trim), "marker") || strings.Contains(trim, "校验标记") || strings.HasPrefix(trim, "-") || strings.HasPrefix(trim, "*")) {
			continue
		}
		kept = append(kept, ln)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

// reportNarrativeStats counts Han runes vs ASCII letters in prose lines
// (excluding fenced code blocks, inline code spans, and URLs).
func reportNarrativeStats(md string) (han int, latin int) {
	stripped := reFencedCodeBlock.ReplaceAllString(md, "")
	stripped = reInlineCodeSpan.ReplaceAllString(stripped, "")
	for _, ln := range strings.Split(stripped, "\n") {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "http://") || strings.HasPrefix(trim, "https://") {
			continue
		}
		for _, r := range trim {
			if unicode.Is(unicode.Han, r) {
				han++
			} else if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				latin++
			}
		}
	}
	return han, latin
}

// ValidateUniversalTriageReport validates a report drafted by Reporter against
// the requested language (en/zh), 8-section bug-bounty structure, anti-internal-leak
// rules, and platform taxonomy/VRT/CVSS rules (combining structured metadata + Markdown).
func ValidateUniversalTriageReport(p *ProgramProfile, reportMd, lang string, meta *ReportStructuredMeta, f *DBFinding) []string {
	var issues []string
	body := strings.TrimSpace(reportMd)
	if body == "" {
		return []string{"报告正文不能为空"}
	}
	normLang, _ := NormalizeReportLanguage(lang)
	if normLang == "" && p != nil {
		normLang = p.EffectiveReportLanguage()
	}
	if normLang == "" {
		normLang = ReportLangZH
	}

	strictTax := (p != nil && p.StrictTaxonomy) || config.Snapshot().StrictTaxonomy || config.Snapshot().Config.StrictTaxonomy

	// 1. Language Check (EN vs ZH; hard enforcement when StrictTaxonomy is active).
	if strictTax {
		han, latin := reportNarrativeStats(body)
		if normLang == ReportLangEN {
			if strings.Contains(body, "## 漏洞概述") || strings.Contains(body, "## 复现步骤") || strings.Contains(body, "## 修复建议") || strings.Contains(body, "## 根因分析") || han > 40 {
				issues = append(issues, "当前任务配置为英文报告（report_language=en），请全篇使用专业英文撰写（不得包含中文标题或大段中文正文），从 `## Executive Summary` 开始。")
			}
		} else if normLang == ReportLangZH {
			if strings.Contains(body, "## Executive Summary") || strings.Contains(body, "## Step-by-Step Reproduction") || (han < 15 && latin > 120) {
				issues = append(issues, "当前任务配置为中文报告（report_language=zh），请使用专业中文撰写章节标题与正文，从 `## 漏洞概述` 开始。")
			}
		}
	}

	// 2. Clean Bug-Bounty Structure Checks.
	if reLeakScorecardHead.MatchString(body) {
		issues = append(issues, "报告正文不得包含 `Triage Scorecard`、`分诊评分卡` 或 `Verification, Retests` 表格/小节（平台字段由平台助手外置展示）；报告应直接从 Executive Summary / 漏洞概述开始并止步于 Remediation Guidance / 修复建议。")
	}
	if reLeakInternalMarker.MatchString(body) {
		issues = append(issues, "报告正文不得包含内部验证签名串（povverify:/validate:/burpverify:）；请移除内部流水线标记。")
	}
	if reLeakRootCauseKey.MatchString(body) {
		issues = append(issues, "根因分析正文不得出现内部字段名 `root_cause_key`，请用自然语言写「存在相同根因的其他受影响端点」。")
	}
	if reLeakArtifactURI.MatchString(body) {
		issues = append(issues, "截图引用请写实际截图文件名（例如 `![说明](screenshot.png)`），不要在对外报告正文残留内部 `artifact:<id>` 占位。")
	}
	// Strip code blocks when checking placeholder words so code comments don't false-trigger.
	proseOnly := reFencedCodeBlock.ReplaceAllString(body, "")
	if rePlaceholderToken.MatchString(proseOnly) {
		issues = append(issues, "报告存在未完成的占位符（TBD / TODO / placeholder / <insert>）；请替换为真实验证内容或移除未验证陈述。")
	}

	if strictTax {
		low := strings.ToLower(body)
		if normLang == ReportLangEN {
			if !strings.Contains(low, "executive summary") && !strings.Contains(low, "## summary") {
				issues = append(issues, "英文报告必须直接以 `## Executive Summary` 开头。")
			}
			if !strings.Contains(low, "reproduction") && !strings.Contains(low, "steps to reproduce") {
				issues = append(issues, "英文报告缺少 `## Step-by-Step Reproduction` 章节。")
			}
			if !strings.Contains(low, "remediation") {
				issues = append(issues, "英文报告缺少 `## Remediation Guidance` 章节。")
			}
		} else {
			if !strings.Contains(body, "漏洞概述") && !strings.Contains(body, "## 概述") {
				issues = append(issues, "中文报告必须从 `## 漏洞概述` 开始。")
			}
			if !strings.Contains(body, "复现步骤") {
				issues = append(issues, "中文报告缺少 `## 分步复现步骤` 章节。")
			}
			if !strings.Contains(body, "修复建议") {
				issues = append(issues, "中文报告缺少 `## 修复建议` 章节。")
			}
		}
	}

	// 3. Validate platform taxonomy, VulnerablePart, CVSS vector & severity bounds
	// using combined structured metadata + findings columns + report body so the report
	// text itself doesn't have to include a Scorecard table to satisfy ValidateReportAgainstTaxonomy.
	if p != nil && !p.IsZero() {
		var syn strings.Builder
		syn.WriteString(body)
		syn.WriteByte('\n')
		addMeta := func(k, v string) {
			if s := strings.TrimSpace(v); s != "" {
				syn.WriteString(k)
				syn.WriteString(": ")
				syn.WriteString(s)
				syn.WriteByte('\n')
			}
		}
		if meta != nil {
			addMeta("Taxonomy Entry", meta.TaxonomyEntry)
			addMeta("Vulnerable Part", meta.VulnerablePart)
			addMeta("CVSS Vector", meta.CVSSVector)
			addMeta("CWE", meta.CWEID)
		}
		if f != nil {
			addMeta("Taxonomy Entry", f.TaxonomyEntry)
			addMeta("Vulnerable Part", f.VulnerablePart)
			addMeta("CVSS Vector", f.CVSSVector)
			addMeta("CWE", f.CWEID)
			if f.Evidence != "" {
				if taxTag := ExtractTaxonomyTagFromEvidence(f.Evidence); taxTag != "" {
					addMeta("Taxonomy Entry", taxTag)
				}
				if vec := ExtractCVSS31Vector(f.Evidence); vec != "" {
					addMeta("CVSS Vector", vec)
				}
			}
		}
		issues = append(issues, ValidateReportAgainstTaxonomy(p, syn.String())...)
	}

	return issues
}

var reEvidenceTaxTag = regexp.MustCompile(`(?i)\[Taxonomy:\s*([^|\]]+?)(?:\s*\|[^\]]*)?\]`)

// ExtractTaxonomyTagFromEvidence extracts a stored `[Taxonomy: ...]` entry from evidence.
func ExtractTaxonomyTagFromEvidence(evidence string) string {
	if m := reEvidenceTaxTag.FindStringSubmatch(evidence); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}
