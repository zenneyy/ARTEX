package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// FindingAuditor backs programmatic false-positive auditing and status triage on
// persisted findings without coupling agent tools directly to *db.DB.
type FindingAuditor interface {
	GetFindingByIDOrNodeID(ctx context.Context, idOrNodeID int64) (*db.DBFinding, error)
	ListFindingsByTask(ctx context.Context, taskID int64, limit int) ([]*db.DBFinding, error)
	SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error)
}

func (t *ToolSet) SetFindingAuditor(a FindingAuditor)   { t.findingAuditor = a }
func (w *Worker) SetFindingAuditor(a FindingAuditor)    { w.findingAuditor = a }
func (p *Planner) SetFindingAuditor(a FindingAuditor)   { p.findingAuditor = a }
func (m *MainAgent) SetFindingAuditor(a FindingAuditor) { m.findingAuditor = a }

type findingAuditCandidate struct {
	TaskID         int64
	VulnClass      string
	Name           string
	Severity       string
	CVSSVector     string
	TaxonomyEntry  string
	Summary        string
	Evidence       string
	RootCauseKey   string
	AssetIDs       []int64
	TrafficRefs    []db.TrafficRef
	ProgramProfile *db.ProgramProfile
}

type findingAuditReport struct {
	Verdict           string                 `json:"verdict"` // pass | quarantine | needs_verification | duplicate | reject_false_positive
	Score             int                    `json:"score"`   // 0..100
	Reasons           []string               `json:"reasons,omitempty"`
	SimilarFindingIDs []int64                `json:"similar_finding_ids,omitempty"`
	RecommendedAction string                 `json:"recommended_next_step,omitempty"`
	CVSS              *db.CVSS31Result       `json:"cvss,omitempty"`
	Taxonomy          *db.TaxonomyResolution `json:"taxonomy,omitempty"`
	Quarantined       bool                   `json:"quarantined,omitempty"`
	QuarantineReason  string                 `json:"quarantine_reason,omitempty"`
}

var placeholderEvidenceValues = map[string]bool{
	"":            true,
	"tbd":         true,
	"todo":        true,
	"n/a":         true,
	"na":          true,
	"none":        true,
	"null":        true,
	"placeholder": true,
	"pending":     true,
	"<no output>": true,
	"no output":   true,
	"example":     true,
	"-":           true,
}

func hasProofRoleTrafficRef(refs []db.TrafficRef) bool {
	for _, r := range refs {
		role := strings.ToLower(strings.TrimSpace(r.Role))
		if role == "proof" || role == "verification" {
			return true
		}
	}
	return false
}

func hasConcreteProofSignal(evidence, summary string, refs []db.TrafficRef) bool {
	if hasProofRoleTrafficRef(refs) {
		return true
	}
	if hasMechanicalVerification(evidence) {
		return true
	}
	comb := strings.ToLower(evidence + "\n" + summary)
	proofSignals := []string{
		"sqlmap", "nuclei",
		"alg\":\"none", "alg': 'none", "alg:none", "access-control-allow-credentials",
		"collaborator", "interactsh", "dnslog", "169.254.169.254",
		"union select", "root:x:0:0", "uid=0",
		"addresssanitizer", "sigsegv", "sigabrt", "sigill", "sigbus", "segmentation fault",
		"use-after-free", "buffer-overflow", "heap-buffer-overflow", "stack-buffer-overflow",
		"double-free", "null-dereference", "out-of-bounds", "backtrace",
	}
	for _, sig := range proofSignals {
		if strings.Contains(comb, sig) {
			return true
		}
	}
	// Allow concise HTTP JSON/sensitive-data/redirect/diff PoCs (including non-200 proofs) without allowing bare 200/403/{ or bare curl
	hasHTTP := strings.Contains(comb, "http/1.") || strings.Contains(comb, "http/2") ||
		strings.Contains(comb, "http/3") || strings.Contains(comb, "status=") ||
		strings.Contains(comb, "status:") || strings.Contains(comb, "\"status\":") ||
		strings.Contains(comb, "status_code") || strings.Contains(comb, "200 ok") ||
		strings.Contains(comb, "201 created") || strings.Contains(comb, "204 no content") ||
		strings.Contains(comb, "302 found") || strings.Contains(comb, "401 unauthorized") ||
		strings.Contains(comb, "403 forbidden") || strings.Contains(comb, "500 internal")
	if hasHTTP && (strings.Contains(comb, "\"email\"") || strings.Contains(comb, "\"token\"") || strings.Contains(comb, "\"secret\"") ||
		strings.Contains(comb, "\"password\"") || strings.Contains(comb, "secret") || strings.Contains(comb, "admin") || strings.Contains(comb, "victim") ||
		strings.Contains(comb, "besitzerid") || strings.Contains(comb, "location:") ||
		strings.Contains(comb, "diff:") || strings.Contains(comb, "baseline") ||
		strings.Contains(comb, "\"diff\"") || strings.Contains(comb, "\"proof\"") || strings.Contains(comb, "\"changed_keys\"") ||
		strings.Contains(comb, "openid") || strings.Contains(comb, "session_key") || strings.Contains(comb, "jwt") ||
		strings.Contains(comb, "身份证") || strings.Contains(comb, "手机号") || strings.Contains(comb, "银行卡") ||
		strings.Contains(comb, "save_evidence") || strings.Contains(comb, "artifact_id") ||
		strings.Contains(comb, "exfiltrat") || strings.Contains(comb, "leaked") ||
		strings.Contains(comb, "modified") || strings.Contains(comb, "deleted") ||
		strings.Contains(comb, "traceback") || strings.Contains(comb, "exception")) {
		return true
	}
	return hasStructuredStateOrTimingProof(comb)
}

var (
	reStructuredDiffProof  = regexp.MustCompile(`(?i)(?:(?:"(?:baseline|baseline_status)"|baseline\s*[:=]).*(?:"(?:proof|proof_status|diff|status_diff|body_diff|changed_keys)"|probe|variant|unauth|victim|status|diff:|vs\b)|(?:"(?:diff|status_diff|body_diff|response_diff|changed_keys)"|diff)\s*[:=].*(?:200|201|204|302|401|403|500|bytes|len|\[|\{))`)
	reStructuredTimeSignal = regexp.MustCompile(`(?i)\b(?:elapsed|latency|delay|duration|response[ _-]?time|timing|pg_sleep|sleep|waitfor\s+delay|benchmark)\b`)
	reStructuredTimeUnit   = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds)\b`)
	reNumericStateNoun     = regexp.MustCompile(`(?i)\b(?:balance|credits?|amount|quantity|stock|inventory|quota|counter|race|concurrent)\b`)
	reNumericStateDelta    = regexp.MustCompile(`(?i)(?:\b\d+\s*->\s*-?\d+\b|\b\d+/\d+\s*(?:succeeded|accepted|200)\b|\bsucceeded\s*[:=]\s*\d+|\bbefore\b.*\bafter\b|\binitial\b.*\bfinal\b)`)
)

func hasStructuredStateOrTimingProof(comb string) bool {
	if reStructuredDiffProof.MatchString(comb) {
		return true
	}
	if reStructuredTimeSignal.MatchString(comb) && (reStructuredTimeUnit.MatchString(comb) || strings.Contains(comb, "baseline")) {
		return true
	}
	if reNumericStateNoun.MatchString(comb) && reNumericStateDelta.MatchString(comb) {
		return true
	}
	return false
}

func isBannerOnlyHeuristic(evidence, summary string, refs []db.TrafficRef) bool {
	if hasProofRoleTrafficRef(refs) {
		return false
	}
	comb := strings.ToLower(evidence + "\n" + summary)
	speculativePhrases := []string{
		"based on version", "version match", "banner match", "detected version",
		"theoretical", "not exploited", "could not verify", "unable to verify",
		"unverified", "might be vulnerable", "may be vulnerable", "potentially vulnerable",
		"appears to be vulnerable", "仅凭版本", "疑似漏洞", "未能触发", "未实际验证", "理论存在",
	}
	flagged := false
	for _, ph := range speculativePhrases {
		if strings.Contains(comb, ph) {
			flagged = true
			break
		}
	}
	if !flagged {
		return false
	}
	// Only clear speculative flag on unambiguous execution proof (never bare http/1. or negated "not reproduced").
	hasReproduced := strings.Contains(comb, "reproduced") &&
		!strings.Contains(comb, "not reproduced") &&
		!strings.Contains(comb, "unreproduced")
	return !hasMechanicalVerification(evidence) &&
		!hasReproduced &&
		!strings.Contains(comb, "addresssanitizer") &&
		!strings.Contains(comb, "collaborator interaction") &&
		!strings.Contains(comb, "uid=0")
}

var (
	reStoredTaxonomyTag    = regexp.MustCompile(`(?i)\[Taxonomy:\s*([^|\]]+?)(?:\s*\|[^\]]*)?\]`)
	reBlockedNoExec        = regexp.MustCompile(`(?i)(has_marker\s*[:=]\s*0|脚本执行.{0,24}(?:未闭环|未达成|被.{0,10}(?:阻断|拦截)|失败)|script\s+execution.{0,24}(?:blocked|not\s+achieved|failed)|waf.{0,30}(?:403|blocked|拦截|阻断).{0,40}(?:not\s+executed|no\s+bypass|未发现可用绕过|未执行|未完成|未闭环)|l3\s+not\s+demonstrated|blocked\s+by\s+waf.{0,30}not\s+executed)`)
	reBypassSucceeded      = regexp.MustCompile(`(?i)(has_marker\s*[:=]\s*[1-9]|bypass\s+succeeded|waf\s+bypass\s+confirmed|dialog(?:s)?\s*[:=]\s*\[['"]|executed\s+in\s+(?:chromium|browser|dom)|成功绕过\s*waf\s*并执行)`)
	reRawSocketOnly        = regexp.MustCompile(`(?i)(raw[- ]socket\s+only|only\s+(?:(?:reproducible|triggerable|reachable)\s+)?via\s+raw[- ]socket|browsers?\s+(?:automatically\s+)?(?:percent[- ]?encodes?|encodes?|normalizes?|cannot\s+send)|浏览器(?:自动编码|无法发送|不可达)|仅限原始\s*socket)`)
	reSourceMapFinding     = regexp.MustCompile(`(?i)(source\s*map|sourcemap|\.js\.map|cwe-540|sourcescontent)`)
	reNoSecretsFound       = regexp.MustCompile(`(?i)(secret_signals\s*[:=]\s*0|secrets?\s*[:=]\s*0|no\s+(?:live\s+)?secrets?(?:\s+found)?|zero\s+secrets|无密钥|未发现.{0,6}(?:密钥|凭据|secret)|纯源码结构)`)
	reVerifiedSecretImpact = regexp.MustCompile(`(?i)(valid(?:ated)?\s+(?:aws|api|cloud|db|admin)\s+(?:key|token|credential)|verified\s+(?:credential|secret|rce|auth\s+bypass)|可用凭据已验证|登录成功|accesskeyid\s*[:=])`)
	reUUIDNonIterableProof = regexp.MustCompile(`(?i)(uuid\s*v?4|guid|non-iterable|unguessable|不可枚举|随机\s*uuid|无法枚举)`)
	reUUIDLeakProven       = regexp.MustCompile(`(?i)(uuid\s+(?:leak|disclos|enumerat)\w*\s+(?:confirmed|verified|proven)|leaked\s+(?:victim'?s?\s+)?uuid|已实证.{0,12}uuid\s*泄露)`)
	reUUIDNoLeakAdmission  = regexp.MustCompile(`(?i)(未证明.{0,12}(?:枚举|泄露)|未验证.{0,16}(?:uuid|获取面)|no\s+(?:uuid\s+)?(?:leak|enumeration)\s+(?:path|found|proven)|must\s+know\s+(?:the\s+)?victim'?s?\s+uuid)`)
)

func extractStoredTaxonomyEntry(evidence string) string {
	if m := reStoredTaxonomyTag.FindStringSubmatch(evidence); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// evaluateProofConsistency detects unambiguous self-contradictions between a finding's
// claimed class/taxonomy and its own evidence (works both WITH and WITHOUT a VRT configured).
// Returns (verdict, quarantine, reason, recommendedAction); empty verdict means consistent.
func evaluateProofConsistency(c findingAuditCandidate, taxRes *db.TaxonomyResolution) (string, bool, string, string) {
	claimText := strings.ToLower(strings.TrimSpace(c.VulnClass + " " + c.Name + " " + c.TaxonomyEntry))
	if taxRes != nil {
		claimText += " " + strings.ToLower(taxRes.Entry.Name)
	}
	evText := strings.TrimSpace(c.Evidence + "\n" + c.Summary)
	evLow := strings.ToLower(evText)

	// 1. WAF-blocked / unexecuted script or code execution claim (never blocks if a separate bypass succeeded).
	isExecClaim := strings.Contains(claimText, "xss") || strings.Contains(claimText, "cross-site scripting") ||
		strings.Contains(claimText, "rce") || strings.Contains(claimText, "command injection") ||
		strings.Contains(claimText, "ssti") || strings.Contains(claimText, "code execution") ||
		strings.Contains(claimText, "sqli") || strings.Contains(claimText, "sql injection")
	if isExecClaim && reBlockedNoExec.MatchString(evText) && !reBypassSucceeded.MatchString(evText) {
		return "needs_verification", false,
			"证据明确显示执行被 WAF/网关阻断且尚未完成绕过闭环（如 HAS_MARKER: 0 / 脚本执行未闭环），不能直接按已执行漏洞上报",
			"请继续用 validate_finding 或变体载荷完成真实绕过与执行验证（或把未闭环线索写入 record_fact）；若仅证明 HTML 标签注入且无脚本执行，请按实际已证实的类别重新定级"
	}

	// 2. Browser-unreachable / raw-socket-only client-side claim (browsers normalize/encode the syntax).
	isClientClaim := strings.Contains(claimText, "xss") || strings.Contains(claimText, "cross-site scripting") ||
		strings.Contains(claimText, "open redirect") || strings.Contains(claimText, "cors") ||
		strings.Contains(claimText, "client-side")
	if isClientClaim && reRawSocketOnly.MatchString(evText) && !reBypassSucceeded.MatchString(evText) {
		return "needs_verification", false,
			"证据表明该载荷仅在原始 Socket 下触发且现代浏览器会自动编码/无法发送，未构成真实浏览器可利用漏洞",
			"请验证现代浏览器可直达的复现路径（Headless Chromium 执行证明）；若无法从浏览器触发，改用 record_fact 记录而非 report_finding"
	}

	// 3. Secret-less public source map / JS bundle disclosure -> Informational (quarantine, never medium/high).
	if reSourceMapFinding.MatchString(claimText+" "+evLow) && reNoSecretsFound.MatchString(evText) && !reVerifiedSecretImpact.MatchString(evText) {
		allowsInfo := c.ProgramProfile != nil && c.ProgramProfile.AllowsInformative()
		if !allowsInfo {
			return "quarantine", true,
				"仅暴露公开前端 Source Map / 构建产物且未检出可用密钥或实质安全影响（secret_signals=0），属 Informational / P5 侦察线索，已自动隔离并跳过自动报告",
				"把还原出的接口与路由写入 record_fact 继续挖掘服务端越权/注入漏洞；仅在验证出真实可用凭据或可利用漏洞后再 report_finding"
		}
	}

	// 4. Identifier-model mismatch: claims Iterable Object Identifiers while evidence explicitly
	// states random UUIDv4 / GUID / non-iterable with no proven leak/enumeration path.
	if strings.Contains(claimText, "iterable object identifier") && !strings.Contains(claimText, "non-iterable") &&
		reUUIDNonIterableProof.MatchString(evText) && !reUUIDLeakProven.MatchString(evText) &&
		(reUUIDNoLeakAdmission.MatchString(evText) || strings.Contains(evLow, "uuid v4") || strings.Contains(evLow, "uuidv4")) {
		hint := "请改用 Complex Object Identifiers (GUID/UUID) 条目重新分类，或先追查并证明可泄露/枚举受害者 UUID 的利用链后再按 Iterable/Chained 上报"
		if c.ProgramProfile != nil {
			if cands := db.LookupTaxonomyEntries(c.ProgramProfile, "IDOR GUID UUID", 3); len(cands) > 0 {
				var names []string
				for _, m := range cands {
					names = append(names, fmt.Sprintf("%s %s (%s)", m.Tag, m.Name, m.CategoryID))
				}
				hint = "证据明确说明对象 ID 为随机 UUID/GUID 且未证明枚举或泄露路径，不得套用 Iterable Object Identifiers；候选条目: " + strings.Join(names, "; ")
			}
		}
		return "needs_verification", false,
			"分类与证据冲突：申报了 Iterable Object Identifiers，但证据显示对象标识符为不可枚举的随机 UUID/GUID 且未证明泄露路径",
			hint
	}

	// 5. IDOR / Info-Disclosure Sensitivity Gate: prevent P5 / non-sensitive metadata (user_name,
	// org/school, team, display flags) from being over-claimed as View Sensitive Information (P1–P3 / Medium+).
	isHighOrMedClaim := strings.EqualFold(c.Severity, db.SeverityExceptional) ||
		strings.EqualFold(c.Severity, db.SeverityCritical) ||
		strings.EqualFold(c.Severity, db.SeverityHigh) ||
		strings.EqualFold(c.Severity, db.SeverityMedium)
	isSensitiveDataClaim := (strings.Contains(claimText, "view sensitive information") ||
		strings.Contains(claimText, "sensitive data exposure") ||
		strings.Contains(claimText, "pii") ||
		((strings.Contains(claimText, "idor") || strings.Contains(claimText, "info_disclosure")) && isHighOrMedClaim)) &&
		!strings.Contains(claimText, "view non-sensitive information")
	if isSensitiveDataClaim {
		hasNonSensitiveMeta := regexp.MustCompile(`(?i)\b(?:user_name|user_orgs|user_team|user_trained_status|user_is_student|display_name|avatar|bio)\b`).MatchString(evText)
		hasSensitivePIIOrWrite := regexp.MustCompile(`(?i)\b(?:email|e-mail|phone|mobile|address|ssn|passport|birth|dob|iban|credit_card|card_number|invoice|payment|balance|salary|medical|password|passwd|secret|token|api_key|accesskey|private_key|private_message|openid|session_key|jwt|admin|modify|updated|deleted|written|write|overwrite|union\s+select|root:x:0:0|uid=0)\b`).MatchString(evText) ||
			strings.Contains(evLow, "not public") || strings.Contains(evLow, "非公开") || strings.Contains(evLow, "private") || strings.Contains(evLow, "身份证") || strings.Contains(evLow, "手机号") || strings.Contains(evLow, "银行卡")
		if hasNonSensitiveMeta && !hasSensitivePIIOrWrite && !hasProofRoleTrafficRef(c.TrafficRefs) {
			return "needs_verification", false,
				"证据仅展示普通用户元数据（如用户名/组织/团队/培训或学生标记），未证明包含私密 PII（邮箱/手机/地址/凭据/财务）或非公开状态对比，不得高估为 Sensitive Information (P3/Medium+)",
				"若存在真实私密 PII 字段或页面权限对照请写入 evidence；若仅属公开/非敏感元数据，请按 Bugcrowd VRT P5 `View Non-Sensitive Information` 如实定级或降级记录到 record_fact"
		}
	}

	// 6. IDOR Enumeration / AT:N Proof Gate: prevent single-opaque-ID lookup claims from claiming
	// Iterable (P1-P3) or AT:N without multi-ID or listing/leak proof.
	if (strings.Contains(claimText, "iterable object identifier") || strings.Contains(claimText, "idor")) &&
		!strings.Contains(claimText, "view non-sensitive information") &&
		!reUUIDNonIterableProof.MatchString(evText) &&
		isHighOrMedClaim {
		cleanedIDScan := regexp.MustCompile(`(?i)\bHTTP/\d(?:\.\d)?\b|/v\d+(?:/|\b)|/(?:19|20)\d{2}/(?:0?[1-9]|1[0-2])(?:/(?:0?[1-9]|[12]\d|3[01]))?\b|\b(?:19|20)\d{2}[-/](?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])\b`).ReplaceAllString(evText, " ")
		idHits := regexp.MustCompile(`(?i)(?:\b(?:id|user_id|account_id|invoice_id|draft_id|order_id|q)\s*[:=]\s*\d+\b|/\d{1,12}\b)`).FindAllString(cleanedIDScan, 6)
		uniqueIDs := map[string]bool{}
		for _, h := range idHits {
			uniqueIDs[strings.ToLower(strings.TrimSpace(h))] = true
		}
		hasMultiOrLeak := len(uniqueIDs) >= 2 ||
			len(c.TrafficRefs) >= 2 ||
			regexp.MustCompile(`(?i)(?:sequential|enumerat|adjacent|iterable|account\s+a.*account\s+b|user\s+a.*user\s+b|账号\s*a.*账号\s*b|用户\s*a.*用户\s*b|/list|/search|/users|measurement\s+data)`).MatchString(evText)
		if !hasMultiOrLeak && strings.Contains(claimText, "iterable") {
			return "needs_verification", false,
				"申报 Iterable Object Identifiers 缺少可枚举性证明：仅演示单一静态 ID 且未展示至少两个跨对象 ID、列表接口或公开 ID 泄露源（复核时易被按 AT:P 降级）",
				"补充至少第二个跨账号/相邻 ID 查询对比或列表/公开泄露接口证明可枚举性后再上报，否则请按 Complex Object Identifiers (P4) 处理"
		}
	}

	return "", false, "", ""
}

func normalizeAuditKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Join(strings.Fields(s), " ")
}

func assetsOverlap(a, b []int64) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	set := make(map[int64]bool, len(a))
	for _, id := range a {
		set[id] = true
	}
	for _, id := range b {
		if set[id] {
			return true
		}
	}
	return false
}

func normalizeAuditRootKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 4 {
		return ""
	}
	return strings.Join(strings.Fields(s), "-")
}

func evaluateFindingCandidate(c findingAuditCandidate, existing []*db.DBFinding) findingAuditReport {
	rep := findingAuditReport{Verdict: "pass", Score: 85}

	platform := ""
	scoringMode := db.ScoringModeCVSS31
	if c.ProgramProfile != nil {
		platform = c.ProgramProfile.Platform
		scoringMode = c.ProgramProfile.EffectiveScoringMode()
	}
	effectiveSev := strings.ToLower(strings.TrimSpace(c.Severity))
	if normSev, ok := db.NormalizeProgramSeverity(effectiveSev); ok {
		effectiveSev = normSev
	}

	// 1. Resolve platform taxonomy entry (when built-in taxonomy is active) BEFORE CVSS scoring
	// so taxonomy-priority platforms keep canonical priority authoritative over raw CVSS base scores.
	rawTaxEntry := strings.TrimSpace(c.TaxonomyEntry)
	if rawTaxEntry == "" {
		rawTaxEntry = extractStoredTaxonomyEntry(c.Evidence)
	}
	var taxRes *db.TaxonomyResolution
	hasBuiltInTax := false
	taxonomyRequired := false
	if c.ProgramProfile != nil && !c.ProgramProfile.IsZero() {
		if _, ok := db.GetPlatformTaxonomy(c.ProgramProfile.Platform); ok {
			hasBuiltInTax = true
			taxonomyRequired = c.ProgramProfile.StrictTaxonomy || len(c.ProgramProfile.AllowedTaxonomyCategories) > 0
			if rawTaxEntry != "" {
				if resolved, ok := db.ResolveTaxonomyEntry(c.ProgramProfile, rawTaxEntry); ok {
					taxRes = &resolved
					rep.Taxonomy = taxRes
				}
			}
		}
	}

	// 2. Mathematical FIRST.org CVSS 3.1 evaluation (target-agnostic, zero domain hardcoding).
	// On cvss31-authority platforms, computed CVSS score governs severity.
	// On taxonomy_priority platforms, CVSS 0.0 (zero CIA impact) still quarantines, but raw
	// CVSS 4.x-6.x CANNOT promote a taxonomy-priority P4/P5 entry into P3.
	rawVec := strings.TrimSpace(c.CVSSVector)
	if rawVec == "" {
		rawVec = db.ExtractCVSS31Vector(c.Evidence + "\n" + c.Summary)
	}
	if rawVec != "" {
		if res, err := db.ParseAndScoreCVSS31(rawVec, platform); err == nil {
			rep.CVSS = res
			if scoringMode == db.ScoringModeCVSS31 || taxRes == nil || taxRes.CanonicalSeverity == "" {
				effectiveSev = res.InternalSeverity
			}
			// Enforce conservative CVSS over-claim prevention on CVSS-scored platforms (or explicit CVSS checks).
			if overclaims := db.AssessCVSSOverclaimRisks(res, c.VulnClass, c.Name, c.Summary, c.Evidence); len(overclaims) > 0 {
				rep.Verdict = "needs_verification"
				rep.Score = 35
				rep.Reasons = append(rep.Reasons, overclaims...)
				rep.RecommendedAction = "请按实测条件修正 CVSS 3.1 向量或补充对应可复现非特权/远程实证（避免 AV:N/PR:N/S:C/C:H 虚高被驳回）"
				return rep
			}
		}
	}
	if taxRes != nil && taxRes.ScoringMode == db.ScoringModeTaxonomyPriority && taxRes.CanonicalSeverity != "" {
		effectiveSev = taxRes.CanonicalSeverity
	}

	// 3. Program Profile exclusions (hard reject), taxonomy scope check, and severity-band quarantine.
	if c.ProgramProfile != nil && !c.ProgramProfile.IsZero() {
		if excluded, reason := c.ProgramProfile.IsVulnClassExcluded(c.VulnClass, c.Name, c.Summary); excluded {
			rep.Verdict = "reject_false_positive"
			rep.Score = 15
			rep.Reasons = append(rep.Reasons, reason)
			rep.RecommendedAction = "该漏洞类型已被任务 Program Profile 排除，禁止调用 report_finding"
			return rep
		}
		if hasBuiltInTax && rawTaxEntry != "" && taxRes == nil {
			sugs := db.LookupTaxonomyEntries(c.ProgramProfile, rawTaxEntry+" "+c.VulnClass+" "+c.Name, 5)
			var lines []string
			for _, m := range sugs {
				lines = append(lines, fmt.Sprintf("%s %s (%s)", m.Tag, m.Name, m.CategoryID))
			}
			rep.Verdict = "needs_verification"
			rep.Score = 35
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("taxonomy_entry %q 不在 %s 官方分类表中", rawTaxEntry, c.ProgramProfile.Platform))
			if len(lines) > 0 {
				rep.RecommendedAction = "请先调用 lookup_platform_taxonomy 选择精确条目后重试；候选: " + strings.Join(lines, " | ")
			} else {
				rep.RecommendedAction = "请先调用 lookup_platform_taxonomy 检索精确官方条目后重试"
			}
			return rep
		}
		if taxRes != nil && !taxRes.InSelectedScope {
			rep.Verdict = "quarantine"
			rep.Score = 25
			rep.Quarantined = true
			rep.QuarantineReason = fmt.Sprintf("平台分类 %q 属于未勾选的 %s（%s）", taxRes.Entry.Name, taxRes.Category.Label, db.PlatformSeverityLabel(platform, effectiveSev))
			rep.Reasons = append(rep.Reasons, rep.QuarantineReason)
			rep.RecommendedAction = "已自动隔离留档并跳过自动报告，避免消耗报告额度；若存在可串联的升级路径（如 UUID 泄露或同类端点），可继续升级为允许级别"
			return rep
		}
		var sevAllowed bool
		var sevReason string
		if scoringMode == db.ScoringModeTaxonomyPriority && taxRes != nil && taxRes.CanonicalSeverity != "" {
			sevAllowed, sevReason = c.ProgramProfile.IsSeverityAllowed(taxRes.CanonicalSeverity)
		} else if rep.CVSS != nil {
			sevAllowed, sevReason = c.ProgramProfile.IsCVSSAllowed(rep.CVSS)
		} else {
			sevAllowed, sevReason = c.ProgramProfile.IsSeverityAllowed(effectiveSev)
		}
		if !sevAllowed {
			rep.Verdict = "quarantine"
			rep.Score = 25
			rep.Quarantined = true
			if rep.CVSS != nil && !(scoringMode == db.ScoringModeTaxonomyPriority && taxRes != nil && taxRes.CanonicalSeverity != "") {
				rep.QuarantineReason = fmt.Sprintf("CVSS 3.1 %s 计算得分 %.1f（%s），%s", rep.CVSS.Vector, rep.CVSS.Score, rep.CVSS.PlatformRating, sevReason)
			} else {
				rep.QuarantineReason = sevReason
			}
			rep.Reasons = append(rep.Reasons, rep.QuarantineReason)
			rep.RecommendedAction = "已自动隔离留档并跳过自动报告，避免消耗报告额度；如需升级可在 Findings 页面人工确认"
			return rep
		}
	}

	// Even without a Program Profile, a mathematically 0.0 CVSS score (C:N/I:N/A:N) has zero
	// CIA security impact and must be quarantined instead of consuming Reporter credits.
	if rep.CVSS != nil && rep.CVSS.Score <= 0.0 {
		allowsInfo := c.ProgramProfile != nil && c.ProgramProfile.AllowsInformative()
		if !allowsInfo {
			rep.Verdict = "quarantine"
			rep.Score = 20
			rep.Quarantined = true
			rep.QuarantineReason = fmt.Sprintf("CVSS 3.1 %s 数学得分为 0.0（%s，C:N/I:N/A:N 无实质安全影响），已自动隔离并跳过自动撰写报告", rep.CVSS.Vector, rep.CVSS.PlatformRating)
			rep.Reasons = append(rep.Reasons, rep.QuarantineReason)
			rep.RecommendedAction = "已隔离留档；仅当实际证明非公开机密性/完整性/可用性影响时才应重新评估"
			return rep
		}
	}

	// 4. Proof-consistency gate (works with OR without a VRT configured): catches self-contradicting
	// WAF-blocked/unexecuted, browser-unreachable raw-socket-only, secret-less sourcemap, and UUID/Iterable mismatches.
	if pv, pq, preason, paction := evaluateProofConsistency(c, taxRes); pv != "" {
		rep.Verdict = pv
		rep.Quarantined = pq
		if pq {
			rep.Score = 20
			rep.QuarantineReason = preason
		} else {
			rep.Score = 35
		}
		rep.Reasons = append(rep.Reasons, preason)
		rep.RecommendedAction = paction
		return rep
	}

	normEv := strings.ToLower(strings.TrimSpace(c.Evidence))
	if placeholderEvidenceValues[normEv] && len(c.TrafficRefs) == 0 {
		rep.Verdict = "reject_false_positive"
		rep.Score = 10
		rep.Reasons = append(rep.Reasons, "evidence 为空或占位符且未绑定任何 traffic_refs，缺少可复现证明")
		rep.RecommendedAction = "补充真实命令输出/HTTP 响应对比或 poc_scaffold 结果，再重新审核提交；如仅属猜测请改用 record_fact(inferred)"
		return rep
	}

	if isBannerOnlyHeuristic(c.Evidence, c.Summary, c.TrafficRefs) {
		rep.Verdict = "needs_verification"
		rep.Score = 45
		rep.Reasons = append(rep.Reasons, "证据疑似仅基于版本/指纹推测或未实际复现验证")
		rep.RecommendedAction = "请调用 web_burp_verify_issue（对照 baseline vs proof）或 sandbox/poc_scaffold 取得真实复现证据；无法复现请通过 triage_finding 标为 false_positive"
		return rep
	}

	if !hasConcreteProofSignal(c.Evidence, c.Summary, c.TrafficRefs) {
		rep.Verdict = "reject_false_positive"
		rep.Score = 25
		rep.Reasons = append(rep.Reasons, "evidence 缺少具体触发输出、状态差异、PoC 脚本结果或 traffic_refs 证据")
		rep.RecommendedAction = "运行 web_burp_verify_issue / poc_scaffold / 复现请求并把实际请求响应或输出写入 evidence"
		return rep
	}

	vcNorm := normalizeAuditKey(c.VulnClass)
	nameNorm := normalizeAuditKey(c.Name)
	sumNorm := normalizeAuditKey(c.Summary)
	rootNorm := normalizeAuditRootKey(c.RootCauseKey)
	for _, ex := range existing {
		if ex == nil || ex.Status == db.FindingFalsePositive || ex.Status == db.FindingDuplicate {
			continue
		}
		// Same explicit root_cause_key on the same task (or overlapping assets) is a same-root-cause duplicate.
		if rootNorm != "" && normalizeAuditRootKey(ex.RootCauseKey) == rootNorm &&
			(len(c.AssetIDs) == 0 || len(ex.AssetIDs) == 0 || assetsOverlap(c.AssetIDs, ex.AssetIDs)) {
			rep.SimilarFindingIDs = append(rep.SimilarFindingIDs, ex.ID)
			continue
		}
		if normalizeAuditKey(ex.VulnClass) != vcNorm || !assetsOverlap(c.AssetIDs, ex.AssetIDs) {
			continue
		}
		exName := normalizeAuditKey(ex.Name)
		exSum := normalizeAuditKey(ex.Summary)
		if (nameNorm != "" && nameNorm == exName) || (sumNorm != "" && sumNorm == exSum) {
			rep.SimilarFindingIDs = append(rep.SimilarFindingIDs, ex.ID)
		}
	}
	if len(rep.SimilarFindingIDs) > 0 {
		rep.Verdict = "duplicate"
		rep.Score = 30
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("检测到同任务高度重复漏洞记录: finding_id=%v", rep.SimilarFindingIDs))
		rep.RecommendedAction = "不要重复调用 report_finding；如需补充证据或更新状态，请调用 bind_finding_traffic 或 triage_finding"
		return rep
	}

	// 5. When strict platform taxonomy is configured, require an explicit taxonomy_entry on new submissions.
	if taxonomyRequired && rawTaxEntry == "" {
		sugs := db.LookupTaxonomyEntries(c.ProgramProfile, c.VulnClass+" "+c.Name, 5)
		var lines []string
		for _, m := range sugs {
			lines = append(lines, fmt.Sprintf("%s %s (%s)", m.Tag, m.Name, m.CategoryID))
		}
		rep.Verdict = "needs_verification"
		rep.Score = 40
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("当前任务启用了 %s 严格分类校验，report_finding 必须传 taxonomy_entry 参数", c.ProgramProfile.Platform))
		if len(lines) > 0 {
			rep.RecommendedAction = "请先调用 lookup_platform_taxonomy 确认精确条目并传入 taxonomy_entry；候选: " + strings.Join(lines, " | ")
		} else {
			rep.RecommendedAction = "请先调用 lookup_platform_taxonomy 查询并传入精确的 taxonomy_entry"
		}
		return rep
	}

	sev := strings.ToLower(strings.TrimSpace(c.Severity))
	if (sev == db.SeverityExceptional || sev == db.SeverityCritical || sev == db.SeverityHigh) && len(c.TrafficRefs) > 0 {
		hasProof := false
		for _, r := range c.TrafficRefs {
			if r.Role == "proof" || r.Role == "verification" {
				hasProof = true
				break
			}
		}
		if !hasProof {
			rep.Score = 70
			rep.Reasons = append(rep.Reasons, "traffic_refs 均为 baseline/supporting，建议同时附上 proof/verification 角色请求")
		} else {
			rep.Score = 95
		}
	}
	if (sev == db.SeverityExceptional || sev == db.SeverityCritical) && strings.Contains(strings.ToLower(c.Summary+" "+c.VulnClass), "missing header") {
		rep.Verdict = "needs_verification"
		rep.Score = 40
		rep.Reasons = append(rep.Reasons, "缺失安全响应头不应直接定级为 critical/exceptional")
		rep.RecommendedAction = "核对实际安全影响或通过 triage_finding / 调整 severity"
	}
	return rep
}

func (t *ToolSet) existingFindingsForAudit(ctx context.Context, taskID int64) []*db.DBFinding {
	if t.findingAuditor != nil && taskID > 0 {
		if rows, err := t.findingAuditor.ListFindingsByTask(ctx, taskID, 200); err == nil {
			return rows
		}
	}
	return nil
}

// auditFinding evaluates a persisted finding (by finding_id / finding_node_id) or a
// candidate report payload against anti-false-positive, duplicate, and proof rules.
func (t *ToolSet) auditFinding() actool.CoreTool {
	return readTool("audit_finding", "审核候选漏洞或已登记漏洞（支持 finding_id 或 finding_node_id）的证据充分性、去重与误报风险，返回 pass / needs_verification / duplicate / reject_false_positive 及修复建议。", obj(map[string]any{
		"finding_id":     idp("可选：要复核的已有 finding_id 或 finding_node_id；传入时自动读取库内详情审核"),
		"vulnclass":      str("候选漏洞类别"),
		"name":           str("候选漏洞名称"),
		"severity":       str("exceptional|critical|high|medium|low"),
		"cvss_vector":    str("可选：官方 FIRST.org CVSS 3.1 基础向量"),
		"taxonomy_entry": str("可选（启用平台 VRT/分类表时必填）：lookup_platform_taxonomy 返回的官方精确条目名称"),
		"summary":        str("候选漏洞摘要"),
		"evidence":       str("候选证据/PoC/命令输出"),
		"root_cause_key": str("可选：同根因去重短标识"),
		"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 ID 列表"},
		"traffic_refs":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "可选流量引用列表"},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FindingID     json.RawMessage   `json:"finding_id"`
			VulnClass     string            `json:"vulnclass"`
			Name          string            `json:"name"`
			Severity      string            `json:"severity"`
			CVSSVector    string            `json:"cvss_vector"`
			TaxonomyEntry string            `json:"taxonomy_entry"`
			Summary       string            `json:"summary"`
			Evidence      string            `json:"evidence"`
			RootCauseKey  string            `json:"root_cause_key"`
			AssetIDs      []json.RawMessage `json:"asset_ids"`
			TrafficRefs   []db.TrafficRef   `json:"traffic_refs"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}

		fid := pid(a.FindingID)
		taskID := t.currentTaskID()
		var existing []*db.DBFinding
		var resolved *db.DBFinding

		if fid > 0 {
			if t.findingAuditor == nil {
				return actool.Errorf("finding auditor 不可用，无法按 finding_id 读取记录；可传 vulnclass/severity/summary/evidence 执行离线候选审核"), nil
			}
			f, err := t.findingAuditor.GetFindingByIDOrNodeID(ctx, fid)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("查询漏洞 #%d 失败: %v", fid, err)), nil
			}
			if f == nil {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id / node_id = %d 的漏洞记录", fid)), nil
			}
			resolved = f
			if f.TaskID != nil && *f.TaskID > 0 {
				taskID = *f.TaskID
			}
			allRows := t.existingFindingsForAudit(ctx, taskID)
			for _, row := range allRows {
				if row.ID != f.ID {
					existing = append(existing, row)
				}
			}
			refs := a.TrafficRefs
			if len(refs) == 0 && f.TrafficCount > 0 {
				for i := 0; i < f.TrafficCount; i++ {
					refs = append(refs, db.TrafficRef{Role: "proof"})
				}
			}
			effProf := t.programProfile
			if effProf == nil && taskID > 0 {
				effProf = GetTaskProgramProfile(taskID)
			}
			rep := evaluateFindingCandidate(findingAuditCandidate{
				TaskID:         taskID,
				VulnClass:      f.VulnClass,
				Name:           f.Name,
				Severity:       f.Severity,
				CVSSVector:     a.CVSSVector,
				TaxonomyEntry:  a.TaxonomyEntry,
				Summary:        f.Summary,
				Evidence:       f.Evidence,
				RootCauseKey:   f.RootCauseKey,
				AssetIDs:       f.AssetIDs,
				TrafficRefs:    refs,
				ProgramProfile: effProf,
			}, existing)
			var payload map[string]any
			if resolved.NodeID != nil && t.ts != nil {
				if n, nErr := t.ts.GetNode(*resolved.NodeID); nErr == nil && n != nil {
					_ = json.Unmarshal(n.Payload, &payload)
				}
			}
			verAudit := auditFindingPayload(resolved, payload, resolved.TrafficCount)
			return jsonResult(map[string]any{
				"finding_id":         resolved.ID,
				"node_id":            resolved.NodeID,
				"status":             resolved.Status,
				"audit":              rep,
				"verification_audit": verAudit,
			})
		}

		existing = t.existingFindingsForAudit(ctx, taskID)
		effProf := t.programProfile
		if effProf == nil && taskID > 0 {
			effProf = GetTaskProgramProfile(taskID)
		}
		rep := evaluateFindingCandidate(findingAuditCandidate{
			TaskID:         taskID,
			VulnClass:      a.VulnClass,
			Name:           a.Name,
			Severity:       a.Severity,
			CVSSVector:     a.CVSSVector,
			TaxonomyEntry:  a.TaxonomyEntry,
			Summary:        a.Summary,
			Evidence:       a.Evidence,
			RootCauseKey:   a.RootCauseKey,
			AssetIDs:       pidList(a.AssetIDs),
			TrafficRefs:    a.TrafficRefs,
			ProgramProfile: effProf,
		}, existing)
		return jsonResult(map[string]any{"audit": rep})
	})
}

// triageFinding updates an existing finding's verification/triage state using
// SetFindingStatusWithNotify (accepting either findings.id or exploration node_id).
func (t *ToolSet) triageFinding() actool.CoreTool {
	return writeTool("triage_finding", "对已登记漏洞执行人工/专家分诊流转（支持 finding_id 或 finding_node_id），通过带通知事务更新 findings.status（confirmed / false_positive / duplicate / in_progress / pending / ignored / risk_accepted）并记录原因。", obj(map[string]any{
		"finding_id": idp("要分诊的 finding_id 或 finding_node_id"),
		"status":     map[string]any{"type": "string", "enum": []string{"confirmed", "false_positive", "duplicate", "in_progress", "pending", "ignored", "risk_accepted"}, "description": "目标分诊状态"},
		"reason":     str("分诊与核实依据说明"),
	}, "finding_id", "status", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			FindingID json.RawMessage `json:"finding_id"`
			Status    string          `json:"status"`
			Reason    string          `json:"reason"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		idOrNode := pid(a.FindingID)
		if idOrNode <= 0 {
			return actool.Errorf("finding_id 必须为正整数（finding_id 或 finding_node_id）"), nil
		}
		status := strings.TrimSpace(strings.ToLower(a.Status))
		if !db.ValidFindingStatus(status) {
			return actool.Errorf(fmt.Sprintf("无效漏洞状态 %q", a.Status)), nil
		}
		reason := strings.TrimSpace(a.Reason)
		if reason == "" {
			return actool.Errorf("reason 必填，请说明分诊与核实依据"), nil
		}
		if t.findingAuditor == nil {
			return actool.Errorf("finding auditor 不可用（无持久化数据库连接）"), nil
		}
		f, err := t.findingAuditor.GetFindingByIDOrNodeID(ctx, idOrNode)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("查询漏洞 #%d 失败: %v", idOrNode, err)), nil
		}
		if f == nil {
			return actool.Errorf(fmt.Sprintf("未找到 finding_id / node_id = %d 的漏洞记录", idOrNode)), nil
		}
		from, found, notified, err := t.findingAuditor.SetFindingStatusWithNotify(ctx, f.ID, status)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("更新漏洞状态失败: %v", err)), nil
		}
		if !found {
			return actool.Errorf(fmt.Sprintf("未找到 finding #%d", f.ID)), nil
		}
		guard.RecordSecurityEvent("finding_triage", "info", fmt.Sprintf("finding_id=%d from=%s to=%s by=%s reason=%q", f.ID, from, status, t.worker, reason))
		if rr, ok := t.findingAuditor.(interface {
			SetFindingTriageReason(context.Context, int64, string) error
		}); ok {
			_ = rr.SetFindingTriageReason(ctx, f.ID, reason)
		} else if pg := t.toolPG(); pg != nil {
			_ = pg.SetFindingTriageReason(ctx, f.ID, reason)
		}
		if t.ts != nil {
			summary := fmt.Sprintf("漏洞分诊 #%d（node #%v）: %s -> %s", f.ID, f.NodeID, from, status)
			if _, aErr := t.ts.AppendActivity(db.Activity{
				NodeID:  f.NodeID,
				Worker:  t.worker,
				Kind:    "text",
				Tool:    "triage_finding",
				Summary: summary,
				Detail:  reason,
			}); aErr != nil {
				_ = aErr // best-effort audit note; finding status already committed atomically
			}
		}
		return jsonResult(map[string]any{
			"finding_id":      f.ID,
			"node_id":         f.NodeID,
			"from_status":     from,
			"status":          status,
			"notified":        notified,
			"reason":          reason,
			"triage_advisory": t.buildTriageAdvisory(ctx, f),
		})
	})
}

func (t *ToolSet) buildTriageAdvisory(ctx context.Context, f *db.DBFinding) TriageResult {
	var payload map[string]any
	if f.NodeID != nil && t.ts != nil {
		if n, err := t.ts.GetNode(*f.NodeID); err == nil && n != nil {
			_ = json.Unmarshal(n.Payload, &payload)
		}
	}
	trafficCount := f.TrafficCount
	var mergeIDs []int64
	if pg := t.toolPG(); pg != nil {
		if ft, err := pg.GetFindingTraffic(ctx, f.ID); err == nil && ft != nil && len(ft.Bindings) > trafficCount {
			trafficCount = len(ft.Bindings)
		}
		if cands, err := pg.FindingMergeCandidates(ctx, f.ID); err == nil {
			for _, c := range cands {
				mergeIDs = append(mergeIDs, c.ID)
			}
		}
	}
	return triageCore(f, payload, trafficCount, mergeIDs)
}

func (t *ToolSet) toolPG() *db.DB {
	if t.as != nil {
		return t.as.DB()
	}
	if t.ts != nil {
		return t.ts.DB()
	}
	return nil
}

// VerificationAudit is the deterministic strategy-level verification check result.
type VerificationAudit struct {
	FindingID int64              `json:"finding_id"`
	Strategy  string             `json:"strategy"`
	Status    string             `json:"status"` // pass|fail|needs_human
	Checks    []VerificationStep `json:"checks,omitempty"`
	Missing   []string           `json:"missing,omitempty"`
	Note      string             `json:"note,omitempty"`
}

type VerificationStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|fail|skip
	Detail string `json:"detail,omitempty"`
}

var verificationStrategies = map[string]bool{
	"http_diff": true, "dual_identity": true, "effect_proof": true,
	"poc_replay": true, "oracle": true, "manual": true,
}

func hasDualIdentitySignal(low string) bool {
	return containsAny(low, "账号a", "账号b", "用户a", "用户b", "双账号", "different user", "another account", "a/b")
}

func hasPoCReplaySignal(low string) bool {
	if !containsAny(low, "curl ", "sqlmap", "nuclei", "python ", "http_request", "payload") {
		return false
	}
	if containsAny(low, "200", "201", "204", "302", "401", "403", "500", "http/1.", "http/2", "http/3", "响应", "回显", "output", "response") {
		return true
	}
	return strings.Contains(low, "status") && containsAny(low, "output", "response", "body", "header", "location:", "响应", "回显", "=", ":")
}

func hasEffectImpactSignal(low string) bool {
	return containsAny(low,
		"读取", "数据", "订单", "余额", "文件", "命令", "权限", "影响",
		"read", "data", "order", "balance", "file", "command", "privilege", "impact",
		"records", "leaked", "exfiltrated", "modified", "deleted",
	)
}

func deriveVerificationStrategy(evidence string, trafficCount int) string {
	if trafficCount >= 2 {
		return "http_diff"
	}
	low := strings.ToLower(evidence)
	switch {
	case containsAny(low, "oracle", "validator", "阴性", "对照组", "control group"):
		return "oracle"
	case hasDualIdentitySignal(low):
		return "dual_identity"
	case hasPoCReplaySignal(low):
		return "poc_replay"
	case hasEffectImpactSignal(low):
		return "effect_proof"
	}
	return "manual"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func auditFindingPayload(f *db.DBFinding, payload map[string]any, trafficCount int) VerificationAudit {
	strategy := strings.ToLower(strings.TrimSpace(fmt.Sprint(payload["verification_strategy"])))
	if strategy == "<nil>" {
		strategy = ""
	}
	if strategy == "" {
		strategy = deriveVerificationStrategy(f.Evidence, trafficCount)
	}
	out := VerificationAudit{FindingID: f.ID, Strategy: strategy}
	add := func(name string, ok bool, detail string) {
		st := "pass"
		if !ok {
			st = "fail"
			out.Missing = append(out.Missing, name)
		}
		out.Checks = append(out.Checks, VerificationStep{Name: name, Status: st, Detail: detail})
	}
	add("evidence_present", strings.TrimSpace(f.Evidence) != "", "必须包含可核验的请求/响应或命令输出")
	lowEv := strings.ToLower(f.Evidence)
	switch strategy {
	case "http_diff":
		add("traffic_pair", trafficCount >= 2, fmt.Sprintf("需要至少 2 条流量（baseline+proof），当前 %d 条", trafficCount))
	case "dual_identity":
		add("dual_identity", hasDualIdentitySignal(lowEv),
			"需要 A/B 双身份对照（两个账号的请求/响应）")
	case "effect_proof":
		runes := len([]rune(strings.TrimSpace(f.Evidence)))
		add("impact_evidence", runes >= 120 && hasEffectImpactSignal(lowEv),
			fmt.Sprintf("需要可证明危害的影响证据（≥120 字且含影响字段），当前 %d 字", runes))
	case "poc_replay":
		add("replayable_command", hasPoCReplaySignal(lowEv),
			"需要可重放的命令/请求与对应输出")
	case "oracle":
		add("oracle_evidence", containsAny(lowEv, "oracle", "validator", "阴性", "对照组", "control"),
			"需要 oracle/阴性对照结果")
	case "manual":
		out.Status = "needs_human"
		out.Note = "验证策略为 manual：需要人工复核证据"
		return out
	default:
		add("known_strategy", false, "未知策略；可选："+strings.Join([]string{"http_diff", "dual_identity", "effect_proof", "poc_replay", "oracle", "manual"}, "/"))
	}
	for _, c := range out.Checks {
		if c.Status == "fail" {
			out.Status = "fail"
			out.Note = "独立复核未通过：按 missing 补齐证据后再上报/出报告"
			return out
		}
	}
	out.Status = "pass"
	out.Note = "独立复核通过（确定性检查，不代表人工终审）"
	return out
}

// TriageCheck and TriageResult provide deterministic pre-delivery triage advisories.
type TriageCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type TriageResult struct {
	FindingID  int64         `json:"finding_id"`
	Verdict    string        `json:"verdict"` // pass|review|needs_evidence|duplicate
	Checks     []TriageCheck `json:"checks"`
	Missing    []string      `json:"missing,omitempty"`
	Duplicates []int64       `json:"duplicate_candidates,omitempty"`
	Note       string        `json:"note,omitempty"`
}

const (
	TriagePass          = "pass"
	TriageReview        = "review"
	TriageNeedsEvidence = "needs_evidence"
	TriageDuplicate     = "duplicate"
)

func triageCore(f *db.DBFinding, payload map[string]any, trafficCount int, mergeCandidates []int64) TriageResult {
	out := TriageResult{FindingID: f.ID, Duplicates: mergeCandidates}
	add := func(name, status, detail string) {
		out.Checks = append(out.Checks, TriageCheck{Name: name, Status: status, Detail: detail})
		if status == "fail" {
			out.Missing = append(out.Missing, name)
		}
	}
	ev := strings.TrimSpace(f.Evidence)
	switch {
	case ev == "":
		add("evidence_present", "fail", "证据为空：没有任何请求/响应或命令输出，不能交付")
	default:
		runes := len([]rune(ev))
		if runes < 120 {
			add("evidence_depth", "warn", fmt.Sprintf("证据只有 %d 字，复核者无法独立重放；建议补原始请求/响应（≥120 字）", runes))
		} else {
			add("evidence_depth", "pass", fmt.Sprintf("%d 字", runes))
		}
	}
	audit := auditFindingPayload(f, payload, trafficCount)
	switch audit.Status {
	case "pass":
		add("verification", "pass", "策略="+audit.Strategy)
	case "needs_human":
		add("verification", "warn", "策略=manual："+audit.Note)
	default:
		add("verification", "fail", "策略="+audit.Strategy+" 未通过："+strings.Join(audit.Missing, "、"))
	}
	if trafficCount > 0 {
		add("traffic_bound", "pass", fmt.Sprintf("%d 条", trafficCount))
	} else {
		add("traffic_bound", "warn", "未绑定流量；HTTP 漏洞请在漏洞页补绑原始交换，TCP/无包可忽略")
	}
	if len(mergeCandidates) > 0 {
		ids := make([]string, 0, len(mergeCandidates))
		for _, id := range mergeCandidates {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		add("duplicate", "warn", "同任务存在疑似同根因记录："+strings.Join(ids, "、")+"；交付前核对，确认同源就合并")
	} else {
		add("duplicate", "pass", "无同根因候选")
	}
	switch {
	case f.Status == db.FindingDuplicate:
		out.Verdict = TriageDuplicate
		out.Note = "该记录已是重复/已合并状态：不要重复上报，交付时以目标记录为准。"
	case len(out.Missing) > 0:
		out.Verdict = TriageNeedsEvidence
		out.Note = "证据硬缺口：" + strings.Join(out.Missing, "、") + "。补齐后再交付；报告里不要写成已确认。"
	default:
		out.Verdict = TriagePass
		for _, c := range out.Checks {
			if c.Status == "warn" {
				out.Verdict = TriageReview
				break
			}
		}
		if out.Verdict == TriageReview {
			out.Note = "可以记录，但交付前建议按 warn 项补齐；报告里区分「已确认」与「待补证」。"
		} else {
			out.Note = "确定性检查通过（不代表人工终审）。"
		}
	}
	return out
}
