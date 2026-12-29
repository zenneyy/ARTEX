package report

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	reStripScorecardBlock = regexp.MustCompile(`(?ims)^##\s*(?:\d+\.\s*)?(?:Triage Scorecard(?:\s*&\s*Classification)?|分诊评分卡(?:与平台元数据)?)\b.*?(?:^##\s|\z)`)
	reStripRetestSection  = regexp.MustCompile(`(?ims)^##\s*(?:\d+\.\s*)?(?:Verification,\s*Retests(?:\s*&\s*Scope Notes)?|复测记录与未验证边界)\b.*?(?:^##\s|\z)`)
	reStripRootCauseKey   = regexp.MustCompile(`(?i),?\s*(?:plus any sibling endpoints merged under|merged under|grouped under|并列出复用同一)\s*` + "`?root_cause_key[^.\n。]*`?")
)

// RenderCleanFindingBody produces the pure bug-bounty / reviewer-ready report body
// starting directly at `## Executive Summary` (EN) or `## 漏洞概述` (ZH), omitting
// any Scorecard table, internal pipeline markers (povverify:/validate:), literal
// root_cause_key references, Retest/Scope boilerplate, and raw finding.evidence dumps
// once Reporter prose (`f.Report`) is populated.
func RenderCleanFindingBody(f *db.DBFinding, artifactNames map[int64]string, lang string) string {
	return renderCleanFindingBody(f, artifactNames, lang, false)
}

// RenderCleanFindingBodyPreservingArtifacts is identical to RenderCleanFindingBody
// except it preserves `![alt](artifact:<id>)` image markers so DOCX assembly can
// resolve and embed proof screenshots directly from artifact storage.
func RenderCleanFindingBodyPreservingArtifacts(f *db.DBFinding, artifactNames map[int64]string, lang string) string {
	return renderCleanFindingBody(f, artifactNames, lang, true)
}

func renderCleanFindingBody(f *db.DBFinding, artifactNames map[int64]string, lang string, preserveArtifacts bool) string {
	if f == nil {
		return ""
	}
	if lang == "" {
		lang = ResolveLang("", nil, f)
	}
	lp := getLangPack(lang)
	sanitizeNames := artifactNames
	if preserveArtifacts {
		sanitizeNames = nil
	}

	if rep := strings.TrimSpace(f.Report); rep != "" {
		cleaned := db.SanitizeReportBody(rep, sanitizeNames)
		cleaned = stripInternalSections(cleaned, lang)
		return cleanText(cleaned)
	}

	// Structured fallback when Reporter has not written f.Report yet:
	// builds clean 8-section Universal Template directly from DBFinding fields
	// while keeping [Taxonomy:] / [CVSS 3.1:] / povverify: markers scrubbed.
	var b strings.Builder
	b.WriteString(lp.ExecSummaryHeading + "\n\n")
	sumClean := strings.TrimSpace(db.SanitizeReportBody(f.Summary, sanitizeNames))
	if sumClean != "" {
		b.WriteString(sumClean + "\n\n")
	} else {
		b.WriteString(findingTitle(f) + "\n\n")
	}

	b.WriteString(lp.TargetScopeHeading + "\n\n")
	if ep := strings.TrimSpace(f.TargetEndpoint); ep != "" {
		fmt.Fprintf(&b, "- **%s:** `%s`\n", lp.TargetLabel, ep)
	}
	if m := strings.TrimSpace(f.HTTPMethod); m != "" {
		fmt.Fprintf(&b, "- **%s:** `%s`\n", lp.MethodLabel, m)
	}
	if param := strings.TrimSpace(f.Parameter); param != "" {
		fmt.Fprintf(&b, "- **%s:** `%s`\n", lp.ParamLabel, param)
	}
	pre := strings.TrimSpace(f.Preconditions)
	if pre == "" {
		pre = lp.None
	}
	fmt.Fprintf(&b, "- **%s:** %s\n\n", lp.PreconditionsLabel, pre)

	evClean := db.SanitizeReportBody(f.Evidence, sanitizeNames)
	if len(f.TrafficBindings) > 0 {
		b.WriteString(lp.PoCHeading + "\n\n")
		if lang == db.ReportLangEN {
			b.WriteString("```http\n")
		} else {
			b.WriteString("```http\n")
		}
		for _, tb := range f.TrafficBindings {
			if strings.TrimSpace(tb.Snapshot.ReqHead) != "" {
				b.WriteString(strings.TrimSpace(tb.Snapshot.ReqHead) + "\n\n")
				break
			}
			fmt.Fprintf(&b, "%s %s HTTP/1.1\n", nz(tb.Snapshot.Method, "GET"), tb.Snapshot.URL)
			break
		}
		b.WriteString("```\n\n")
	}

	b.WriteString(lp.ReproHeading + "\n\n")
	if len(f.TrafficBindings) > 0 {
		for i, tb := range f.TrafficBindings {
			fmt.Fprintf(&b, "%d. **%s:** `%s %s` → `%d`", i+1, trafficRoleLabel(tb.Role, lang), nz(tb.Snapshot.Method, "GET"), tb.Snapshot.URL, tb.Snapshot.Status)
			if note := strings.TrimSpace(tb.Note); note != "" {
				b.WriteString(" — " + note)
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	} else if evClean != "" {
		if lang == db.ReportLangEN {
			b.WriteString("1. Reproduce using the observed request/command below against the target endpoint.\n2. Confirm the unauthorized/vulnerable response excerpt matches the evidence section.\n\n")
		} else {
			b.WriteString("1. 按下方实证请求或命令对目标端点发起测试。\n2. 确认服务端返回与下方实证证据一致的安全边界失效响应。\n\n")
		}
	}

	b.WriteString(lp.EvidenceHeading + "\n\n")
	if len(f.TrafficBindings) > 0 {
		b.WriteString(lp.TrafficContrastsSub + "\n")
		for i, tb := range f.TrafficBindings {
			fmt.Fprintf(&b, "%d. **%s** — `%s %s` (`%d`)", i+1, trafficRoleLabel(tb.Role, lang), nz(tb.Snapshot.Method, "GET"), tb.Snapshot.URL, tb.Snapshot.Status)
			if note := strings.TrimSpace(tb.Note); note != "" {
				b.WriteString(": " + note)
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	if evClean != "" {
		b.WriteString(lp.RawExcerptsSub + "\n```text\n")
		b.WriteString(evClean)
		b.WriteString("\n```\n\n")
	}

	b.WriteString(lp.ImpactHeading + "\n\n")
	if sumClean != "" {
		b.WriteString(sumClean + "\n\n")
	} else {
		b.WriteString(classDefaultImpactFallback(f.VulnClass, lang) + "\n\n")
	}

	b.WriteString(lp.RootCauseHeading + "\n\n")
	if lang == db.ReportLangEN {
		b.WriteString("The target handler failed to enforce server-side validation or authorization on untrusted user input, including any affected sibling endpoints sharing the same root cause.\n\n")
	} else {
		b.WriteString("受影响接口在处理外部输入或对象引用时缺少服务端强校验或主体归属鉴权；建议同步排查存在相同根因的其他受影响端点。\n\n")
	}

	b.WriteString(lp.RemediationHeading + "\n\n")
	b.WriteString(classDefaultRemediationFallback(f.VulnClass, lang) + "\n")
	return cleanText(strings.TrimSpace(b.String()))
}

var (
	reStripScorecardHeading = regexp.MustCompile(`(?i)^##\s*(?:\d+\.\s*)?(?:Triage Scorecard(?:\s*&\s*Classification)?|分诊评分卡(?:与平台元数据)?)\b`)
	reStripRetestHeading    = regexp.MustCompile(`(?i)^##\s*(?:\d+\.\s*)?(?:Verification,\s*Retests(?:\s*&\s*Scope Notes)?|复测记录与未验证边界)\b`)
)

func isFencedToggle(trimmed string, curFence rune, curLen int) (toggled bool, nextFence rune, nextLen int) {
	if len(trimmed) < 3 {
		return false, curFence, curLen
	}
	ch := rune(trimmed[0])
	if ch != '`' && ch != '~' {
		return false, curFence, curLen
	}
	n := 0
	for n < len(trimmed) && rune(trimmed[n]) == ch {
		n++
	}
	if n < 3 {
		return false, curFence, curLen
	}
	if curFence == 0 {
		// Opening backtick fence must not contain backticks in the info string.
		if ch == '`' && strings.ContainsRune(trimmed[n:], '`') {
			return false, curFence, curLen
		}
		return true, ch, n
	}
	if ch == curFence && n >= curLen && strings.TrimSpace(trimmed[n:]) == "" {
		return true, 0, 0
	}
	return false, curFence, curLen
}

func isMarkdownH2Line(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "##") {
		return false
	}
	if len(trimmed) == 2 {
		return true
	}
	next := trimmed[2]
	return next == ' ' || next == '\t'
}

func removeMatchedSectionKeepingNextHeading(out string, re *regexp.Regexp) string {
	norm := strings.ReplaceAll(out, "\r\n", "\n")
	for {
		lines := strings.Split(norm, "\n")
		maskedLines := make([]string, len(lines))
		var fenceChar rune
		var fenceLen int
		for i, ln := range lines {
			tr := strings.TrimSpace(ln)
			if toggled, nf, nl := isFencedToggle(tr, fenceChar, fenceLen); toggled {
				fenceChar, fenceLen = nf, nl
				maskedLines[i] = strings.Repeat(" ", len(ln))
				continue
			}
			if fenceChar != 0 {
				maskedLines[i] = strings.Repeat(" ", len(ln))
				continue
			}
			maskedLines[i] = ln
		}
		masked := strings.Join(maskedLines, "\n")
		loc := re.FindStringIndex(masked)
		if loc == nil {
			return norm
		}
		matched := norm[loc[0]:loc[1]]
		tail := norm[loc[1]:]
		prefix := norm[:loc[0]]
		switch {
		case tail != "" && strings.HasSuffix(matched, "##\n"):
			norm = prefix + "##\n" + tail
		case tail != "" && strings.HasSuffix(matched, "##\t"):
			norm = prefix + "##\t" + tail
		case tail != "" && strings.HasSuffix(matched, "## "):
			norm = prefix + "## " + tail
		default:
			norm = prefix + tail
		}
	}
}

func stripMatchingMarkdownSections(md string, isTargetHeading func(trimmed string) bool) string {
	norm := strings.ReplaceAll(md, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	kept := make([]string, 0, len(lines))
	var fenceChar rune
	var fenceLen int
	skipping := false
	for _, ln := range lines {
		tr := strings.TrimSpace(ln)
		if toggled, nf, nl := isFencedToggle(tr, fenceChar, fenceLen); toggled {
			fenceChar, fenceLen = nf, nl
			if !skipping {
				kept = append(kept, ln)
			}
			continue
		}
		if fenceChar == 0 && isMarkdownH2Line(tr) {
			if isTargetHeading(tr) {
				skipping = true
				continue
			}
			skipping = false
		}
		if !skipping {
			kept = append(kept, ln)
		}
	}
	return strings.Join(kept, "\n")
}

func stripInternalSections(md, lang string) string {
	out := stripMatchingMarkdownSections(md, func(tr string) bool {
		return reStripScorecardHeading.MatchString(tr) || reStripRetestHeading.MatchString(tr)
	})
	rootCauseReplacement := "，并覆盖存在相同根因的其他受影响端点"
	if lang == db.ReportLangEN {
		rootCauseReplacement = ", plus any affected sibling endpoints sharing the same root cause"
	}
	lines := strings.Split(out, "\n")
	var fenceChar rune
	var fenceLen int
	for i, ln := range lines {
		tr := strings.TrimSpace(ln)
		if toggled, nf, nl := isFencedToggle(tr, fenceChar, fenceLen); toggled {
			fenceChar, fenceLen = nf, nl
			continue
		}
		if fenceChar == 0 {
			lines[i] = reStripRootCauseKey.ReplaceAllString(ln, rootCauseReplacement)
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func classDefaultImpactFallback(vulnClass, lang string) string {
	if lang == db.ReportLangEN {
		return classDefaultImpact(vulnClass)
	}
	vc := strings.ToLower(vulnClass)
	switch {
	case strings.Contains(vc, "sql"):
		return "未受约束的 SQL 拼接可导致数据库敏感记录读取或数据完整性被破坏。"
	case strings.Contains(vc, "xss"):
		return "可在受害者浏览器上下文执行受控脚本，存在会话接管或敏感视图窃取风险。"
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return "可直接在目标宿主上执行任意系统命令或模板代码，导致服务器被完全控制。"
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"):
		return "未授权或越权主体可跨边界访问或修改属于其他用户的对象资源。"
	case strings.Contains(vc, "ssrf"):
		return "服务端可被诱导请求内部网络资产或云元数据接口，扩大内网与凭证暴露面。"
	default:
		return "已验证的安全边界失效可直接损害目标系统的机密性、完整性或访问控制安全。"
	}
}

func classDefaultRemediationFallback(vulnClass, lang string) string {
	if lang == db.ReportLangEN {
		return classDefaultRemediation(vulnClass)
	}
	vc := strings.ToLower(vulnClass)
	base := "\n- 增加针对越权/异常输入的自动化回归拒绝测试用例。"
	switch {
	case strings.Contains(vc, "sql"):
		return "- 对全部动态 SQL 参数强制使用参数化查询与类型白名单校验。" + base
	case strings.Contains(vc, "xss"):
		return "- 按输出上下文严格编码，禁止将未净化数据写入危险 DOM 汇，并启用严格的 CSP 策略。" + base
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return "- 避免调用系统 Shell 或解析未受信任模板，改为结构化参数调用与最小权限隔离。" + base
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"):
		return "- 在服务端所有对象访问处理器中强制依据当前已验证会话主体校验对象所有权与角色权限。" + base
	default:
		return "- 对不可信输入执行严格服务端白名单校验并遵循最小权限访问控制原则。" + base
	}
}
