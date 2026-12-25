package db

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// CVSS31Result holds the parsed FIRST.org CVSS v3.1 base metrics, mathematically
// computed Base Score (0.0-10.0), standard qualitative rating, platform-specific
// rating label, and ARTEX internal severity bucket (info|low|medium|high|critical).
type CVSS31Result struct {
	Vector           string  `json:"vector"`
	Score            float64 `json:"score"`
	Rating           string  `json:"rating"`            // None | Low | Medium | High | Critical
	PlatformRating   string  `json:"platform_rating"`   // e.g. Intigriti "Exceptional (9.5 - 10.0)", Bugcrowd "P2 (Severe)"
	PlatformBandKey  string  `json:"platform_band_key"` // exceptional | critical | high | medium | low | info
	InternalSeverity string  `json:"internal_severity"` // info | low | medium | high | critical

	AV string `json:"av"`
	AC string `json:"ac"`
	PR string `json:"pr"`
	UI string `json:"ui"`
	S  string `json:"s"`
	C  string `json:"c"`
	I  string `json:"i"`
	A  string `json:"a"`
}

var reCVSS31VectorExtract = regexp.MustCompile(`(?i)\b(?:CVSS:3\.[01]/)?AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]\b`)

// ExtractCVSS31Vector returns the first CVSS 3.1 base vector embedded in text
// (canonicalized with the CVSS:3.1/ prefix), or "" if none is present.
func ExtractCVSS31Vector(text string) string {
	m := reCVSS31VectorExtract.FindString(text)
	if m == "" {
		return ""
	}
	up := strings.ToUpper(strings.TrimSpace(m))
	if strings.HasPrefix(up, "CVSS:3.0/") {
		return "CVSS:3.1/" + strings.TrimPrefix(up, "CVSS:3.0/")
	}
	if !strings.HasPrefix(up, "CVSS:3.1/") {
		return "CVSS:3.1/" + up
	}
	return up
}

// ParseAndScoreCVSS31 parses a FIRST.org CVSS v3.1 base vector string (with or
// without the leading "CVSS:3.1/") and computes the exact Base Score using the
// official FIRST.org CVSS v3.1 specification equations and Appendix A Roundup.
func ParseAndScoreCVSS31(rawVector, platform string) (*CVSS31Result, error) {
	s := strings.ToUpper(strings.TrimSpace(rawVector))
	if s == "" {
		return nil, fmt.Errorf("empty CVSS 3.1 vector")
	}
	s = strings.TrimPrefix(s, "CVSS:3.1/")
	s = strings.TrimPrefix(s, "CVSS:3.0/")

	parts := strings.Split(s, "/")
	metrics := make(map[string]string, 8)
	for _, p := range parts {
		kv := strings.SplitN(strings.TrimSpace(p), ":", 2)
		if len(kv) != 2 {
			continue
		}
		metrics[kv[0]] = kv[1]
	}

	av, ok := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric AV=%q (want N|A|L|P)", metrics["AV"])
	}
	ac, ok := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric AC=%q (want L|H)", metrics["AC"])
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric S=%q (want U|C)", scope)
	}
	var pr float64
	if scope == "U" {
		pr, ok = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
	} else {
		pr, ok = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[metrics["PR"]]
	}
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric PR=%q (want N|L|H)", metrics["PR"])
	}
	ui, ok := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric UI=%q (want N|R)", metrics["UI"])
	}
	ciaWeights := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}
	c, ok := ciaWeights[metrics["C"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric C=%q (want N|L|H)", metrics["C"])
	}
	i, ok := ciaWeights[metrics["I"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric I=%q (want N|L|H)", metrics["I"])
	}
	a, ok := ciaWeights[metrics["A"]]
	if !ok {
		return nil, fmt.Errorf("invalid or missing CVSS 3.1 metric A=%q (want N|L|H)", metrics["A"])
	}

	// FIRST.org CVSS v3.1 Equations:
	// ISS = 1 - [(1 - Confidentiality) * (1 - Integrity) * (1 - Availability)]
	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui

	var score float64
	if impact <= 0 {
		score = 0.0
	} else if scope == "U" {
		score = cvss31Roundup(math.Min(impact+exploitability, 10.0))
	} else {
		score = cvss31Roundup(math.Min(1.08*(impact+exploitability), 10.0))
	}

	canonical := fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		metrics["AV"], metrics["AC"], metrics["PR"], metrics["UI"],
		scope, metrics["C"], metrics["I"], metrics["A"])

	rating, internal := cvss31StandardRating(score)
	platRating, platBandKey := cvss31PlatformRating(score, platform)

	return &CVSS31Result{
		Vector:           canonical,
		Score:            score,
		Rating:           rating,
		PlatformRating:   platRating,
		PlatformBandKey:  platBandKey,
		InternalSeverity: internal,
		AV:               metrics["AV"],
		AC:               metrics["AC"],
		PR:               metrics["PR"],
		UI:               metrics["UI"],
		S:                scope,
		C:                metrics["C"],
		I:                metrics["I"],
		A:                metrics["A"],
	}, nil
}

// cvss31Roundup implements Appendix A of the FIRST.org CVSS v3.1 Specification
// to avoid binary floating-point rounding drift.
func cvss31Roundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000.0) + 1.0) / 10.0
}

func cvss31StandardRating(score float64) (rating string, internal string) {
	switch {
	case score <= 0.0:
		return "None", "info"
	case score < 4.0:
		return "Low", SeverityLow
	case score < 7.0:
		return "Medium", SeverityMedium
	case score < 9.0:
		return "High", SeverityHigh
	default:
		return "Critical", SeverityCritical
	}
}

func cvss31PlatformRating(score float64, platform string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "intigriti":
		switch {
		case score <= 0.0:
			return "None (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		case score < 9.5:
			return "Critical (9.0 - 9.4)", SeverityCritical
		default:
			return "Exceptional (9.5 - 10.0)", "exceptional"
		}
	case "yeswehack":
		switch {
		case score <= 0.0:
			return "Informative (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		default:
			return "Critical (9.0 - 10.0)", SeverityCritical
		}
	case "hackerone":
		switch {
		case score <= 0.0:
			return "None (0.0)", "info"
		case score < 4.0:
			return "Low (0.1 - 3.9)", SeverityLow
		case score < 7.0:
			return "Medium (4.0 - 6.9)", SeverityMedium
		case score < 9.0:
			return "High (7.0 - 8.9)", SeverityHigh
		default:
			return "Critical (9.0 - 10.0)", SeverityCritical
		}
	case "bugcrowd":
		switch {
		case score <= 0.0:
			return "P5 (Informational)", "info"
		case score < 4.0:
			return "P4 (Low)", SeverityLow
		case score < 7.0:
			return "P3 (Moderate)", SeverityMedium
		case score < 9.0:
			return "P2 (Severe)", SeverityHigh
		default:
			return "P1 (Critical)", SeverityCritical
		}
	default:
		r, internal := cvss31StandardRating(score)
		return fmt.Sprintf("%s (%.1f)", r, score), internal
	}
}

var (
	reLocalADBOrIPCEvidence = regexp.MustCompile(`(?i)\b(?:adb\s+shell|content\s+query|content\s+update|am\s+start|binder|content://|localhost|127\.0\.0\.1)\b`)
	reRemoteHTTPEvidence    = regexp.MustCompile(`(?i)\bhttps?://(?:[^/\s:]+)(?::\d+)?/`)
	reRootOrSuInPoC         = regexp.MustCompile(`(?i)(?:^|\s)(?:su\s+\d+|su\s+-c|sudo\s+)`)
	reAuthTokenInPoC        = regexp.MustCompile(`(?im)^(?:cookie|authorization|x-auth-token|x-api-key)\s*:`)
	reHighImpactProof       = regexp.MustCompile(`(?i)(?:uid=0|root:x:0:0|dump(?:ed)?\s+\d+|all\s+users|bulk|account\s+takeover|admin\s+(?:session|token|panel)|password|secret_key|accesskeyid|aws_secret|remote\s+code\s+execution|rce|reverse\s+shell|union\s+select|\d{2,}\s+records?|email|phone|mobile|address|ssn|passport|credit_card|iban|invoice|payment|balance|private)`)
	reCrossBoundaryPivot    = regexp.MustCompile(`(?i)(?:xss|cross-site|document\.cookie|alert\(|has_marker\s*[:=]\s*1|169\.254\.169\.254|metadata/identity|assumerole|kube-system|ssr[f]?\s+pivot|downstream)`)
)

// AssessCVSSOverclaimRisks checks whether a submitted CVSS 3.1 vector asserts
// stronger exploitability or impact than the observed evidence justifies
// (e.g., AV:N for ADB-local PoC, PR:N with auth headers or su, S:C without cross-boundary impact,
// or C:H/I:H on single partial records without mass/admin/secret/RCE proof).
func AssessCVSSOverclaimRisks(res *CVSS31Result, vulnClass, name, summary, evidence string) []string {
	if res == nil {
		return nil
	}
	comb := strings.TrimSpace(vulnClass + "\n" + name + "\n" + summary + "\n" + evidence)
	evLow := strings.ToLower(evidence + "\n" + summary)
	var issues []string

	if res.AV == "N" && reLocalADBOrIPCEvidence.MatchString(evidence) && !reRemoteHTTPEvidence.MatchString(evidence) &&
		!strings.Contains(evLow, "ngrok") && !strings.Contains(evLow, "callback") {
		issues = append(issues, "CVSS AV:N 虚高：当前证据仅展示本地 IPC / adb / localhost 访问路径，无远程网络可达证明，应下调为 AV:L 或补齐远程利用路径")
	}

	if res.PR == "N" {
		if reRootOrSuInPoC.MatchString(evidence) {
			issues = append(issues, "CVSS PR:N 自相矛盾：PoC 使用了 root/su/sudo 提权命令，不能宣称零权限第三方应用或无鉴权利用；请改用非特权上下文验证或下调 PR")
		}
		if reAuthTokenInPoC.MatchString(evidence) &&
			!strings.Contains(evLow, "without cookie") && !strings.Contains(evLow, "no cookie") &&
			!strings.Contains(evLow, "unauthenticated") && !strings.Contains(evLow, "anonymous") &&
			!strings.Contains(evLow, "未登录") && !strings.Contains(evLow, "无鉴权") && !strings.Contains(evLow, "无需登录") {
			issues = append(issues, "CVSS PR:N 疑点：证据请求携带了 Cookie/Authorization 等凭据，如确需已登录态才能触发请将 PR 设为 L/H")
		}
	}

	if res.S == "C" && !reCrossBoundaryPivot.MatchString(comb) {
		issues = append(issues, "CVSS S:C 虚高：未证明跨出受漏洞组件的信任边界（如浏览器 XSS、云凭证窃取或横向接管其他系统），单组件内部影响应设为 S:U")
	}

	if (res.C == "H" || res.I == "H") && !reHighImpactProof.MatchString(comb) &&
		!strings.Contains(strings.ToLower(vulnClass+name), "rce") &&
		!strings.Contains(strings.ToLower(vulnClass+name), "takeover") {
		// Single-record read/write IDOR without sensitive PII dump/admin/RCE proof caps at C:L / I:L.
		if strings.Contains(strings.ToLower(vulnClass+name), "idor") ||
			strings.Contains(strings.ToLower(vulnClass+name), "draft") ||
			strings.Contains(strings.ToLower(vulnClass+name), "metadata") ||
			strings.Contains(strings.ToLower(vulnClass+name), "info") {
			issues = append(issues, "CVSS C:H/I:H 虚高：当前证据仅证明单条或局部非高敏记录读写，未证明全量拖库、核心凭据/接管或任意代码执行，建议按 C:L/I:L 保守定级")
		}
	}
	return issues
}
