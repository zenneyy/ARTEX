package validators

import (
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/payload"
)

// stringsContains 是 strings.Contains 的包内别名（各 runner 共用）。
func stringsContains(body, sub string) bool { return strings.Contains(body, sub) }

// containsToken 判断响应是否包含探针 token（大小写敏感，token 本身即随机串）。
func containsToken(body, token string) bool { return strings.Contains(body, token) }

// verdictText 按 Hit 选择成对结论（hit=命中文案 / miss=未命中文案）。
func verdictText(hit bool, hitText, missText string) string {
	if hit {
		return hitText
	}
	return missText
}

// strictCSP evaluates CSP directives properly (`script-src` overrides `default-src`) to detect
// whether inline scripts / event handlers are blocked by CSP (strict=true -> downgrade raw reflection to warn).
func strictCSP(csp string) bool {
	if strings.TrimSpace(csp) == "" {
		return false
	}
	directives := map[string]string{}
	for _, seg := range strings.Split(strings.ToLower(csp), ";") {
		fields := strings.Fields(strings.TrimSpace(seg))
		if len(fields) == 0 {
			continue
		}
		directives[fields[0]] = strings.Join(fields[1:], " ")
	}
	eff, hasEff := directives["script-src-elem"]
	if !hasEff {
		eff, hasEff = directives["script-src"]
	}
	if !hasEff {
		eff, hasEff = directives["default-src"]
	}
	if !hasEff || strings.TrimSpace(eff) == "" {
		return false
	}
	// If strict-dynamic or a nonce/hash is present, browsers ignore 'unsafe-inline'.
	hasStrictToken := strings.Contains(eff, "'strict-dynamic'") || strings.Contains(eff, "'nonce-") ||
		strings.Contains(eff, "'sha256-") || strings.Contains(eff, "'sha384-") || strings.Contains(eff, "'sha512-")
	if strings.Contains(eff, "'unsafe-inline'") && !hasStrictToken {
		return false
	}
	for _, tok := range strings.Fields(eff) {
		if tok == "*" || tok == "'*'" || tok == "https:*" || tok == "http:*" || tok == "data:" || tok == "blob:" {
			return false
		}
	}
	return true
}

// customPayloadsOf prepends caller-supplied payloads before built-ins, deduplicating cleanly.
func customPayloadsOf(spec TargetSpec, defaults []string) []string {
	if len(spec.CustomPayloads) == 0 {
		return defaults
	}
	seen := make(map[string]bool, len(spec.CustomPayloads)+len(defaults))
	out := make([]string, 0, len(spec.CustomPayloads)+len(defaults))
	for _, cp := range spec.CustomPayloads {
		if cp != "" && !seen[cp] {
			seen[cp] = true
			out = append(out, cp)
		}
	}
	for _, d := range defaults {
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func firstSpec(opts []TargetSpec) TargetSpec {
	if len(opts) == 0 {
		return TargetSpec{}
	}
	return opts[0]
}

// itoa 是 strconv.Itoa 的包内别名（rce runner 时延命令拼装用）。
func itoa(n int) string { return strconv.Itoa(n) }

func wafVendorOrGeneric(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "generic"
	}
	return v
}

func isWAFBlockStatus(status int) bool {
	return status == 403 || status == 406 || status == 429
}

// adaptiveWAFPayloads returns synthesized evasion variants for the target class and WAF vendor.
func adaptiveWAFPayloads(vulnClass string, spec TargetSpec, token, baseVal string) []string {
	var out []string
	seen := map[string]bool{}
	for _, cand := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
		VulnClass: vulnClass,
		WAFVendor: wafVendorOrGeneric(spec.WAFVendor),
		Nonce:     token,
		BaseValue: baseVal,
	}) {
		if cand.Payload != "" && !seen[cand.Payload] {
			seen[cand.Payload] = true
			out = append(out, cand.Payload)
		}
	}
	return out
}

// withBypassHeaders returns a copy of spec merged with parser/proxy bypass headers.
func withBypassHeaders(spec TargetSpec, extra map[string]string) TargetSpec {
	hdrs := make(map[string]string, len(spec.Headers)+len(extra))
	for k, v := range spec.Headers {
		hdrs[k] = v
	}
	for k, v := range extra {
		hdrs[k] = v
	}
	spec.Headers = hdrs
	return spec
}
