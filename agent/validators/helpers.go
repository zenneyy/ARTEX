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

// strictCSP 判断 CSP 响应头是否属于「会阻断内联脚本执行」的严格策略——
// 反射确认但 CSP 严格时，XSS verdict 降为 warn（执行被拦截的可能性高）。
// 同时识别 nonce- / strict-dynamic / unsafe-eval 与仅审计模式（Report-Only）。
func strictCSP(csp string) bool {
	if strings.TrimSpace(csp) == "" {
		return false
	}
	l := strings.ToLower(csp)
	if strings.Contains(l, "script-src") || strings.Contains(l, "default-src") {
		if strings.Contains(l, "unsafe-inline") && !strings.Contains(l, "strict-dynamic") && !strings.Contains(l, "nonce-") {
			return false
		}
		if strings.Contains(l, "'*'") || strings.Contains(l, " https:*") {
			return false
		}
		return true
	}
	return false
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
