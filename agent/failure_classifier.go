package agent

import (
	"regexp"
	"strconv"
	"strings"
)

// FailureClass identifies the standardized root-cause block/failure plane across
// HTTP probes, API/binary fuzzers, browser/Burp adapters, sandbox tools, and LLM routing.
type FailureClass string

const (
	FailNone              FailureClass = ""
	FailWAFBlock          FailureClass = "waf_block"
	FailFingerprintBlock  FailureClass = "tls_or_ua_fingerprint_block"
	FailRateLimited       FailureClass = "rate_limited"
	FailAuthStale         FailureClass = "auth_stale"
	FailSchemaReject      FailureClass = "schema_reject"
	FailContentTypeReject FailureClass = "content_type_reject"
	FailCSPOrSinkBlocked  FailureClass = "csp_or_sink_blocked"
	FailToolUnavailable   FailureClass = "burp_or_tool_unavailable"
	FailMissingDep        FailureClass = "sandbox_missing_dep"
	FailScopeBlock        FailureClass = "scope_or_roe_block"
	FailEmptyTurn         FailureClass = "empty_turn"
	FailProviderBackoff   FailureClass = "provider_backoff"
	FailProviderQuota     FailureClass = "provider_quota"
	FailOASTBlocked       FailureClass = "oast_blocked"
	FailBuildError        FailureClass = "build_or_compile_error"
	FailMobileHookBlocked FailureClass = "mobile_hook_blocked"
	FailNetworkTimeout    FailureClass = "network_timeout"
	FailStalledRepeat     FailureClass = "stalled_repeat"
)

// FailureClassification captures the detected block signature and concrete strategy rotations.
type FailureClassification struct {
	Class         FailureClass `json:"class"`
	WAFVendor     string       `json:"waf_vendor,omitempty"`
	RetryAfterSec int          `json:"retry_after_sec,omitempty"`
	Pivots        []string     `json:"pivots,omitempty"`
	Directive     string       `json:"directive,omitempty"`
}

var (
	reWAFCloudflare = regexp.MustCompile(`(?i)(attention required!|__cf_bm|cf-ray|cloudflare ray id|error 1020|just a moment\.\.\.)`)
	reWAFModSec     = regexp.MustCompile(`(?i)(mod_security|modsecurity|not acceptable|rule id\s+\d+|406 not acceptable)`)
	reWAFAWS        = regexp.MustCompile(`(?i)(awselb|x-amzn-requestid.*waf|request blocked.*aws|awswaf)`)
	reWAFImperva    = regexp.MustCompile(`(?i)(incapsula|visid_incap|_incap_|request unsuccessful\. incident id)`)
	reWAFAkamai     = regexp.MustCompile(`(?i)(akamai|_abck|reference #[0-9a-f.]+.*edgesuite)`)
	reWAFSafeLine     = regexp.MustCompile(`(?i)(safeline|chaitin|雷池|sl-ce-session)`)
	reWAFBT           = regexp.MustCompile(`(?i)(宝塔防火墙|btwaf|防火墙已拦截)`)
	reFingerprintBlk  = regexp.MustCompile(`(?i)(checking your browser|cf_chl_|__cf_chl|bot\s+management|tls handshake|ja3|unsupported browser|automated access blocked|sec-ch-ua mismatch)`)
	reAuthExpired     = regexp.MustCompile(`(?i)(token.{0,12}(expired|invalid|revoked)|jwt.{0,12}expired|unauthorized|session.{0,12}expired|login required|authentication required)`)
	reSchemaReject    = regexp.MustCompile(`(?i)(validation error|invalid schema|missing required (field|property|param)|must be (an? )?(integer|string|boolean|array|object)|unexpected field|json parse|unmarshal)`)
	reScopeBlock      = regexp.MustCompile(`(?i)(bounty roe|scope violation|授权范围违规|disallowed by roe|private ip .* disallowed|路径安全策略|蜜罐反制)`)
	reGuardBlockMeta  = regexp.MustCompile(`\[BLOCK_META\s+class=([a-z0-9_]+)\s+recoverable=(true|false)\]`)
	reToolDown        = regexp.MustCompile(`(?i)(connection refused|burp.*(unreachable|down|not running)|proxy.*refused|playwright unavailable|executable doesn't exist|no such tool)`)
	reMissingDep      = regexp.MustCompile(`(?i)(modulenotfounderror|no module named|command not found|not found in path|no such file or directory.*python)`)
	reOASTBlocked     = regexp.MustCompile(`(?i)(oast.{0,24}(unreachable|disabled|timeout|no callback)|collaborator.{0,24}(unreachable|unavailable))`)
	reBuildErr        = regexp.MustCompile(`(?i)(build_failure:|undeclared identifier|error:\s*['\x60a-z0-9_]+\s+undeclared|undefined reference to|fatal error:|syntax error before)`)
	reMobileHookErr   = regexp.MustCompile(`(?i)(ssl.?pinning|certificate.?pinner|trustmanager|frida.?(detect|timeout|failed|spawn)|unable to connect to remote frida|device offline|no devices/emulators found|selinux)`)
	reTLSError        = regexp.MustCompile(`(?i)(tls handshake|ssl_error|x509:|certificate verify failed|tlsv1 alert)`)
	reResourceExhaust = regexp.MustCompile(`(?i)(cannot allocate memory|out of memory|too many open files|no space left on device|resource temporarily unavailable)`)
)

// ClassifyFailure inspects HTTP status codes, response headers, and error/body text
// to return an actionable failure class and automatic mutation/fallback pivots.
func ClassifyFailure(statusCode int, headers map[string]string, bodyOrErr string) FailureClassification {
	lowBody := strings.ToLower(bodyOrErr)
	var lowHdr strings.Builder
	var retryAfterSec int
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		lowHdr.WriteString(lk)
		lowHdr.WriteByte(':')
		lowHdr.WriteString(lv)
		lowHdr.WriteByte('\n')
		if lk == "retry-after" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				retryAfterSec = n
			}
		}
	}
	combined := lowHdr.String() + "\n" + lowBody

	// 0. Structured Guard block metadata takes precedence to separate RoE hard stops from recoverable tool blocks.
	if m := reGuardBlockMeta.FindStringSubmatch(bodyOrErr); len(m) == 3 {
		blkClass := m[1]
		recoverable := m[2] == "true"
		if !recoverable || blkClass == "scope_or_roe_block" || blkClass == "path_policy_block" || blkClass == "honeypot_block" || blkClass == "trap_block" || blkClass == "intercept_deny" {
			return FailureClassification{
				Class:     FailScopeBlock,
				Directive: "Platform policy/RoE boundary rejected call; do NOT evade scope or policy — switch exclusively to authorized in-scope alternatives.",
			}
		}
		if blkClass == "burp_or_tool_unavailable" {
			return FailureClassification{
				Class:     FailToolUnavailable,
				Pivots:    []string{"failover_native_http_request", "failover_apifuzz_or_validators", "verify_proxy_listener"},
				Directive: "Guard reported external tool unavailable: immediately fail over to native Go tools.",
			}
		}
	}

	// 1. Scope / RoE blocks must NEVER trigger evasion pivots — return hard stop directive.
	if reScopeBlock.MatchString(combined) {
		return FailureClassification{
			Class:     FailScopeBlock,
			Directive: "Target rejected by RoE/scope boundary; do NOT evade scope — pivot exclusively to verified in-scope assets.",
		}
	}

	// 2. Explicit rate limiting (HTTP 429 or Retry-After throttling)
	if statusCode == 429 || retryAfterSec > 0 || strings.Contains(combined, "too many requests") || strings.Contains(combined, "rate limit") {
		if IsQuotaExhaustedMessage(bodyOrErr) {
			return FailureClassification{
				Class:     FailProviderQuota,
				Directive: "LLM quota/billing exhausted; trigger provider failover chain rotation.",
			}
		}
		if retryAfterSec <= 0 {
			retryAfterSec = 2
		}
		return FailureClassification{
			Class:         FailRateLimited,
			RetryAfterSec: retryAfterSec,
			Pivots:        []string{"aimd_pace_backoff", "rotate_session_or_pool", "batch_http2_or_lower_rps"},
			Directive:     "Rate limit (429) detected: slow RPS via AIMD backoff, honor Retry-After, and rotate proxy/session if authorized.",
		}
	}

	// 3. Stale auth / expired credentials
	if statusCode == 401 || (statusCode == 403 && reAuthExpired.MatchString(combined)) || reAuthExpired.MatchString(lowBody) {
		return FailureClassification{
			Class:     FailAuthStale,
			Pivots:    []string{"refresh_session_token", "replay_login_flow", "test_unauth_vs_header_bypass"},
			Directive: "Authentication stale/401 detected: refresh bearer/cookie session via login flow before retrying.",
		}
	}

	// 4. Content-Type mismatch (HTTP 415)
	if statusCode == 415 || strings.Contains(combined, "unsupported media type") {
		return FailureClassification{
			Class:     FailContentTypeReject,
			Pivots:    []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data", "application/xml", "text/plain"},
			Directive: "HTTP 415 unsupported media type: rotate Content-Type negotiation across JSON/form/multipart/XML encodings.",
		}
	}

	// 5. WAF signatures and HTTP 403/406/501 blocks
	wafVendor := ""
	switch {
	case reWAFCloudflare.MatchString(combined):
		wafVendor = "cloudflare"
	case reWAFSafeLine.MatchString(combined):
		wafVendor = "safeline"
	case reWAFModSec.MatchString(combined):
		wafVendor = "modsecurity"
	case reWAFAWS.MatchString(combined):
		wafVendor = "aws_waf"
	case reWAFImperva.MatchString(combined):
		wafVendor = "imperva"
	case reWAFAkamai.MatchString(combined):
		wafVendor = "akamai"
	case reWAFBT.MatchString(combined):
		wafVendor = "btwaf"
	}
	// Do not trigger WAF rotation solely on passive CDN headers (e.g. Cloudflare CF-Ray) on 200 OK pages with CSP blocks.
	hasCSPBlock := headers["Content-Security-Policy"] != "" || strings.Contains(combined, "content-security-policy") || strings.Contains(combined, "blocked inline")
	isHTTPBlockStatus := statusCode == 403 || statusCode == 406 || statusCode == 429 || statusCode == 501 || statusCode == 503
	if (!hasCSPBlock || isHTTPBlockStatus) && (statusCode == 406 || (statusCode == 403 && !reAuthExpired.MatchString(combined)) || (wafVendor != "" && (isHTTPBlockStatus || statusCode == 0))) {
		if reFingerprintBlk.MatchString(combined) && wafVendor == "" {
			return FailureClassification{
				Class:     FailFingerprintBlock,
				WAFVendor: wafVendor,
				Pivots: []string{
					"rotate_opsec_identity_tls_profile",
					"switch_mihomo_or_proxy_exit",
					"browser_playwright_clearance",
				},
				Directive: "TLS/JA3 or browser fingerprint challenge detected: rotate coherent OPSEC UA+TLS profile, switch egress IP, or use headless browser clearance.",
			}
		}
		return FailureClassification{
			Class:     FailWAFBlock,
			WAFVendor: wafVendor,
			Pivots: []string{
				"unicode_double_url_encode",
				"chunked_or_multipart_param_pollution",
				"json_type_confusion_wrapper",
				"http_method_or_path_norm_differential",
				"origin_header_routing_bypass",
			},
			Directive: "WAF block detected: stop repeating blocked static strings; switch encoding, Content-Type/parameter placement, or parser differential.",
		}
	}

	// 6. Strict schema / validation rejection (HTTP 400/422)
	if statusCode == 400 || statusCode == 422 || reSchemaReject.MatchString(combined) {
		return FailureClassification{
			Class:     FailSchemaReject,
			Pivots:    []string{"preserve_schema_types", "inject_nested_json_properties", "probe_optional_fields", "boundary_numeric_edge"},
			Directive: "API schema validation error (400/422): align payload field types with OpenAPI/baseline contract and fuzz nested sub-fields.",
		}
	}

	// 7. CSP or DOM sink blocking
	if csp := headers["Content-Security-Policy"]; csp != "" || strings.Contains(combined, "content-security-policy") || strings.Contains(combined, "blocked inline") {
		return FailureClassification{
			Class:     FailCSPOrSinkBlocked,
			Pivots:    []string{"jsonp_or_whitelisted_origin_gadget", "script_gadget_dom_clobber", "meta_or_base_uri_dangling", "postmessage_or_storage_xss"},
			Directive: "CSP blocked inline execution: pivot to CSP bypass gadgets (whitelisted script hosts, base-uri/dangling markup, DOM clobbering).",
		}
	}

	// 8. Specialized domain / toolchain failure classes (Build, Mobile Frida, OAST, Tooling, Deps)
	if reBuildErr.MatchString(combined) {
		return FailureClassification{
			Class:     FailBuildError,
			Pivots:    []string{"parse_compiler_diagnostics", "ast_type_and_scope_repair", "fallback_guard_strategy"},
			Directive: "Compilation/build error detected: inspect exact error line and undeclared/type diagnostics before regenerating patch.",
		}
	}
	if reMobileHookErr.MatchString(combined) {
		return FailureClassification{
			Class:     FailMobileHookBlocked,
			Pivots:    []string{"frida_spawn_vs_attach", "hook_boringssl_cronet_okhttp", "frida_gadget_fallback"},
			Directive: "Mobile pinning or anti-Frida check detected: switch attach/spawn mode, inject universal BoringSSL/Cronet/OkHttp hooks, or use gadget repackaging.",
		}
	}
	if reOASTBlocked.MatchString(combined) {
		return FailureClassification{
			Class:     FailOASTBlocked,
			Pivots:    []string{"fallback_dns_or_ldap_oast", "fallback_timing_or_error_oracle"},
			Directive: "HTTP OAST callback blocked or unreachable: pivot to DNS/LDAP OAST canary or time/error-based oracle.",
		}
	}
	if reToolDown.MatchString(combined) {
		return FailureClassification{
			Class:     FailToolUnavailable,
			Pivots:    []string{"failover_native_http_request", "failover_apifuzz_or_validators", "verify_proxy_listener"},
			Directive: "External proxy/browser tool unavailable: immediately fail over to native Go HTTP/validator/APIFuzz planes.",
		}
	}
	if reMissingDep.MatchString(combined) {
		return FailureClassification{
			Class:     FailMissingDep,
			Pivots:    []string{"fallback_builtin_go_tool", "switch_analyzer_backend"},
			Directive: "Sandbox dependency missing: rotate immediately to alternative built-in analyzer/validator tool without retrying the broken CLI.",
		}
	}
	if reTLSError.MatchString(combined) {
		return FailureClassification{
			Class:     FailFingerprintBlock,
			Pivots:    []string{"rotate_opsec_identity_tls_profile", "switch_mihomo_or_proxy_exit", "browser_playwright_clearance"},
			Directive: "TLS/certificate handshake anomaly detected: rotate TLS/JA3 fingerprint profile or switch proxy exit.",
		}
	}
	if reResourceExhaust.MatchString(combined) {
		return FailureClassification{
			Class:         FailRateLimited,
			RetryAfterSec: 3,
			Pivots:        []string{"reduce_threads_and_concurrency", "aimd_pace_backoff"},
			Directive:     "Local/remote resource exhaustion detected: reduce scanner threads/concurrency and apply AIMD backoff.",
		}
	}

	// 9. LLM quota vs transient provider backoff
	if IsQuotaExhaustedMessage(bodyOrErr) {
		return FailureClassification{
			Class:     FailProviderQuota,
			Directive: "Provider quota exhausted; rotate failover profile immediately.",
		}
	}
	if strings.Contains(lowBody, "status 5") || strings.Contains(lowBody, "overloaded") || strings.Contains(lowBody, "connection reset") || strings.Contains(lowBody, "timeout") {
		return FailureClassification{
			Class:     FailProviderBackoff,
			Pivots:    []string{"exponential_jitter_backoff", "failover_secondary_profile"},
			Directive: "Transient upstream failure: apply jittered backoff and rotate failover profile if retries exhaust.",
		}
	}
	return FailureClassification{Class: FailNone}
}
