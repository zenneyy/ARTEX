package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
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
	FailNetworkTimeout      FailureClass = "network_timeout"
	FailStalledRepeat       FailureClass = "stalled_repeat"
	FailUnclassifiedBarrier FailureClass = "unclassified_barrier"
	FailEmptyResult         FailureClass = "empty_result"
	FailProtocolOrAppReject FailureClass = "protocol_or_app_reject"
	FailRedirectAuthGate    FailureClass = "redirect_auth_gate"
	FailRedirectMethodDrop  FailureClass = "redirect_method_drop"
	FailRedirectLoop        FailureClass = "redirect_loop"
	FailSQLOrTemplateSyntax FailureClass = "sql_or_template_syntax"
)

// FailureClassification captures the detected failure signature and concrete adaptation pivots.
type FailureClassification struct {
	Class                 FailureClass `json:"class"`
	WAFVendor             string       `json:"waf_vendor,omitempty"`
	RetryAfterSec         int          `json:"retry_after_sec,omitempty"`
	DiagnosticFingerprint string       `json:"diagnostic_fingerprint,omitempty"`
	Pivots                []string     `json:"pivots,omitempty"`
	Directive             string       `json:"directive,omitempty"`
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
	reMobileHookErr   = regexp.MustCompile(`(?i)(ssl.?pinning|certificate.?pinner|trustmanager|frida.?(detect|timeout|failed|spawn)|unable to connect to remote frida|device offline|no devices/emulators found|selinux|tracerpid|ptrace|play.?integrity|magisk|install_failed_|securityexception|permission denial|classnotfoundexception|unsatisfiedlinkerror)`)
	reTLSError        = regexp.MustCompile(`(?i)(tls handshake|ssl_error|x509:|certificate verify failed|tlsv1 alert)`)
	reResourceExhaust = regexp.MustCompile(`(?i)(cannot allocate memory|out of memory|too many open files|no space left on device|resource temporarily unavailable)`)
	reTargetTimeout   = regexp.MustCompile(`(?i)(\[command timed out|context deadline exceeded|i/o timeout|dial tcp[^\n]*timeout|exit status 124|timed out after \d+)`)
	reSoftInterstitial = regexp.MustCompile(`(?i)(datadome|perimeterx|kasada|please enable javascript|verify you are human|captcha required|bot detection|access temporarily restricted)`)
	reProtocolError   = regexp.MustCompile(`(?i)(rst_stream|goaway|enhance_your_calm|persistedquerynotfound|query depth|max depth exceeded|graphql_validation_failed|cannot query field|did you mean|introspection is not allowed|grpc.*(unimplemented|permission_denied|unavailable)|code\s*=\s*(unimplemented|permissiondenied)|nonce.*(expired|invalid|replay)|timestamp.*(expired|skew)|invalid signature|hmac.*mismatch|accessdenied|accessdeniedexception|expiredtoken|invalidclienttokenid|signaturedoesnotmatch|unauthorizedoperation|permission_denied|authorizationfailed|imdsv2|rbac.*forbidden|system:anonymous|"reason"\s*:\s*"(forbidden|unauthorized)"|cannot (get|list|create) .* at the cluster scope)`)
	reSQLOrSSTIErr    = regexp.MustCompile(`(?i)(you have an error in your sql syntax|sqlstate\[|pg_query|ora-\d{4,5}|sqlite error|unclosed quotation mark after|jinja2\.exceptions|templatesyntaxerror|freemarker\.core|velocityexception|spelEvaluationException|twig_error_syntax)`)
	reRedirectAuthLoc = regexp.MustCompile(`(?i)/(login|signin|sign-in|auth|oauth|sso|cas|saml|session/new|account/login)([/?#]|$)`)
	reShellExitError  = regexp.MustCompile(`(?i)(exit status (126|127|137|139)|segmentation fault|killed)`)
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

	// 3. LLM provider API-key auth errors must route to provider failover, not target session refresh.
	if strings.Contains(combined, "invalid x-api-key") || strings.Contains(combined, "invalid_api_key") ||
		strings.Contains(combined, "incorrect api key") || strings.Contains(combined, "authentication_error") {
		return FailureClassification{
			Class:     FailProviderQuota,
			Directive: "LLM provider API key rejected (401); rotate failover profile immediately.",
		}
	}

	// 3b. Stale target auth / expired credentials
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
	hasCSPBlock := strings.Contains(combined, "content-security-policy:") || strings.Contains(combined, "blocked inline")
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
	if hasCSPBlock {
		return FailureClassification{
			Class:     FailCSPOrSinkBlocked,
			Pivots:    []string{"jsonp_or_whitelisted_origin_gadget", "script_gadget_dom_clobber", "meta_or_base_uri_dangling", "postmessage_or_storage_xss"},
			Directive: "CSP blocked inline execution: pivot to CSP bypass gadgets (whitelisted script hosts, base-uri/dangling markup, DOM clobbering).",
		}
	}

	// 7b. Exact 3xx redirect feedback (auth-portal bounce or interstitial)
	if statusCode >= 300 && statusCode < 400 {
		loc := ""
		for k, v := range headers {
			if strings.EqualFold(k, "Location") {
				loc = strings.TrimSpace(v)
				break
			}
		}
		if reRedirectAuthLoc.MatchString(loc) {
			return FailureClassification{
				Class:                 FailRedirectAuthGate,
				DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, loc),
				Pivots:                []string{"refresh_session_token", "replay_login_flow", "test_unauth_vs_header_bypass"},
				Directive:             fmt.Sprintf("HTTP %d redirect to auth gate (%s): refresh session cookies/JWT or test auth-bypass differential before retrying.", statusCode, loc),
			}
		}
		if (statusCode == 301 || statusCode == 302 || statusCode == 303) &&
			(strings.Contains(combined, "method_drop") || strings.Contains(combined, "post->get") ||
				strings.Contains(combined, "post_to_get") || strings.Contains(combined, "redirect dropped method")) {
			return FailureClassification{
				Class:                 FailRedirectMethodDrop,
				DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, loc),
				Pivots:                []string{"follow_307_308_preserve_method", "query_param_fallback", "direct_post_final_hop"},
				Directive:             fmt.Sprintf("HTTP %d redirect (%s) may rewrite POST->GET: target resolved hop directly, probe query params, or test 307/308 preservation.", statusCode, loc),
			}
		}
		if strings.Contains(combined, "too many redirects") || strings.Contains(combined, "stopped after 10 redirects") {
			return FailureClassification{
				Class:                 FailRedirectLoop,
				DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
				Pivots:                []string{"inspect_cookie_or_csrf_state", "disable_redirect_probe_location"},
				Directive:             "Redirect loop detected: inspect required cookies/CSRF tokens or disable follow_redirects to verify direct endpoint.",
			}
		}
	}

	// 7c. Exact SQL or Template syntax error feedback (triggers targeted dialect mutation)
	if reSQLOrSSTIErr.MatchString(combined) {
		return FailureClassification{
			Class:                 FailSQLOrTemplateSyntax,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"switch_sql_or_template_dialect", "adjust_quote_comment_balance", "extract_error_context_token"},
			Directive:             "Exact SQL/template syntax traceback exposed: preserve syntax token and mutate dialect, quote balance, or comment terminator.",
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

	// 8b. Target timeouts, protocol/app rejections, soft interstitials, and shell exit codes
	// must be classified before LLM quota/backoff heuristics so target errors never trip LLM failover.
	if reTargetTimeout.MatchString(combined) {
		return FailureClassification{
			Class:                 FailNetworkTimeout,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"increase_timeout_or_reduce_batch", "switch_proxy_or_transport", "probe_lightweight_endpoint"},
			Directive:             "Target network or subprocess timeout detected: adjust timeout/concurrency, rotate transport, or test a narrower slice.",
		}
	}
	if (strings.Contains(combined, "grpc") || strings.Contains(combined, "rpc error:")) &&
		(strings.Contains(combined, "resource_exhausted") || strings.Contains(combined, "resourceexhausted")) {
		return FailureClassification{
			Class:                 FailRateLimited,
			RetryAfterSec:         3,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"reduce_grpc_concurrency", "aimd_pace_backoff"},
			Directive:             "Target gRPC RESOURCE_EXHAUSTED detected: reduce request rate and payload size without tripping LLM quota failover.",
		}
	}
	if reSoftInterstitial.MatchString(combined) && (statusCode == 200 || (statusCode >= 301 && statusCode <= 308) || statusCode == 403 || statusCode == 503 || statusCode == 0) {
		return FailureClassification{
			Class:                 FailFingerprintBlock,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"rotate_opsec_identity_tls_profile", "browser_playwright_clearance", "switch_mihomo_or_proxy_exit"},
			Directive:             "HTTP 200/302 interstitial challenge detected: switch to browser context or rotate transport identity profile.",
		}
	}
	if reProtocolError.MatchString(combined) {
		return FailureClassification{
			Class:                 FailProtocolOrAppReject,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"switch_http_version_or_framing", "refresh_nonce_or_signature", "adapt_protocol_query_shape"},
			Directive:             "Protocol or application-layer rejection detected: inspect exact error contract, refresh replay/auth metadata, or switch transport framing.",
		}
	}
	if reShellExitError.MatchString(combined) {
		return FailureClassification{
			Class:                 FailToolUnavailable,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"fallback_builtin_go_tool", "reduce_memory_or_input_size"},
			Directive:             "Subprocess exit error (126/127/137/139): switch to native built-in handler or reduce resource footprint.",
		}
	}

	// 8c. Target HTTP 5xx server/gateway errors must never trip LLM provider backoff.
	if statusCode >= 500 && statusCode <= 599 {
		return FailureClassification{
			Class:                 FailNetworkTimeout,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"probe_alternate_content_type", "switch_proxy_or_transport", "reduce_payload_complexity"},
			Directive:             fmt.Sprintf("Target returned HTTP %d: adapt request framing/parameters or retry via alternate egress without blaming LLM provider.", statusCode),
		}
	}

	// 9. LLM quota vs transient provider backoff
	if IsQuotaExhaustedMessage(bodyOrErr) {
		return FailureClassification{
			Class:     FailProviderQuota,
			Directive: "Provider quota exhausted; rotate failover profile immediately.",
		}
	}
	if statusCode == 0 && (strings.Contains(lowBody, "connection reset") || strings.Contains(lowBody, "read timeout") ||
		strings.Contains(lowBody, "upstream gateway timeout") || strings.Contains(lowBody, "upstream timed out") ||
		strings.Contains(lowBody, "dial tcp") || strings.Contains(lowBody, "unexpected eof")) {
		return FailureClassification{
			Class:                 FailNetworkTimeout,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, bodyOrErr),
			Pivots:                []string{"increase_timeout_or_reduce_batch", "switch_proxy_or_transport", "probe_lightweight_endpoint"},
			Directive:             "Target transport reset or timeout detected: rotate egress proxy or adapt connection pacing without triggering LLM backoff.",
		}
	}
	if statusCode == 0 && (strings.Contains(lowBody, "overloaded") || strings.Contains(lowBody, "provider") || strings.Contains(lowBody, "upstream") || strings.Contains(lowBody, "timeout")) {
		return FailureClassification{
			Class:     FailProviderBackoff,
			Pivots:    []string{"exponential_jitter_backoff", "failover_secondary_profile"},
			Directive: "Transient upstream failure: apply jittered backoff and rotate failover profile if retries exhaust.",
		}
	}
	return FailureClassification{Class: FailNone}
}

// buildDiagnosticFingerprint computes a stable, redacted structural key over status,
// sorted response header keys, and a normalized excerpt of the failure body.
func buildDiagnosticFingerprint(statusCode int, headers map[string]string, bodyOrErr string) string {
	hdrKeys := make([]string, 0, len(headers))
	for k := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			hdrKeys = append(hdrKeys, lk)
		}
	}
	sort.Strings(hdrKeys)
	snippet := strings.TrimSpace(bodyOrErr)
	if len(snippet) > 160 {
		snippet = snippet[:160]
	}
	raw := fmt.Sprintf("st=%d|hdr=%s|msg=%s", statusCode, strings.Join(hdrKeys, ","), strings.ToLower(snippet))
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("fp_%d_%s", statusCode, hex.EncodeToString(sum[:6]))
}

// ClassifyFailureCatchAll runs deterministic classification first and guarantees
// that unrecognized errors, non-2xx statuses, or empty responses are captured as
// structured FailUnclassifiedBarrier / FailEmptyResult instead of dropping to FailNone.
func ClassifyFailureCatchAll(statusCode int, headers map[string]string, bodyOrErr string, isError bool) FailureClassification {
	fc := ClassifyFailure(statusCode, headers, bodyOrErr)
	if fc.Class != FailNone {
		if fc.DiagnosticFingerprint == "" {
			fc.DiagnosticFingerprint = buildDiagnosticFingerprint(statusCode, headers, bodyOrErr)
		}
		return fc
	}
	trimmed := strings.TrimSpace(bodyOrErr)
	if trimmed == "" && isError {
		return FailureClassification{
			Class:                 FailEmptyResult,
			DiagnosticFingerprint: buildDiagnosticFingerprint(statusCode, headers, "empty_result"),
			Pivots:                []string{"switch_tool_or_protocol", "verify_target_reachability", "retry_with_verbose_diagnostics"},
			Directive:             "Tool returned an empty error/output: verify reachability or switch to an alternative native inspection plane.",
		}
	}
	if isError || statusCode >= 400 {
		fp := buildDiagnosticFingerprint(statusCode, headers, trimmed)
		return FailureClassification{
			Class:                 FailUnclassifiedBarrier,
			DiagnosticFingerprint: fp,
			Pivots:                []string{"mutate_transport_or_content_type", "refresh_auth_or_session", "switch_execution_plane"},
			Directive:             fmt.Sprintf("Unrecognized barrier (%s): inspect exact response diagnostics and rotate transport, framing, auth, or execution engine.", fp),
		}
	}
	return fc
}
