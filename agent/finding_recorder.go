package agent

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func validateFindingEvidence(severity, evidence string) string {
	n := utf8.RuneCountInString(strings.TrimSpace(evidence))
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		if n < 200 {
			return "证据不足以支撑 critical 级别：evidence 至少需要 200 字的可核验原始证据（请求/响应原文、命令输出、回显片段）。请补全真实影响证据后重新调用 report_finding；若尚未达成真实安全影响，改用 record_fact 记为待验证线索。"
		}
	case "high":
		if n < 120 {
			return "证据不足以支撑 high 级别：evidence 至少需要 120 字的可核验原始证据（请求/响应原文、命令输出或回显片段）。请补全真实影响证据后重新调用 report_finding；若尚未达成真实安全影响，改用 record_fact 记为线索。"
		}
	case "medium":
		if n < 80 {
			return "证据不足以支撑 medium 级别：evidence 至少需要 80 字的可核验原始证据（完整请求/响应或命令输出与真实影响对照）。请补全真实复现证据后重新调用 report_finding；若尚未验证达成真实安全影响，改用 record_fact 记为线索。"
		}
	}
	return ""
}

var (
	reSignedMechanicalMarker = regexp.MustCompile(`(?i)\b(?:validate|povverify|pov|burpverify|burp|apifuzz|fuzz):[a-z0-9_.:-]+:[a-f0-9]{12}:(?:pass|confirmed|verified)\b`)
	reDebuggerCrashProof     = regexp.MustCompile(`(?i)\b(?:gdb|lldb)\b[^\n]{0,160}\b(?:sigsegv|sigabrt|backtrace|0x[0-9a-f]{4,}|rip=|rsp=|pc=)\b`)
	reWeb3RevertProof        = regexp.MustCompile(`(?i)\b(?:forge\s+test|cast\s+call|tx_hash)\b|\brevert\b[^\n]{0,80}\b(?:0x|forge|cast|trace)\b`)
	reSaveEvidenceProof      = regexp.MustCompile(`(?i)(?:save_evidence[^\n]{0,120}(?:artifact_id|sha256|/evidence/|evidence_id)|artifact_id\s*[:=]\s*["']?[a-z0-9_-]+|evidence_id\s*[:=]\s*["']?[a-z0-9_-]+|/evidence/[a-z0-9_.-]+)`)
	reJSONDiffProof          = regexp.MustCompile(`(?i)(?:"(?:baseline|proof|diff|baseline_status|proof_status|status_diff|body_diff|response_diff|changed_keys)"\s*:\s*.*"(?:baseline|proof|diff|baseline_status|proof_status|status_diff|body_diff|response_diff|changed_keys)"\s*:)`)
)

func hasMechanicalVerificationForTask(taskID int64, evidence string) bool {
	if m := reSignedMechanicalMarker.FindString(evidence); m != "" {
		if ValidateVerifiedMarker(taskID, m, nil) != "" {
			return true
		}
		// Marker failed HMAC verification for this task: treat signed marker as invalid unless another real proof exists.
		cleaned := reSignedMechanicalMarker.ReplaceAllString(evidence, "")
		return hasMechanicalVerificationBody(cleaned)
	}
	return hasMechanicalVerificationBody(evidence)
}

func hasMechanicalVerification(evidence string) bool {
	return hasMechanicalVerificationForTask(0, evidence)
}

func hasMechanicalVerificationBody(evidence string) bool {
	lower := strings.ToLower(evidence)
	if reDebuggerCrashProof.MatchString(evidence) || reWeb3RevertProof.MatchString(evidence) ||
		reSaveEvidenceProof.MatchString(evidence) || reJSONDiffProof.MatchString(evidence) {
		return true
	}
	strongSignals := []string{
		// Unambiguous protocol / exploit execution proofs (note: bare "curl -" is intentionally
		// NOT self-certifying; HTTP proofs must include wire status + substantive corroboration below)
		"sqlmap", "nuclei",
		"101 switching", "grpc-status", "alg:none", "alg\":\"none",
		// Binary / CRS / Sanitizer / Debugger / Sandbox PoV proofs
		"addresssanitizer", "undefinedbehaviorsanitizer", "memorysanitizer",
		"sigsegv", "sigabrt", "segmentation fault", "stack-buffer-overflow", "heap-use-after-free",
		"rip=", "rsp=", "eip=", "pov success", "verified=true",
		"sandbox_verify_deterministic_pov", "poc_scaffold",
		// Smart Contract / Web3 proofs
		"forge test", "[pass]", "tx_hash",
		// Cloud / Kubernetes / AD / Network / Infra proofs
		"arn:aws:", "assumerole", "accesskeyid", "securitycredentials", "metadata/identity",
		"kube-system", "selfsubjectrulesreview", "cap_sys_admin", "docker.sock",
		"uid=0", "secretsdump", "krbtgt", "redis_version",
		// OAST / Collaborator interaction proofs
		"collaborator interaction", "dns callback", "oast callback", "oob_http_callback", "interactsh",
	}
	for _, sig := range strongSignals {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	// HTTP wire proof requires BOTH a protocol/status line AND substantive diff/exploit/sensitive content
	// (preventing benign 200 OK HTTP banners, WAF 403 curls, or raw "status:" prose from self-certifying).
	hasHTTPWire := strings.Contains(lower, "http/1.") || strings.Contains(lower, "http/2") ||
		strings.Contains(lower, "http/3") || strings.Contains(lower, "status_code") ||
		strings.Contains(lower, "status=") || strings.Contains(lower, "\"status\":") || strings.Contains(lower, "\"code\":")
	if hasHTTPWire {
		corroborators := []string{
			"baseline", "diff:", "differential", "unauthorized", "bypass",
			"\"diff\"", "\"baseline\"", "\"proof\"", "\"changed_keys\"", "\"status_diff\"", "\"body_diff\"",
			"set-cookie:", "access-control-allow-credentials", "x-artex",
			"root:x:0:0", "ami-", "instance-id", "location:", "302 ", "301 ",
			"sql syntax", "psql:", "sqlite", "email", "password", "secret", "token", "admin",
			"owner_id", "ownerid", "tenant_id", "user_id", "victim", "account", "has_marker: 1", "dialog",
			"身份证", "手机号", "银行卡", "openid", "session_key", "jwt",
			"save_evidence", "artifact_id", "evidence_id", "/evidence/",
		}
		for _, c := range corroborators {
			if strings.Contains(lower, c) {
				return true
			}
		}
	}
	return false
}

func hasVersionOnlyEvidence(evidence string) bool {
	lower := strings.ToLower(evidence)
	versionSignals := []string{"version", "banner", "server:", "x-powered-by", "powered-by"}
	hasVersion := false
	for _, sig := range versionSignals {
		if strings.Contains(lower, sig) {
			hasVersion = true
			break
		}
	}
	return hasVersion && !hasMechanicalVerification(evidence)
}

func validateMechanicalEvidence(severity, evidence string) string {
	return validateMechanicalEvidenceForTask(0, severity, evidence)
}

func validateMechanicalEvidenceForTask(taskID int64, severity, evidence string) string {
	if strings.TrimSpace(evidence) == "" {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(severity))
	if lower != "critical" && lower != "high" && lower != "medium" {
		return ""
	}
	if hasMechanicalVerificationForTask(taskID, evidence) {
		return ""
	}
	if hasVersionOnlyEvidence(evidence) {
		return "证据只有版本/banner 匹配，没有行为级验证——发行版 backport 补丁不改版本号，版本匹配 ≠ 漏洞。" +
			"请用 http_probe 或 curl 对目标实际发送请求，把 HTTP 状态码/响应特征/命令输出写进 evidence；" +
			"若尚未完成行为级验证，请先用 record_fact 记录线索而非直接 report_finding。"
	}
	return "critical/high/medium 证据缺少可机械复现的验证凭据（HTTP 状态码+实质差异/命令输出/工具命中结果）。" +
		"请用工具实际触发目标，把返回的状态码/响应头/关键字段写入 evidence——" +
		"「可能存在」不是 finding，「实际拿到」才是；未证实前请改用 record_fact。"
}

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// SyntheticTrafficRecorder is optionally implemented by FindingRecorder (evidence.Store)
// so external proxy replays (such as host Burp Suite Pro proofs) can persist HTTP
// transcripts into ARTEX's immutable traffic/evidence store and yield real traffic IDs.
type SyntheticTrafficRecorder interface {
	RecordSyntheticExchange(method, rawURL, reqHead string, reqBody []byte, status int, respHead string, respBody []byte, contentType string) (string, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**漏洞流量证据（可选）**：调用 report_finding 上报漏洞时，如有已查看并确认支持漏洞结论的 HTTP 请求/响应，可用 traffic_refs 按复现顺序绑定真实 ID；域名和时间只作候选筛选，不推定关联。TCP 等非 HTTP 漏洞、未采集或无确切匹配时省略或传 []，在 evidence 保留命令输出、日志等其他可验证证据，建议说明未绑定原因。不要猜测 ID，也不要仅为补包重复探测。"

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
