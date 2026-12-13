package agent

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func validateFindingEvidence(severity, evidence string) string {
	n := utf8.RuneCountInString(strings.TrimSpace(evidence))
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		if n < 200 {
			return "证据不足以支撑 critical 级别：evidence 至少需要 200 字的可核验原始证据（请求/响应原文、命令输出、回显片段）。请补全证据后重新调用 report_finding；若实际只达到 L2（证明输入影响了后端逻辑但未拿到真实影响），请把 severity 降为 medium 并写明利用条件。"
		}
	case "high":
		if n < 120 {
			return "证据不足以支撑 high 级别：evidence 至少需要 120 字的可核验原始证据（请求/响应原文、命令输出或回显片段）。请补全后重新调用 report_finding；若只是间接推断，请把 severity 降为 medium 并注明。"
		}
	}
	return ""
}

func hasMechanicalVerification(evidence string) bool {
	lower := strings.ToLower(evidence)
	signals := []string{
		// HTTP / WebSocket / gRPC / API wire proofs
		"http/1.", "http/2", "http/3",
		"curl -", "curl ",
		"sqlmap", "nuclei",
		"status:", "status_code", "\"code\":", "\"status\":",
		"location:", "set-cookie:", "content-type:", "x-artex",
		"101 switching", "grpc-status", "ws://", "wss://",
		// Binary / CRS / Sanitizer / Debugger / Sandbox PoV proofs
		"addresssanitizer", "undefinedbehaviorsanitizer", "memorysanitizer",
		"sigsegv", "sigabrt", "segmentation fault", "stack-buffer-overflow", "heap-use-after-free",
		"rip=", "rsp=", "eip=", "pc=", "exit_code", "exitcode", "pov success", "verified=true",
		"sandbox_verify_deterministic_pov", "poc_scaffold", "gdb", "lldb",
		// Smart Contract / Web3 proofs
		"forge test", "[pass]", "foundry", "slither", "tx_hash", "revert",
		// Cloud / Kubernetes / AD / Network / Infra proofs
		"arn:aws:", "assumerole", "accesskeyid", "securitycredentials", "metadata/identity",
		"kube-system", "etcd", "selfsubjectrulesreview", "cap_sys_admin", "docker.sock",
		"uid=0", "ntlm", "krbtgt", "secretsdump", "smbclient", "ldap://", "redis_version",
		// OAST / Collaborator / Cryptographic / Evidence Integrity proofs
		"oast", "collaborator", "dns callback", "sha256", "hmac", "marker",
	}
	for _, sig := range signals {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

func hasVersionOnlyEvidence(evidence string) bool {
	lower := strings.ToLower(evidence)
	versionSignals := []string{"version", "banner", "server:", "x-powered-by", "powered-by"}
	hasVersion := false
	hasExploit := false
	for _, sig := range versionSignals {
		if strings.Contains(lower, sig) {
			hasVersion = true
			break
		}
	}
	exploitSignals := []string{"curl -", "200", "403", "http/1.", "response", "output"}
	for _, sig := range exploitSignals {
		if strings.Contains(lower, sig) {
			hasExploit = true
			break
		}
	}
	return hasVersion && !hasExploit
}

func validateMechanicalEvidence(severity, evidence string) string {
	if strings.TrimSpace(evidence) == "" {
		return ""
	}
	lower := strings.ToLower(severity)
	if lower != "critical" && lower != "high" {
		return ""
	}
	if hasMechanicalVerification(evidence) {
		return ""
	}
	if hasVersionOnlyEvidence(evidence) {
		return "证据只有版本/banner 匹配，没有行为级验证——发行版 backport 补丁不改版本号，版本匹配 ≠ 漏洞。" +
			"请用 http_probe 或 curl 对目标实际发送请求，把 HTTP 状态码/响应特征/命令输出写进 evidence。" +
			"如果只是版本匹配没有验证，请降为 medium 并注明「版本匹配，行为未验证」。"
	}
	return "critical/high 证据缺少可机械复现的验证凭据（HTTP 状态码/curl 命令输出/工具命中结果）。" +
		"请用工具实际触发目标，把返回的状态码/响应头/关键字段写入 evidence——" +
		"「可能存在」不是 finding，「实际拿到」才是。或者降级为 medium。"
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
