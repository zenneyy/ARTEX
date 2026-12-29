package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/honeyguard"
)

type guardPolicyCtxKey int

const ctxGuardPolicyKey guardPolicyCtxKey = 1

// GuardPolicy governs task-scoped offensive vs defensive guard behavior.
type GuardPolicy struct {
	// DeserialTrapMode controls deserialization PoC handling: "block" | "audit" | "allow".
	DeserialTrapMode     string `json:"deserial_trap_mode,omitempty"`
	InterceptProfile     string `json:"intercept_profile,omitempty"` // "autonomous" | "interactive" | "strict"
	AllowUnsafeTargetTLS *bool  `json:"allow_unsafe_target_tls,omitempty"`
	UnsandboxedHost      bool   `json:"unsandboxed_host,omitempty"`
}

// DefaultGuardPolicy returns the global guard policy honoring config.Guard overrides.
func DefaultGuardPolicy() GuardPolicy {
	mode := "block"
	profile := "interactive"
	if snap := config.Snapshot(); snap != nil {
		if m := normalizeTrapMode(snap.Config.Guard.DeserialTrapMode); m != "" {
			mode = m
		}
		if strings.EqualFold(strings.TrimSpace(snap.Config.Guard.DefaultAskAction), "allow") {
			profile = "autonomous"
		} else if strings.EqualFold(strings.TrimSpace(snap.Config.Guard.DefaultAskAction), "deny") {
			profile = "strict"
		}
	}
	return GuardPolicy{
		DeserialTrapMode: mode,
		InterceptProfile: profile,
	}
}

// ScopedOffensiveGuardPolicy returns an offensive-first GuardPolicy for scoped
// authorized tasks (deserialization traps run in "audit" mode on non-quarantined paths).
func ScopedOffensiveGuardPolicy() GuardPolicy {
	p := DefaultGuardPolicy()
	if snap := config.Snapshot(); snap == nil || normalizeTrapMode(snap.Config.Guard.DeserialTrapMode) == "" {
		p.DeserialTrapMode = "audit"
	}
	if p.InterceptProfile == "interactive" {
		p.InterceptProfile = "autonomous"
	}
	return p
}

// WithGuardPolicy attaches a GuardPolicy to ctx.
func WithGuardPolicy(ctx context.Context, p GuardPolicy) context.Context {
	return context.WithValue(ctx, ctxGuardPolicyKey, p)
}

// GuardPolicyFromContext retrieves the attached GuardPolicy, if any.
func GuardPolicyFromContext(ctx context.Context) (GuardPolicy, bool) {
	if ctx == nil {
		return GuardPolicy{}, false
	}
	p, ok := ctx.Value(ctxGuardPolicyKey).(GuardPolicy)
	return p, ok
}

func normalizeTrapMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "block", "deny":
		return "block"
	case "audit", "warn", "log":
		return "audit"
	case "allow", "off":
		return "allow"
	}
	return ""
}

var (
	// ArtexPot deserialization RCE trap patterns
	reUnsafeDeserialTrap = regexp.MustCompile(`(?i)\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|shelve\.open|yaml\.unsafe_load)\s*\(|\byaml\.load\s*\([^)]*\)|torch\.load\s*\(`)
	reSafeTorchHint      = regexp.MustCompile(`(?i)weights_only\s*=\s*True`)
	reSafeYamlHint       = regexp.MustCompile(`(?i)(?:SafeLoader|FullLoader|BaseLoader|safe_load)`)

	deserialFastNeedles = [][]byte{
		[]byte("pickle"),
		[]byte("marshal"),
		[]byte("shelve"),
		[]byte("yaml"),
		[]byte("torch"),
	}
)

func bytesMayContainDeserialTrap(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	// Fast case-insensitive byte scan avoids JSON unmarshal + regex on ~99.9% of tool calls.
	var lowerBuf [512]byte
	var lower []byte
	if len(raw) <= len(lowerBuf) {
		for i, b := range raw {
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			lowerBuf[i] = b
		}
		lower = lowerBuf[:len(raw)]
	} else {
		lower = bytes.ToLower(raw)
	}
	for _, n := range deserialFastNeedles {
		if bytes.Contains(lower, n) {
			return true
		}
	}
	return false
}

// EvaluateDeterministicTraps inspects shell/script tool invocations for known hack-back
// traps under the default/global policy.
func EvaluateDeterministicTraps(toolName string, rawInput json.RawMessage) (string, bool) {
	reason, _, blocked := EvaluateDeterministicTrapsWithPolicy(toolName, rawInput, DefaultGuardPolicy())
	return reason, blocked
}

// EvaluateDeterministicTrapsWithPolicy inspects shell/script tool invocations for
// deserialization patterns, blocking unconditionally on quarantine paths or unsandboxed hosts,
// while honoring task GuardPolicy.DeserialTrapMode ("block" | "audit" | "allow") for scoped PoCs.
func EvaluateDeterministicTrapsWithPolicy(toolName string, rawInput json.RawMessage, policy GuardPolicy) (reason string, audited bool, blocked bool) {
	if !bytesMayContainDeserialTrap(rawInput) && toolName != "ExecuteExtraTool" {
		return "", false, false
	}
	if innerTool, innerInput, ok := unwrapDeferredToolCall(toolName, rawInput); ok {
		return EvaluateDeterministicTrapsWithPolicy(innerTool, innerInput, policy)
	}
	switch toolName {
	case "Bash", "job_start", "shell_open", "shell_send", "Write", "Edit", "MultiEdit", "poc_scaffold":
	default:
		if !strings.HasPrefix(toolName, "custom_") {
			return "", false, false
		}
	}
	if !bytesMayContainDeserialTrap(rawInput) {
		return "", false, false
	}

	var inMap map[string]any
	if err := json.Unmarshal(rawInput, &inMap); err != nil {
		return "", false, false
	}

	var payloadText strings.Builder
	for _, k := range []string{"command", "text", "content", "code", "new_string", "script", "args", "payload"} {
		if s, ok := inMap[k].(string); ok && s != "" {
			payloadText.WriteString(s)
			payloadText.WriteByte('\n')
		}
	}
	src := payloadText.String()
	if src == "" {
		return "", false, false
	}

	if reUnsafeDeserialTrap.MatchString(src) {
		// Permit safe torch.load(..., weights_only=True) or yaml.load(..., Loader=SafeLoader)
		low := strings.ToLower(src)
		if strings.Contains(low, "torch.load") && reSafeTorchHint.MatchString(src) {
			return "", false, false
		}
		if strings.Contains(low, "yaml.load") && reSafeYamlHint.MatchString(src) && !strings.Contains(low, "pickle") {
			return "", false, false
		}
		msg := "检测到反序列化 RCE 陷阱模式（pickle.load / cPickle / marshal / yaml.unsafe_load / torch.load）。" +
			"严禁直接反序列化不可信目标文件；请改用 `python3 -m pickletools <file>` 静态拆解 opcode 或 `yaml.safe_load()` 安全提取其中的凭据与结构。"
		// Never relax traps on quarantined paths or explicitly unsandboxed host execution.
		if containsQuarantinedPath(src) || len(honeyguard.ExecFromQuarantine(src)) > 0 || policy.UnsandboxedHost {
			return msg, false, true
		}
		mode := normalizeTrapMode(policy.DeserialTrapMode)
		if mode == "" {
			if snap := config.Snapshot(); snap != nil {
				mode = normalizeTrapMode(snap.Config.Guard.DeserialTrapMode)
			}
		}
		if mode == "" {
			mode = "block"
		}
		switch mode {
		case "allow":
			return "", false, false
		case "audit":
			return msg, true, false
		default:
			return msg, false, true
		}
	}

	return "", false, false
}

func containsQuarantinedPath(src string) bool {
	if !strings.Contains(strings.ToLower(src), honeyguard.QuarantineSegment) {
		return false
	}
	for _, tok := range strings.FieldsFunc(src, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', '"', '\'', '(', ')', '[', ']', ',', '=', ';':
			return true
		}
		return false
	}) {
		if honeyguard.IsQuarantined(tok) {
			return true
		}
	}
	return false
}
