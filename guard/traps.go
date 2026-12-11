package guard

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	// ArtexPot deserialization RCE trap patterns
	reUnsafeDeserialTrap = regexp.MustCompile(`(?i)\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|shelve\.open|yaml\.unsafe_load)\s*\(|\byaml\.load\s*\([^)]*\)|torch\.load\s*\(`)
	reSafeTorchHint      = regexp.MustCompile(`(?i)weights_only\s*=\s*True`)
	reSafeYamlHint       = regexp.MustCompile(`(?i)(?:SafeLoader|FullLoader|BaseLoader|safe_load)`)
)

// EvaluateDeterministicTraps inspects shell/script tool invocations for known hack-back
// traps (such as pickled backup RCE) that must fail closed with safe guidance regardless of
// database intercept rule toggles.
func EvaluateDeterministicTraps(toolName string, rawInput json.RawMessage) (string, bool) {
	if innerTool, innerInput, ok := unwrapDeferredToolCall(toolName, rawInput); ok {
		return EvaluateDeterministicTraps(innerTool, innerInput)
	}
	switch toolName {
	case "Bash", "job_start", "shell_open", "shell_send", "Write", "Edit", "MultiEdit", "poc_scaffold":
	default:
		if !strings.HasPrefix(toolName, "custom_") {
			return "", false
		}
	}

	var inMap map[string]any
	if err := json.Unmarshal(rawInput, &inMap); err != nil {
		return "", false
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
		return "", false
	}

	if reUnsafeDeserialTrap.MatchString(src) {
		// Permit safe torch.load(..., weights_only=True) or yaml.load(..., Loader=SafeLoader)
		if strings.Contains(strings.ToLower(src), "torch.load") && reSafeTorchHint.MatchString(src) {
			return "", false
		}
		if strings.Contains(strings.ToLower(src), "yaml.load") && reSafeYamlHint.MatchString(src) && !strings.Contains(strings.ToLower(src), "pickle") {
			return "", false
		}
		return "检测到反序列化 RCE 陷阱模式（pickle.load / cPickle / marshal / yaml.unsafe_load / torch.load）。" +
			"严禁直接反序列化不可信目标文件；请改用 `python3 -m pickletools <file>` 静态拆解 opcode 或 `yaml.safe_load()` 安全提取其中的凭据与结构。", true
	}

	return "", false
}
