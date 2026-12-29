package llmquota

import (
	"net/url"
	"strings"
)

// presetTemplate 把内置预设映射到默认额度模板。按 host 识别不到时（例如
// 中转站改了域名）仍可由用户手选；这里只做“填完 Key 即用”的默认值。
func presetTemplate(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "opencode-go":
		return "opencode_go"
	case "kimi":
		return "kimi"
	case "zhipu":
		return "zhipu"
	case "minimax":
		return "minimax"
	case "ollama-cloud":
		return "ollama_cloud"
	case "deepseek":
		return "deepseek"
	case "siliconflow":
		return "siliconflow"
	case "openrouter":
		return "openrouter"
	case "stepfun":
		return "stepfun"
	}
	return ""
}

// hostOf 提取小写 host；解析失败返回空串。
func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// hostIn 按域名边界匹配，避免 api.z.ai.example.com 之类伪造后缀命中。
func hostIn(host string, domains ...string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func pathHas(raw string, parts ...string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	path := strings.ToLower(u.Path)
	for _, p := range parts {
		if strings.Contains(path, p) {
			return true
		}
	}
	return false
}

func detectOpenCodeGo(p Profile) bool {
	h := hostOf(p.BaseURL)
	return hostIn(h, "opencode.ai") && pathHas(p.BaseURL, "/zen/go", "/inference/go")
}

func detectKimi(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "api.kimi.com", "api.kimi.ai")
}

func detectZhipu(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "bigmodel.cn", "z.ai")
}

func detectMiniMax(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "api.minimaxi.com", "api.minimax.io", "api.minimax.cn")
}

func detectOllamaCloud(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "ollama.com")
}

func detectDeepSeek(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "api.deepseek.com", "deepseek.com")
}

func detectSiliconFlow(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "api.siliconflow.cn", "api.siliconflow.com", "siliconflow.cn", "siliconflow.com")
}

func detectOpenRouter(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "openrouter.ai")
}

func detectStepFun(p Profile) bool {
	return hostIn(hostOf(p.BaseURL), "api.stepfun.com", "stepfun.com")
}
