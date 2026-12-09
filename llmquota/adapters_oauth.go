package llmquota

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func init() {
	register(&Template{
		Meta: Meta{ID: "claude_oauth", Label: "Claude 订阅（OAuth）", NeedsCredential: true,
			CredentialLabel: "OAuth 访问令牌", CredentialRequired: true},
		Query: queryClaudeOAuth,
	})
	register(&Template{
		Meta: Meta{ID: "codex_oauth", Label: "ChatGPT Codex 订阅（OAuth）", NeedsCredential: true,
			CredentialLabel: "OAuth 访问令牌", NeedsAccountID: true, AccountIDLabel: "ChatGPT 账号 ID",
			CredentialRequired: true},
		Query: queryCodexOAuth,
	})
}

// claude 的已知窗口顺序即展示顺序；未知窗口按返回顺序排在后面。
var claudeTiers = []struct{ key, label string }{
	{"five_hour", "5 小时"},
	{"seven_day", "每周"},
	{"seven_day_opus", "每周 Opus"},
	{"seven_day_sonnet", "每周 Sonnet"},
	{"seven_day_fable", "每周 Fable"},
}

func queryClaudeOAuth(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return Snapshot{}, errOf("config", "Claude 订阅额度需要 OAuth 访问令牌")
	}
	status, body, err := getJSON(ctx, "https://api.anthropic.com/api/oauth/usage", map[string]string{
		"Authorization":  "Bearer " + token,
		"anthropic-beta": "oauth-2025-04-20",
		"Accept":         "application/json",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Claude OAuth 令牌已过期或无效")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	byKey := map[string]Window{}
	add := func(key string, util float64, resets any) {
		if util < 0 || util > 100 {
			return
		}
		w := Window{Key: key, Label: WindowLabel(key), Utilization: util, ResetsAt: parseTime(resets)}
		byKey[key] = w
	}
	known := map[string]bool{"extra_usage": true, "limits": true}
	for _, t := range claudeTiers {
		known[t.key] = true
		if item := obj(body[t.key]); item != nil {
			if util, ok := numField(item, "utilization"); ok {
				add(t.key, util, item["resets_at"])
			}
		}
	}
	for key, raw := range body {
		if known[key] {
			continue
		}
		if item := obj(raw); item != nil {
			if util, ok := numField(item, "utilization"); ok {
				add(key, util, item["resets_at"])
			}
		}
	}
	// 新版模型专属周额度：limits[] kind=weekly_scoped、group=weekly、无 surface 子限额。
	scoped := map[string]bool{}
	for _, raw := range arr(body["limits"]) {
		item := obj(raw)
		if strField(item, "kind") != "weekly_scoped" || strField(item, "group") != "weekly" {
			continue
		}
		scope := obj(item["scope"])
		if scope == nil || scope["surface"] != nil {
			continue
		}
		model := strings.ToLower(strField(obj(scope["model"]), "display_name"))
		key := map[string]string{"fable": "seven_day_fable", "opus": "seven_day_opus", "sonnet": "seven_day_sonnet"}[strings.TrimSpace(model)]
		if key == "" || scoped[key] {
			continue
		}
		percent, ok := numField(item, "percent")
		if !ok {
			continue
		}
		scoped[key] = true
		add(key, clampPercent(percent), item["resets_at"])
	}
	windows := make([]Window, 0, len(byKey))
	for _, t := range claudeTiers {
		if w, ok := byKey[t.key]; ok {
			windows = append(windows, w)
			delete(byKey, t.key)
		}
	}
	rest := make([]string, 0, len(byKey))
	for key := range byKey {
		rest = append(rest, key)
	}
	sort.Strings(rest)
	for _, key := range rest {
		windows = append(windows, byKey[key])
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Claude 额度响应形态无法识别")
	}
	return Snapshot{Windows: windows}, nil
}

func queryCodexOAuth(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return Snapshot{}, errOf("config", "Codex 订阅额度需要 OAuth 访问令牌")
	}
	headers := map[string]string{
		"Authorization": "Bearer " + token,
		"User-Agent":    "codex-cli",
		"Accept":        "application/json",
	}
	if id := strings.TrimSpace(c.AccountID); id != "" {
		headers["ChatGPT-Account-Id"] = id
	}
	status, body, err := getJSON(ctx, "https://chatgpt.com/backend-api/wham/usage", headers, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Codex OAuth 令牌已过期或无效")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	rate := obj(body["rate_limit"])
	if rate == nil {
		return Snapshot{}, errOf("shape", "Codex 额度响应形态无法识别")
	}
	windows := []Window{}
	for _, key := range []string{"primary_window", "secondary_window"} {
		item := obj(rate[key])
		if item == nil {
			continue
		}
		used, ok := numField(item, "used_percent")
		if !ok {
			continue
		}
		name := "window"
		if secs, ok := numField(item, "limit_window_seconds"); ok {
			name = windowName(int64(secs))
		}
		w := Window{Key: name, Label: WindowLabel(name), Utilization: clampPercent(used)}
		if used > 0 {
			w.ResetsAt = timeField(item, "reset_at")
		}
		windows = append(windows, w)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Codex 额度响应没有可展示的窗口")
	}
	return Snapshot{Windows: windows}, nil
}

func windowName(secs int64) string {
	switch secs {
	case 18000:
		return "five_hour"
	case 604800:
		return "weekly"
	case 2592000:
		return "monthly"
	}
	if secs <= 0 {
		return "window"
	}
	if hours := secs / 3600; hours >= 24 {
		return fmt.Sprintf("%d_day", hours/24)
	} else {
		return fmt.Sprintf("%d_hour", hours)
	}
}
