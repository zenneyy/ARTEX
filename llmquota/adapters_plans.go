package llmquota

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

func init() {
	register(&Template{
		Meta:   Meta{ID: "opencode_go", Label: "OpenCode Go（订阅额度）", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectOpenCodeGo,
		Query:  queryOpenCodeGo,
	})
	register(&Template{
		Meta:   Meta{ID: "kimi", Label: "Kimi For Coding", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectKimi,
		Query:  queryKimi,
	})
	register(&Template{
		Meta:   Meta{ID: "zhipu", Label: "智谱 GLM（套餐额度）", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectZhipu,
		Query:  queryZhipu,
	})
	register(&Template{
		Meta:   Meta{ID: "minimax", Label: "MiniMax 编程套餐", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectMiniMax,
		Query:  queryMiniMax,
	})
	register(&Template{
		Meta:   Meta{ID: "ollama_cloud", Label: "Ollama Cloud", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectOllamaCloud,
		Query:  queryOllamaCloud,
	})
}

// bearer 优先用额度设置里的覆盖令牌，否则用 profile 自己的 Key。
func bearer(c Credentials) string {
	if strings.TrimSpace(c.Token) != "" {
		return strings.TrimSpace(c.Token)
	}
	return strings.TrimSpace(c.APIKey)
}

func queryOpenCodeGo(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://opencode.ai/zen/go/v1/usage",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusForbidden {
		return Snapshot{}, errOf("no_plan", "API Key 有效，但没有 OpenCode Go 订阅")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	usage := obj(body["usage"])
	windows := []Window{}
	for _, w := range []struct{ key, label string }{
		{"rolling", "滚动 5 小时"},
		{"weekly", "每周"},
		{"monthly", "每月"},
	} {
		item := obj(usage[w.key])
		if item == nil {
			continue
		}
		percent, ok := numField(item, "percent")
		if !ok {
			continue
		}
		win := Window{Key: w.key, Label: w.label, Utilization: clampPercent(percent)}
		// 0% 时上游给的是「now+窗口」占位值，展示倒计时会误导。
		if percent > 0 {
			win.ResetsAt = timeField(item, "resetsAt")
		}
		windows = append(windows, win)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "OpenCode Go 额度响应形态无法识别")
	}
	return Snapshot{Windows: windows}, nil
}

func queryKimi(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	base := "https://api.kimi.com/coding/v1"
	if hostIn(hostOf(p.BaseURL), "api.kimi.ai") {
		base = "https://api.kimi.ai/coding/v1"
	}
	status, body, err := getJSON(ctx, base+"/usages",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	var fiveHour, weekly *Window
	for _, raw := range arr(body["limits"]) {
		item := obj(raw)
		detail := obj(item["detail"])
		if detail == nil {
			continue
		}
		limit, ok1 := numField(detail, "limit")
		remaining, ok2 := numField(detail, "remaining")
		if !ok1 || !ok2 || limit <= 0 {
			continue
		}
		w := Window{Key: "five_hour", Label: WindowLabel("five_hour"),
			Utilization: clampPercent((limit - remaining) / limit * 100)}
		w.ResetsAt = timeField(detail, "resetTime")
		fiveHour = &w
		break
	}
	if usage := obj(body["usage"]); usage != nil {
		limit, ok1 := numField(usage, "limit")
		remaining, ok2 := numField(usage, "remaining")
		if ok1 && ok2 && limit > 0 {
			w := Window{Key: "weekly", Label: WindowLabel("weekly"),
				Utilization: clampPercent((limit - remaining) / limit * 100)}
			w.ResetsAt = timeField(usage, "resetTime")
			weekly = &w
		}
	}
	if usages := obj(body["usages"]); usages != nil {
		if fiveHour == nil {
			if e := obj(usages["limit_5h"]); e != nil {
				if ratio, ok := numField(e, "used_ratio"); ok {
					fiveHour = &Window{Key: "five_hour", Label: WindowLabel("five_hour"),
						Utilization: clampPercent(ratio * 100), ResetsAt: timeField(e, "reset_time")}
				}
			}
		}
		if weekly == nil {
			if e := obj(usages["limit_7d"]); e != nil {
				if ratio, ok := numField(e, "used_ratio"); ok {
					weekly = &Window{Key: "weekly", Label: WindowLabel("weekly"),
						Utilization: clampPercent(ratio * 100), ResetsAt: timeField(e, "reset_time")}
				}
			}
		}
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Kimi 额度响应形态无法识别")
	}
	return Snapshot{Windows: windows}, nil
}

func zhipuBase(p Profile) string {
	if hostIn(hostOf(p.BaseURL), "bigmodel.cn") {
		return "https://open.bigmodel.cn"
	}
	return "https://api.z.ai"
}

func queryZhipu(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	url := zhipuBase(p) + "/api/monitor/usage/quota/limit"
	status, body, err := getJSON(ctx, url, map[string]string{
		// 智谱不加 Bearer 前缀（实测）。
		"Authorization":   bearer(c),
		"Content-Type":    "application/json",
		"Accept-Language": "en-US,en",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	data := obj(body["data"])
	if data == nil {
		data = body
	}
	var fiveHour, weekly *Window
	var unclassified []Window
	for _, raw := range arr(data["limits"]) {
		item := obj(raw)
		typ := strings.ToUpper(strField(item, "type"))
		if typ != "TOKENS_LIMIT" && typ != "CREDIT_LIMIT" {
			continue
		}
		percentage, ok := numField(item, "percentage")
		if !ok {
			continue
		}
		w := Window{Utilization: clampPercent(percentage), ResetsAt: timeField(item, "nextResetTime")}
		unit, _ := numField(item, "unit")
		switch {
		case unit == 3 && fiveHour == nil:
			w.Key, w.Label = "five_hour", WindowLabel("five_hour")
			fiveHour = &w
		case unit == 6 && weekly == nil:
			w.Key, w.Label = "weekly", WindowLabel("weekly")
			weekly = &w
		default:
			unclassified = append(unclassified, w)
		}
	}
	for _, w := range unclassified {
		if fiveHour == nil {
			w.Key, w.Label = "five_hour", WindowLabel("five_hour")
			fiveHour = &w
		} else if weekly == nil {
			w.Key, w.Label = "weekly", WindowLabel("weekly")
			weekly = &w
		}
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		// 按量付费账号没有 Coding Plan：同一 Key 还能查余额，交给余额模板。
		return Snapshot{}, errOf("no_plan", "该智谱账号没有套餐额度（按量付费可改用余额模板）")
	}
	return Snapshot{Windows: windows}, nil
}

func queryMiniMax(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	domain := "api.minimax.io"
	if hostIn(hostOf(p.BaseURL), "api.minimaxi.com", "api.minimax.cn") {
		domain = "api.minimaxi.com"
	}
	url := "https://" + domain + "/v1/api/openplatform/coding_plan/remains"
	status, body, err := getJSON(ctx, url, map[string]string{
		"Authorization": "Bearer " + bearer(c),
		"Content-Type":  "application/json",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if br := obj(body["base_resp"]); br != nil {
		if code, ok := numField(br, "status_code"); ok && code != 0 {
			return Snapshot{}, errOf("http", fmt.Sprintf("MiniMax 返回业务错误（code %d）", int(code)))
		}
	}
	var fiveHour, weekly *Window
	for _, raw := range arr(body["model_remains"]) {
		item := obj(raw)
		if strField(item, "model_name") != "general" {
			continue
		}
		if remain, ok := numField(item, "current_interval_remaining_percent"); ok {
			w := Window{Key: "five_hour", Label: WindowLabel("five_hour"),
				Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "end_time")}
			fiveHour = &w
		}
		if st, ok := numField(item, "current_weekly_status"); ok && (st == 1 || st == 2) {
			if remain, ok := numField(item, "current_weekly_remaining_percent"); ok {
				w := Window{Key: "weekly", Label: WindowLabel("weekly"),
					Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "weekly_end_time")}
				weekly = &w
			}
		}
		break
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("no_plan", "该 MiniMax 账号没有编程套餐额度")
	}
	return Snapshot{Windows: windows}, nil
}

func queryOllamaCloud(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://ollama.com/api/balance",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Ollama Cloud 账号已被暂停")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	included := obj(body["included"])
	if included == nil {
		return Snapshot{}, errOf("shape", "Ollama Cloud 额度响应形态无法识别")
	}
	if balance, ok := numField(included, "balance_usd"); ok {
		if allowance, ok := numField(included, "allowance_usd"); ok {
			if allowance > 0 {
				used := allowance - balance
				if used < 0 {
					used = 0
				}
				if used > allowance {
					used = allowance
				}
				w := Window{Key: "monthly", Label: WindowLabel("monthly"),
					Utilization: clampPercent(used / allowance * 100)}
				if period := obj(included["period"]); period != nil {
					w.ResetsAt = timeField(period, "until")
				}
				return Snapshot{Windows: []Window{w}}, nil
			}
			return Snapshot{}, errOf("no_plan", "Ollama Cloud 是按量付费账户，没有套餐额度")
		}
	}
	windows := []Window{}
	for _, w := range []struct{ key, label string }{
		{"session", "5 小时"},
		{"weekly", "每周"},
	} {
		item := obj(included[w.key])
		if item == nil {
			continue
		}
		if remain, ok := numField(item, "remaining_percent"); ok {
			windows = append(windows, Window{Key: w.key, Label: w.label,
				Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "resets_at")})
		}
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Ollama Cloud 额度响应形态无法识别")
	}
	return Snapshot{Windows: windows}, nil
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
