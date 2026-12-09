package llmquota

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

func init() {
	register(&Template{
		Meta:   Meta{ID: "deepseek", Label: "DeepSeek 余额", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectDeepSeek,
		Query:  queryDeepSeekBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "siliconflow", Label: "硅基流动余额", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectSiliconFlow,
		Query:  querySiliconFlowBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "openrouter", Label: "OpenRouter 余额", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectOpenRouter,
		Query:  queryOpenRouterBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "stepfun", Label: "阶跃星辰余额", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectStepFun,
		Query:  queryStepFunBalance,
	})
	register(&Template{
		Meta:  Meta{ID: "zhipu_balance", Label: "智谱 GLM 余额（按量）", AutoDetect: false, UsesProfileAPIKey: true, ShowBalance: true},
		Query: queryZhipuBalance,
	})
	register(&Template{
		Meta: Meta{ID: "newapi", Label: "New API 中转站", NeedsCredential: true, CredentialLabel: "访问令牌（Access Token）",
			NeedsAccountID: true, AccountIDLabel: "用户 ID", ShowBalance: true, CredentialRequired: true},
		Query: queryNewAPI,
	})
	register(&Template{
		Meta:  Meta{ID: "sub2api", Label: "Sub2API 中转站", AutoDetect: false, UsesProfileAPIKey: true, ShowBalance: true},
		Query: querySub2API,
	})
}

func queryDeepSeekBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://api.deepseek.com/user/balance",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	infos := arr(body["balance_infos"])
	if len(infos) == 0 {
		return Snapshot{}, errOf("shape", "DeepSeek 余额响应形态无法识别")
	}
	info := obj(infos[0])
	total, ok := numField(info, "total_balance")
	if !ok {
		return Snapshot{}, errOf("shape", "DeepSeek 余额响应缺少 total_balance")
	}
	unit := strField(info, "currency")
	if unit == "" {
		unit = "USD"
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(total), Unit: unit}}, nil
}

func querySiliconFlowBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	domain := "api.siliconflow.cn"
	if hostIn(hostOf(p.BaseURL), "siliconflow.com") {
		domain = "api.siliconflow.com"
	}
	status, body, err := getJSON(ctx, "https://"+domain+"/v1/user/info",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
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
	total, ok := numField(data, "totalBalance")
	if !ok {
		total, ok = numField(data, "balance")
	}
	if !ok {
		return Snapshot{}, errOf("shape", "硅基流动余额响应形态无法识别")
	}
	unit := "CNY"
	if domain == "api.siliconflow.com" {
		unit = "USD"
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(total), Unit: unit}}, nil
}

func queryOpenRouterBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://openrouter.ai/api/v1/credits",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	data := obj(body["data"])
	credits, ok1 := numField(data, "total_credits")
	used, ok2 := numField(data, "total_usage")
	if !ok1 || !ok2 {
		return Snapshot{}, errOf("shape", "OpenRouter 余额响应形态无法识别")
	}
	remaining := credits - used
	return Snapshot{Balance: &Balance{Remaining: ptr(remaining), Used: ptr(used), Total: ptr(credits), Unit: "USD"}}, nil
}

func queryStepFunBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://api.stepfun.com/v1/accounts",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	balance, ok := numField(body, "balance")
	if !ok {
		return Snapshot{}, errOf("shape", "阶跃星辰余额响应形态无法识别")
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(balance), Unit: "CNY"}}, nil
}

func queryZhipuBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	isCN := hostIn(hostOf(p.BaseURL), "bigmodel.cn")
	host := "https://api.z.ai"
	unit := "USD"
	if isCN {
		host = "https://open.bigmodel.cn"
		unit = "CNY"
	}
	status, body, err := getJSON(ctx, host+"/api/biz/account/query-customer-account-report",
		map[string]string{"Authorization": bearer(c), "Accept-Language": "en-US,en"}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if success, ok := body["success"].(bool); ok && !success {
		return Snapshot{}, errOf("http", "智谱余额接口返回失败")
	}
	data := obj(body["data"])
	if data == nil {
		data = body
	}
	avail, ok := numField(data, "availableBalance")
	if !ok {
		avail, ok = numField(data, "balance")
	}
	if !ok {
		return Snapshot{}, errOf("shape", "智谱余额响应形态无法识别")
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(avail), Unit: unit}}, nil
}

// serviceBase 把 profile 的推理 base 归一成中转站服务根：
// 去掉末尾斜杠与 /v1（NewAPI/Sub2API 的管理接口都在根路径下）。
func serviceBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("中转站地址无效")
	}
	if u.User != nil {
		return "", fmt.Errorf("中转站地址不能带账号信息")
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/v1")
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

func queryNewAPI(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		token = strings.TrimSpace(c.APIKey)
	}
	if token == "" {
		return Snapshot{}, errOf("config", "New API 需要访问令牌")
	}
	base, err := serviceBase(p.BaseURL)
	if err != nil {
		return Snapshot{}, errOf("config", err.Error())
	}
	if strings.TrimSpace(c.AccountID) == "" {
		return Snapshot{}, errOf("config", "New API 需要用户 ID")
	}
	status, body, err := getJSON(ctx, base+"/api/user/self", map[string]string{
		"Authorization": "Bearer " + token,
		"New-Api-User":  strings.TrimSpace(c.AccountID),
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if success, ok := body["success"].(bool); ok && !success {
		return Snapshot{}, errOf("http", "New API 返回失败（令牌或用户 ID 不正确）")
	}
	data := obj(body["data"])
	quota, ok1 := numField(data, "quota")
	used, _ := numField(data, "used_quota")
	if !ok1 {
		return Snapshot{}, errOf("shape", "New API 余额响应形态无法识别")
	}
	const perUSD = 500000.0
	remaining := quota / perUSD
	usedUSD := used / perUSD
	plan := strField(data, "group")
	return Snapshot{Plan: plan, Balance: &Balance{
		Remaining: ptr(remaining), Used: ptr(usedUSD), Total: ptr(remaining + usedUSD), Unit: "USD",
	}}, nil
}

func querySub2API(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	base, err := serviceBase(p.BaseURL)
	if err != nil {
		return Snapshot{}, errOf("config", err.Error())
	}
	status, body, err := getJSON(ctx, base+"/v1/usage", map[string]string{
		"Authorization": "Bearer " + bearer(c),
		"User-Agent":    "pojun/1.0",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if valid, ok := body["isValid"].(bool); ok && !valid {
		return Snapshot{}, errOf("auth", "Sub2API 返回凭据无效")
	}
	snap := Snapshot{Plan: strField(body, "planName")}
	unit := strField(body, "unit")
	if unit == "" {
		unit = strField(obj(body["quota"]), "unit")
	}
	if unit == "" {
		unit = "USD"
	}
	remaining, hasRemaining := numField(body, "remaining")
	used, hasUsed := numField(body, "used")
	total, hasTotal := numField(body, "total")
	if quota := obj(body["quota"]); quota != nil {
		if limit, ok := numField(quota, "limit"); ok && limit > 0 {
			hasTotal, total = true, limit
			if u, ok := numField(quota, "used"); ok {
				hasUsed, used = true, u
			}
			if !hasRemaining {
				hasRemaining, remaining = true, limit-used
			}
		}
	}
	if !hasRemaining && !hasTotal {
		return Snapshot{}, errOf("shape", "Sub2API 余额响应形态无法识别")
	}
	b := &Balance{Unit: unit}
	if hasRemaining {
		b.Remaining = ptr(remaining)
	}
	if hasUsed {
		b.Used = ptr(used)
	}
	if hasTotal {
		b.Total = ptr(total)
	}
	snap.Balance = b
	if snap.Plan == "" && snap.Balance == nil {
		return Snapshot{}, errOf("shape", "Sub2API 没有可展示的余额")
	}
	return snap, nil
}
