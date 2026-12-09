package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// authRequest builds a ready-to-run authenticated curl command using an asset's
// registered credentials (sharing authEntry/parseAuthEntries/validAuthIndices/authKind
// with agent/tools_session.go).
func (t *ToolSet) authRequest() actool.CoreTool {
	return readTool(
		"auth_request",
		"用【资产上已登记的凭据】组装一条带认证的 HTTP 请求命令，交给 Bash 执行"+
			"（本工具只组命令不执行）。\n"+
			"场景：横向测试与越权验证——手上有一个身份，要用**另一个**身份（资产上登记过的）"+
			"去访问同一资源做对照；或者要复用一个已发现的 token 验证会话是否还有效。\n"+
			"输入 asset_id（凭据登记在哪个资产上）+ url（要访问的地址）+ 可选 method/"+
			"body/header/auth_index（用哪一条凭据）。\n"+
			"返回的是可直接粘进 Bash 执行的 curl 命令。**命令里含明文凭据**——执行后请勿把"+
			"命令原文写进 fact 或报告（把凭据用「资产#123 的 token」指代即可）。\n"+
			"没有凭据的资产会明确报「未登记凭据」，不会替你猜。",
		obj(map[string]any{
			"asset_id":   intp("凭据登记在哪个资产上（list_assets 返回的 service 类资产 id）"),
			"url":        str("要访问的 URL（绝对地址）"),
			"method":     str("HTTP 方法，默认 GET"),
			"body":       str("请求体（可选，POST/PUT 等）"),
			"header":     str("附加请求头（可选，格式 'Key: Value'，多行用 \\n 分隔）"),
			"auth_index": intp("用该资产上的第几条凭据（从 0 开始；不传则用第一条可用凭据）"),
		}, "asset_id", "url"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("auth_request 未启用: AssetStore 未初始化"), nil
			}
			var a struct {
				AssetID   int64  `json:"asset_id"`
				URL       string `json:"url"`
				Method    string `json:"method"`
				Body      string `json:"body"`
				Header    string `json:"header"`
				AuthIndex int    `json:"auth_index"`
			}
			_ = json.Unmarshal(in, &a)
			if a.AssetID <= 0 {
				return actool.Errorf("asset_id 必须为正整数"), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url 不能为空"), nil
			}
			if err := verifyProxiedTargetIPs(context.Background(), t.taskID, a.URL); err != nil {
				return actool.Errorf("目标未通过 RoE/SSRF 校验: " + err.Error()), nil
			}
			list, err := t.as.GetByIDs([]int64{a.AssetID})
			if err != nil {
				return actool.Errorf("读取资产失败: " + err.Error()), nil
			}
			if len(list) == 0 {
				return actool.Errorf(fmt.Sprintf("资产 #%d 不存在", a.AssetID)), nil
			}
			asset := list[0]
			entries := parseAuthEntries(asset.Auth)
			if len(entries) == 0 {
				return actool.Errorf(fmt.Sprintf("资产 #%d 未登记任何凭据（auth 为空）", a.AssetID)), nil
			}
			idx := a.AuthIndex
			if idx < 0 || idx >= len(entries) {
				return actool.Errorf(fmt.Sprintf("auth_index=%d 越界（该资产共 %d 条凭据，有效索引：0-%d）", idx, len(entries), len(entries)-1)), nil
			}
			chosen := entries[idx]
			if !chosen.valid() {
				if avail := validAuthIndices(entries); avail != "" {
					return actool.Errorf(fmt.Sprintf("资产 #%d 第 %d 条凭据缺少用户名/密码/token（无效占位），请改选有效索引: %s", a.AssetID, idx, avail)), nil
				}
				return actool.Errorf(fmt.Sprintf("资产 #%d 没有可用的凭据（全部条目缺少用户名/密码/token）", a.AssetID)), nil
			}
			cmd, err := buildAuthCurl(a.URL, a.Method, a.Body, a.Header, chosen)
			if err != nil {
				return actool.Errorf("构造命令失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"auth_kind":     authKind(chosen),
				"auth_desc":     chosen.Description,
				"note":          "用 Bash 执行命令。请求命中记录代理时会留痕。**禁止把含明文凭据的命令写进 fact 或报告**，只需记录测试结论与关键响应差异。",
			})
		},
	)
}

// buildAuthCurl constructs a single-quote-escaped curl command with credentials.
func buildAuthCurl(rawURL, method, body, extraHeader string, e authEntry) (string, error) {
	q := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	parts := []string{"curl", "-sS", "-i", "--max-time", "20"}
	parts = append(parts, "-X", q(method))
	parts = append(parts, q(rawURL))

	if e.Token != "" {
		lowerType := strings.ToLower(e.Type)
		if strings.Contains(lowerType, "cookie") || strings.Contains(lowerType, "session") {
			parts = append(parts, "-H", q("Cookie: "+e.Token))
		} else if strings.Contains(lowerType, "basic") {
			parts = append(parts, "-u", q(e.Token))
		} else {
			parts = append(parts, "-H", q("Authorization: Bearer "+e.Token))
		}
	} else if e.Username != "" && e.Password != "" {
		parts = append(parts, "-u", q(e.Username+":"+e.Password))
	} else if e.Username != "" {
		parts = append(parts, "-u", q(e.Username))
	}

	if strings.TrimSpace(extraHeader) != "" {
		for _, line := range strings.Split(extraHeader, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if _, err := normalizeHeaderValue(line); err != nil {
				return "", fmt.Errorf("header 校验失败: %v", err)
			}
			parts = append(parts, "-H", q(line))
		}
	}
	if strings.TrimSpace(body) != "" {
		parts = append(parts, "--data-raw", q(body))
	}
	return strings.Join(parts, " "), nil
}

var _ = db.Asset{}
