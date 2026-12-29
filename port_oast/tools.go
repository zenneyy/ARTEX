package port_oast

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
)

// maxToolBody 是 oast_poll 结果里单个回调正文的预览上限（8KiB）。
const maxToolBody = 8 << 10

// TaskIDResolver 从工具调用的 ctx 里解析当前任务 id（agent 注入 RunInfo 读取；
// 解耦避免 port_oast 反向依赖 agent 包）。
type TaskIDResolver func(ctx context.Context) int64

// TokenTool builds oast_token：铸造绑定当前任务的带外回调 token。构造期不解
// 引用 o（seed 壳安全）；调用期 o 为零值（未初始化）时返回可操作的未启用错误。
func (o *OAST) TokenTool(taskIDOf TaskIDResolver) actool.CoreTool {
	allow := func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
		return acperm.Allowed()
	}
	return actool.Build(actool.Spec{
		Name: "oast_token",
		Description: "铸造一个【带外回调 token】并返回可注入的回调地址：把 callback_url（有 " +
			"callback_host 时也可用主机名形态，适配只要 hostname 的 payload）塞进目标会发 " +
			"HTTP 请求的参数/位置——盲 SSRF、XXE、无回显 SQLi/RCE 的 HTTP 外带等。目标或其 " +
			"服务器组件回连监听器即证明请求成立（即使回显被 WAF 吞掉），让「看不见回显」的 " +
			"无回显场景也能确定性命中。token 绑定当前任务、默认 60 分钟过期（最长 1440 分钟）；" +
			"未知/过期/超速的回调不会被记录。铸造后用 oast_poll 轮询回调。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label": map[string]any{"type": "string", "description": "可选备注：token 注入的位置/用途，便于回看"},
				"ttl_minutes": map[string]any{
					"type":        "integer",
					"description": "token 有效期（分钟），默认 60，最大 1440",
				},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if o == nil || o.store == nil {
				return actool.Errorf("带外回调检测未启用（服务端未初始化 oast 监听器）；请先在 config.json 的 oast 段开启并重启"), nil
			}
			var a struct {
				Label      string `json:"label"`
				TTLMinutes int    `json:"ttl_minutes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			ttl := time.Duration(a.TTLMinutes) * time.Minute
			if a.TTLMinutes <= 0 {
				ttl = DefaultTTL
			}
			taskID := int64(0)
			if taskIDOf != nil {
				taskID = taskIDOf(ctx)
			}
			tok, err := o.Mint(taskID, a.Label, ttl)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(marshal(tok)), nil
		},
	})
}

// PollTool builds oast_poll：只读地列出 token 已收到的回调。
func (o *OAST) PollTool(taskIDOf TaskIDResolver) actool.CoreTool {
	allow := func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
		return acperm.Allowed()
	}
	return actool.Build(actool.Spec{
		Name: "oast_poll",
		Description: "列出某个 token 已收到的【带外回调】（只读、可安全重复调用：after_id 传上次 " +
			"返回的 next_after_id 只取新增）。收到回调 = 目标确实发起了带 token 的请求，是盲打 " +
			"场景（无回显注入/SSRF/XXE）的关键证据——先与注入点关联、评估影响，再 record_fact " +
			"或 report_finding。回调正文是预览（上限 8KiB）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":    map[string]any{"type": "string", "description": "oast_token 返回的 token"},
				"after_id": map[string]any{"type": "integer", "description": "只返回 id 大于此值的回调；传上次返回的 next_after_id"},
				"limit":    map[string]any{"type": "integer", "description": "最多返回条数，默认 20，最大 100"},
			},
			"required": []any{"token"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if o == nil || o.store == nil {
				return actool.Errorf("带外回调检测未启用（服务端未初始化 oast 监听器）"), nil
			}
			var a struct {
				Token   string `json:"token"`
				AfterID int64  `json:"after_id"`
				Limit   int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			if a.Limit <= 0 {
				a.Limit = 20
			}
			taskID := int64(0)
			if taskIDOf != nil {
				taskID = taskIDOf(ctx)
			}
			items, err := o.Poll(taskID, strings.TrimSpace(a.Token), a.AfterID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type view struct {
				db.OASTInteraction
				BodyTruncated bool `json:"body_truncated,omitempty"`
			}
			out := make([]view, 0, len(items))
			next := a.AfterID
			for _, item := range items {
				v := view{OASTInteraction: item}
				if len(v.Body) > maxToolBody {
					v.Body = trimUTF8Bytes(v.Body, maxToolBody)
					v.BodyTruncated = true
				}
				out = append(out, v)
				if item.ID > next {
					next = item.ID
				}
			}
			return actool.Text(marshal(map[string]any{
				"token":         a.Token,
				"interactions":  out,
				"count":         len(out),
				"next_after_id": next,
			})), nil
		},
	})
}

// Tools 返回 oast_token / oast_poll 两个工具（顺序固定）。taskIDOf 为 nil 时
// 铸造的 token 不绑定任务（仅测试/seed 场景）。
func (o *OAST) Tools(taskIDOf TaskIDResolver) []actool.CoreTool {
	return []actool.CoreTool{o.TokenTool(taskIDOf), o.PollTool(taskIDOf)}
}

// SeedToolMetas 在零值接收者上构建 OAST 工具，供工具目录播种使用。调用方只
// 允许使用返回的元数据（Name/Description/InputSchema），绝不可 Call。
func SeedToolMetas() []actool.CoreTool { return (&OAST{}).Tools(nil) }

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"encode result"}`
	}
	return string(b)
}
