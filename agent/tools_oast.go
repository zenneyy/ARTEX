package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/port_oast"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 带外回调检测（OAST）工具：oast_token 铸造绑定当前任务的回调 token，
// oast_poll 只读取回已收到的回调。设计边界见 port_oast 包注释——本文件只做
// 「注入 + 任务归属」：监听器由 server 在启动时按 config 开启（只绑 loopback），
// agent 不负责启停，也不走拦截审批（铸造 token 不改变端口/能力边界）。
//
// 与 listener_*（回连接收器）区分：listener 是 agent 按需启动的 TCP 会话接收器
// （接住反弹 shell/OOB 连接，启停走 ask 审批）；oast 是启动时配置开启的 HTTP
// token 回调证明器（盲打无回显场景的确定性证据）。两者端口、存储、工具独立共存。

// oastMgr 是进程级 OAST 单例，由 server 注入（SetOAST）。nil = 未启用，
// 工具仍在清单里（保证 tools 表种子与按 agent 绑定可见），调用时返回可操作错误。
var oastMgr atomic.Pointer[port_oast.OAST]

// SetOAST wires the process-wide out-of-band callback fabric (server-injected).
func SetOAST(o *port_oast.OAST) { oastMgr.Store(o) }

func getOAST() *port_oast.OAST { return oastMgr.Load() }

// oastTaskID 把工具调用 ctx 解析成当前任务 id（RunInfo 由 harness 注入）。
func oastTaskID(ctx context.Context) int64 { return RunInfoFrom(ctx).TaskID }

// oastToken 铸造带外回调 token（writeTool：产生新状态；无端口/边界变更，不走审批）。
func (t *ToolSet) oastToken() actool.CoreTool {
	base := getOAST().TokenTool(oastTaskID)
	o := getOAST()
	if o == nil {
		return base
	}
	return actool.Build(actool.Spec{
		Name:        base.Name(),
		Description: base.Description(),
		Schema:      base.InputSchema(),
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			res, err := base.Call(ctx, in, tc)
			if err != nil || res.IsError {
				return res, err
			}
			var payloadMap map[string]any
			if uerr := json.Unmarshal([]byte(res.Flatten()), &payloadMap); uerr != nil {
				return res, nil
			}
			payloadMap["live_push_supported"] = true
			payloadMap["live_push_hint"] = "oast_poll supports wait_sec (1-30s) backed by live port_oast.Subscribe push wakeup for immediate callback delivery."
			return jsonResult(payloadMap)
		},
	})
}

// oastPoll 读取 token 已收到的回调（只读），支持基于 port_oast.Subscribe 的实时推送等待。
func (t *ToolSet) oastPoll() actool.CoreTool {
	base := getOAST().PollTool(oastTaskID)
	o := getOAST()
	if o == nil {
		return base
	}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"token":    map[string]any{"type": "string", "description": "oast_token 返回的 token"},
			"after_id": map[string]any{"type": "integer", "description": "只返回 id 大于此值的回调；传上次返回的 next_after_id"},
			"limit":    map[string]any{"type": "integer", "description": "最多返回条数，默认 20，最大 100"},
			"wait_sec": map[string]any{"type": "integer", "description": "可选：无现有回调时通过 port_oast.Subscribe 实时等待推送秒数（0-30，默认 0）"},
		},
		"required": []any{"token"},
	}
	return actool.Build(actool.Spec{
		Name:        base.Name(),
		Description: base.Description(),
		Schema:      schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Token   string `json:"token"`
				AfterID int64  `json:"after_id"`
				Limit   int    `json:"limit"`
				WaitSec int    `json:"wait_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			if a.Limit <= 0 {
				a.Limit = 20
			}
			taskID := oastTaskID(ctx)
			if taskID == 0 && t != nil && t.taskID > 0 {
				taskID = t.taskID
			}
			tok := strings.TrimSpace(a.Token)
			items, err := o.Poll(taskID, tok, a.AfterID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pushMatched := false
			if len(items) == 0 && a.WaitSec > 0 {
				waitDur := time.Duration(min(a.WaitSec, 30)) * time.Second
				ch, cancel := o.Subscribe(taskID)
				// Re-check Poll immediately after subscribing to close the Poll->Subscribe race window.
				items, err = o.Poll(taskID, tok, a.AfterID, a.Limit)
				if err == nil && len(items) == 0 {
					timer := time.NewTimer(waitDur)
				waitLoop:
					for {
						select {
						case it, ok := <-ch:
							if !ok {
								break waitLoop
							}
							if strings.EqualFold(it.Token, tok) {
								pushMatched = true
								break waitLoop
							}
						case <-timer.C:
							break waitLoop
						case <-ctx.Done():
							break waitLoop
						}
					}
					timer.Stop()
					items, err = o.Poll(taskID, tok, a.AfterID, a.Limit)
				}
				cancel()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}

			bodyCap := 8 << 10
			if fb := EffectiveMaxFieldBytes(); fb > 0 && fb < bodyCap {
				bodyCap = fb
			}
			type view struct {
				db.OASTInteraction
				BodyTruncated bool `json:"body_truncated,omitempty"`
			}
			out := make([]view, 0, len(items))
			next := a.AfterID
			for _, item := range items {
				v := view{OASTInteraction: item}
				if len(v.Body) > bodyCap {
					v.Body = truncateUTF8Bytes(v.Body, bodyCap)
					v.BodyTruncated = true
				}
				out = append(out, v)
				if item.ID > next {
					next = item.ID
				}
			}
			res := map[string]any{
				"token":               a.Token,
				"interactions":        out,
				"count":               len(out),
				"next_after_id":       next,
				"live_push_supported": true,
			}
			if pushMatched {
				res["live_push_matched"] = true
			}
			return jsonResult(res)
		},
	})
}
