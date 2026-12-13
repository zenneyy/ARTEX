package agent

import (
	"context"
	"sync/atomic"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/port_oast"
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
	return getOAST().TokenTool(oastTaskID)
}

// oastPoll 读取 token 已收到的回调（只读）。
func (t *ToolSet) oastPoll() actool.CoreTool {
	return getOAST().PollTool(oastTaskID)
}
