package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/hosttools"
)

// AI 环境修复（issue #104 第二条）：宿主环境页「AI 诊断修复」一键触发 hostfix
// agent。会话是全局一条（task_id NULL + origin=hostenv），幂等复用；首条消息由
// 前端用返回的 first_message 发送（走既有 pgSendConversationMessage 链路，
// busy 锁与活动流全部复用）。
//
// 安装执行面在 hostd 特权助手；hostenv_* 工具只绑 hostfix（toolcatalog seed），
// 主对话/任务 agent 拿不到——范围收敛代替审批门。

const hostFixAgentKey = "hostfix"
const hostFixOrigin = "hostenv"

// hostFixFirstMessage 把体检缺失清单组装成首条用户消息：模型不需要再猜
// 「要修什么」，inventory 工具留给它核对与看安装方式细节。
func hostFixFirstMessage() string {
	var missing []map[string]any
	var manual []map[string]any
	for _, tool := range hosttools.Inventory() {
		if tool.Available || !tool.Installable {
			continue
		}
		entry := map[string]any{"id": tool.ID, "name": tool.Name, "kind": string(tool.Kind), "category": string(tool.Category)}
		if tool.Kind == hosttools.KindManual {
			manual = append(manual, entry)
		} else {
			missing = append(missing, entry)
		}
	}
	var b strings.Builder
	b.WriteString("请诊断并修复当前宿主环境。体检结果：缺失且可自动安装 ")
	b.WriteString(hosttoolsSummaryCount(missing))
	b.WriteString(" 项，缺手工安装 ")
	b.WriteString(hosttoolsSummaryCount(manual))
	b.WriteString(" 项。\n\n修复要求：\n1. 先 hostenv_inventory 核对缺失清单与安装方式；\n")
	b.WriteString("2. 按修复价值分批 hostenv_install（一批 ≤10），装完用 hostenv_job 逐个确认；\n")
	b.WriteString("3. manual 类不安装，把手工命令汇总给用户；失败项读 job 输出讲清原因（网络类提示配装机代理/镜像源）；\n")
	b.WriteString("4. 全部确认后按「已装好 / 装失败+原因 / 需手工」三组用中文汇报，附验证命令。\n")
	if len(missing) > 0 {
		b.WriteString("\n缺失（可自动安装）：")
		b.WriteString(joinToolIDs(missing))
		b.WriteString("\n")
	}
	if len(manual) > 0 {
		b.WriteString("缺失（仅手工）：")
		b.WriteString(joinToolIDs(manual))
		b.WriteString("\n")
	}
	return b.String()
}

func hosttoolsSummaryCount(list []map[string]any) string {
	return strconv.Itoa(len(list))
}

func joinToolIDs(list []map[string]any) string {
	ids := make([]string, 0, len(list))
	for _, m := range list {
		if id, ok := m["id"].(string); ok {
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ", ")
}

// hostFixEnsure 是 GET/POST /api/hostenv/fix 的实现：幂等复用全局 hostfix 会话。
// create=true（POST）时会话不存在则创建，并回传组装好的首条消息。
func (s *Server) hostFixEnsure(w http.ResponseWriter, r *http.Request, create bool) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库未就绪")
		return
	}
	c, err := s.m.pg.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if c == nil && create {
		if s.chatAgentRef() == nil {
			writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
			return
		}
		c, err = s.m.pg.CreateOriginConversation(hostFixAgentKey, "AI 环境修复", nil, hostFixOrigin)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	out := map[string]any{"conversation": c}
	if c != nil {
		s.chatMu.Lock()
		out["busy"] = s.chatBusy[s.convBusyKey(c.ID)]
		s.chatMu.Unlock()
	}
	if create {
		out["first_message"] = hostFixFirstMessage()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) hostFixGet(w http.ResponseWriter, r *http.Request)    { s.hostFixEnsure(w, r, false) }
func (s *Server) hostFixCreate(w http.ResponseWriter, r *http.Request) { s.hostFixEnsure(w, r, true) }

// hostEnvCallbacks 把宿主环境操作暴露给 agent 域工具（buildDomainReg 装配）。
// Inventory 直接读 hosttools（进程内体检）；Install/Job 走 hostd 转发，
// 白名单/KindManual/已装拒全部由 hostd 侧兜底。
func (s *Server) hostEnvCallbacks() *agent.HostEnvCallbacks {
	return &agent.HostEnvCallbacks{
		Inventory: func() (any, error) { return hosttools.Inventory(), nil },
		Install:   s.hostFixInstall,
		Job: func(ctx context.Context, jobID string) (any, error) {
			body, code, err := s.hostdCall(ctx, http.MethodGet, "/jobs/"+strings.TrimSpace(jobID), nil)
			if err != nil {
				return nil, err
			}
			if code/100 != 2 {
				return nil, parseHostdError(body, code)
			}
			var out map[string]any
			if err := json.Unmarshal(body, &out); err != nil {
				return map[string]any{"raw": string(body)}, nil
			}
			return out, nil
		},
	}
}

// hostFixInstall 批量转发安装（与 hostenvInstallBatch 同一条链：白名单 Lookup →
// 顺序转发 → 逐项 started/skipped），供 hostenv_install 工具调用。
func (s *Server) hostFixInstall(ctx context.Context, ids []string) (any, error) {
	if len(ids) == 0 {
		return nil, errHostFixEmpty{}
	}
	proxy := s.installProxy()
	sources, err := s.hostInstallSources()
	if err != nil {
		return nil, err
	}
	type jobOK struct {
		JobID  string `json:"job_id"`
		ToolID string `json:"tool_id"`
	}
	type skip struct {
		ToolID string `json:"tool_id"`
		Reason string `json:"reason"`
	}
	started := []jobOK{}
	skipped := []skip{}
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		tool, ok := hosttools.Lookup(id)
		if !ok {
			skipped = append(skipped, skip{ToolID: id, Reason: "未知工具"})
			continue
		}
		body, code, err := s.forwardHostInstall(ctx, tool, proxy, sources)
		if err != nil {
			// 助手整体不可用：直接返回，模型会向用户解释助手离线。
			return nil, err
		}
		if code/100 != 2 {
			skipped = append(skipped, skip{ToolID: id, Reason: strings.TrimSpace(string(body))})
			continue
		}
		var j struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(body, &j) != nil || j.ID == "" {
			skipped = append(skipped, skip{ToolID: id, Reason: "助手响应缺少任务 id"})
			continue
		}
		started = append(started, jobOK{JobID: j.ID, ToolID: id})
	}
	return map[string]any{"started": started, "skipped": skipped}, nil
}

func parseHostdError(body []byte, code int) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return errHostFixJob{msg: e.Error}
	}
	return errHostFixJob{msg: "HTTP " + strconv.Itoa(code)}
}

type errHostFixEmpty struct{}

func (errHostFixEmpty) Error() string { return "工具 id 列表为空" }

type errHostFixJob struct{ msg string }

func (e errHostFixJob) Error() string { return e.msg }
