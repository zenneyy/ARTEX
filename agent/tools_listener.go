package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/listener"
	actool "github.com/Autumn-27/norma/tool"
)

// 回连接收器工具（红队杀伤链的 C2 前置）：接住反弹 shell / OOB 回连并留证。
// 设计边界见 listener 包注释——本工具集只管「接住 + 看到会话」，交互式 shell
// 由 agent 用 Bash 里的 nc/socat 自行完成。
//
// 审批语义：启停走拦截规则「[内置] 启停回连接收器」（ask，人工确认——开放
// 本机端口是平台能力边界变更）；查询会话是只读操作不走拦截。

var (
	listenerMgrMu sync.RWMutex
	listenerMgr   *listener.Manager

	// connectBackFn 由 server 注入：把监听端口解析成目标应连的地址
	// （direct=本机网卡；ssh/manual=公网中转）。nil=未注入（按配置/接口回退）。
	connectBackFn func(port int) ConnectBack
)

// ConnectBack 是给 agent 的回连参数（payload 的 LHOST/LPORT）。
type ConnectBack struct {
	Mode  string `json:"mode"`
	LHOST string `json:"lhost"`
	LPORT int    `json:"lport"`
	Via   string `json:"via,omitempty"`
}

// SetConnectBackResolver wires the C2 egress resolver.
func SetConnectBackResolver(fn func(port int) ConnectBack) {
	listenerMgrMu.Lock()
	connectBackFn = fn
	listenerMgrMu.Unlock()
}

// resolveConnectBack 解析回连地址；无注入时依次读取配置 BindHost、vulnintel EgressHint、非回环网卡，最后回落 127.0.0.1。
func resolveConnectBack(port int) ConnectBack {
	listenerMgrMu.RLock()
	fn := connectBackFn
	listenerMgrMu.RUnlock()
	if fn != nil {
		return fn(port)
	}
	if cfgHost := strings.TrimSpace(config.Snapshot().Config.Listener.BindHost); cfgHost != "" &&
		cfgHost != "0.0.0.0" && cfgHost != "::" && cfgHost != "127.0.0.1" && cfgHost != "::1" {
		return ConnectBack{Mode: "direct", LHOST: cfgHost, LPORT: port, Via: "listener.bind_host"}
	}
	if vulnintelStore != nil {
		if hint := strings.TrimSpace(vulnintelStore.EgressHint(context.Background())); hint != "" {
			return ConnectBack{Mode: "configured", LHOST: hint, LPORT: port, Via: "vulnintel.egress_hint"}
		}
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if addrs, aerr := iface.Addrs(); aerr == nil {
				for _, addr := range addrs {
					var ip net.IP
					switch v := addr.(type) {
					case *net.IPNet:
						ip = v.IP
					case *net.IPAddr:
						ip = v.IP
					}
					if ip != nil && !ip.IsLoopback() && ip.To4() != nil {
						return ConnectBack{Mode: "direct", LHOST: ip.String(), LPORT: port, Via: "iface:" + iface.Name}
					}
				}
			}
		}
	}
	return ConnectBack{
		Mode:  "direct",
		LHOST: "127.0.0.1",
		LPORT: port,
		Via:   "未配置 C2 出口且无可用非回环网卡，回退 127.0.0.1（同机测试才可达）",
	}
}

// SetListenerManager wires the process-wide callback-listener manager.
func SetListenerManager(m *listener.Manager) {
	listenerMgrMu.Lock()
	listenerMgr = m
	listenerMgrMu.Unlock()
}

func getListenerManager() *listener.Manager {
	listenerMgrMu.RLock()
	m := listenerMgr
	listenerMgrMu.RUnlock()
	return m
}

func listenerUnavailable() (*listener.Manager, actool.Result, bool) {
	mgr := getListenerManager()
	if mgr == nil {
		return nil, actool.Errorf("回连接收器未启用（服务端未初始化）"), true
	}
	return mgr, actool.Result{}, false
}

func validateListenerNameParam(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("名称须为 1-64 字符")
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !ok {
			return fmt.Errorf("名称只允许字母数字与 -_.")
		}
	}
	return nil
}

func checkListenerTaskOwnership(mgr *listener.Manager, taskID int64, name string) error {
	if mgr == nil || taskID <= 0 {
		return nil
	}
	for _, l := range mgr.List() {
		if l != nil && l.Name == name && l.TaskID > 0 && l.TaskID != taskID {
			return fmt.Errorf("监听器 %q 属于其他任务，禁止跨任务操作", name)
		}
	}
	return nil
}

// listenerStart 起一个监听器（ask 门在拦截规则层）。
func (t *ToolSet) listenerStart() actool.CoreTool {
	return writeTool(
		"listener_start",
		"启动一个【TCP 回连接收器】：在本机开放端口接住反弹 shell / OOB 回连，记录每个会话的来源、时间与捕获内容（前 64KB）。适合：拿到 RCE 后先起监听再触发回连、OOB 盲注验证、多会话归集。端口限 1024-65535（或配置范围）。交互式 shell 请配合 Bash 里的 nc/socat 使用（本工具只负责接住与留证）。",
		obj(map[string]any{
			"name":         str("监听器名称（字母数字-_.，全局唯一），如 task1-shell"),
			"port":         intp("监听端口（默认 1024-65535），如 4444"),
			"bind_host":    str("可选：绑定地址（默认使用服务端配置；须为有效 IP 或 localhost）"),
			"tls":          boolp("可选：是否启用自签名 TLS 监听"),
			"output_limit": intp("可选：单会话捕获预览字节上限"),
		}, "name", "port"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			mgr, r, un := listenerUnavailable()
			if un {
				return r, nil
			}
			if r, blocked := t.enforceC2ProgramGate("listener_start", true); blocked {
				return r, nil
			}
			var a struct {
				Name        string `json:"name"`
				Port        int    `json:"port"`
				BindHost    string `json:"bind_host"`
				TLS         bool   `json:"tls"`
				OutputLimit int    `json:"output_limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			name := strings.TrimSpace(a.Name)
			if err := validateListenerNameParam(name); err != nil {
				return toolErrorf("监听器名称非法: %v", err), nil
			}
			bindHost := strings.TrimSpace(a.BindHost)
			if bindHost != "" && bindHost != "localhost" && net.ParseIP(bindHost) == nil {
				return actool.Errorf("bind_host 必须是有效 IP 地址或 localhost"), nil
			}
			rtCfg := config.Snapshot().Config.Listener
			minP, maxP := rtCfg.MinPort, rtCfg.MaxPort
			if minP <= 0 {
				minP = listener.MinPort
			}
			if maxP <= 0 || maxP > listener.MaxPort {
				maxP = listener.MaxPort
			}
			if a.Port < minP || a.Port > maxP {
				return toolErrorf("端口须在 %d-%d 之间", minP, maxP), nil
			}
			if a.OutputLimit < 0 {
				return actool.Errorf("output_limit 不能为负"), nil
			}
			if a.OutputLimit > 1<<20 {
				a.OutputLimit = 1 << 20
			}
			l, err := mgr.StartWithOptions(listener.StartOptions{
				Name:        name,
				BindHost:    bindHost,
				Port:        a.Port,
				TaskID:      t.taskID,
				OutputLimit: a.OutputLimit,
				TLS:         a.TLS,
			})
			if err != nil {
				return actool.Errorf("启动失败: " + err.Error()), nil
			}
			cb := resolveConnectBack(l.Port)
			return jsonResult(map[string]any{
				"name":         l.Name,
				"port":         l.Port,
				"tls":          l.TLS,
				"task_id":      l.TaskID,
				"started_at":   l.StartedAt,
				"connect_back": cb,
				"note": "监听已启动。触发目标回连时 LHOST=" + cb.LHOST +
					"、LPORT=" + fmt.Sprint(cb.LPORT) +
					"（以此为准，勿用本机地址）；回连后用 listener_sessions 查看会话；交互式操作用 Bash 的 nc/socat 连本机端口。",
			})
		},
	)
}

// listenerStop 停监听器并带走最终会话快照。
func (t *ToolSet) listenerStop() actool.CoreTool {
	return writeTool(
		"listener_stop",
		"停止一个回连接收器，返回其全部会话记录（来源/时间/捕获内容）——收尾归档或换端口时用。",
		obj(map[string]any{
			"name": str("要停止的监听器名称"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			mgr, r, un := listenerUnavailable()
			if un {
				return r, nil
			}
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			name := strings.TrimSpace(a.Name)
			if err := validateListenerNameParam(name); err != nil {
				return toolErrorf("监听器名称非法: %v", err), nil
			}
			if err := checkListenerTaskOwnership(mgr, t.taskID, name); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sessions, err := mgr.Stop(name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"stopped":  name,
				"sessions": sessions,
			})
		},
	)
}

// listenerSessions 查看监听器捕获的会话（只读）。
func (t *ToolSet) listenerSessions() actool.CoreTool {
	return readTool(
		"listener_sessions",
		"查看回连接收器捕获的会话列表：每个回连的来源 IP:端口、连接时间、字节量与捕获内容预览。拿到会话后可继续用 Bash 深入（如 socat/nc 接管），并把关键内容作为证据上报。",
		obj(map[string]any{
			"name": str("监听器名称"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			mgr, r, un := listenerUnavailable()
			if un {
				return r, nil
			}
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			name := strings.TrimSpace(a.Name)
			if err := validateListenerNameParam(name); err != nil {
				return toolErrorf("监听器名称非法: %v", err), nil
			}
			if err := checkListenerTaskOwnership(mgr, t.taskID, name); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sessions, ok := mgr.Get(name)
			if !ok {
				return actool.Errorf(fmt.Sprintf("监听器 %q 不存在（用 listener_start 先启动）", name)), nil
			}
			for _, sess := range sessions {
				if sess.ID == "" {
					continue
				}
				hasPayload := sess.BytesIn > 0 || strings.TrimSpace(sess.Preview) != ""
				pClass := ClassCodeExecution
				conf := "verified"
				capType := "SHELL"
				capKey := "CALLBACK_SESSION"
				notify := true
				if !hasPayload {
					pClass = ClassSSRFPivot
					conf = "observed"
					capType = "OOB_CALLBACK"
					capKey = "TCP_CONNECT"
					notify = false
				}
				t.persistPrimitive(0, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Listener Callback [%s] %s (%s)", name, sess.Remote, sess.ID),
					Confidence: conf,
					SourceNode: t.ownerNode,
					Yields: []Capability{{
						Type:  capType,
						Key:   capKey,
						Value: sess.Remote,
					}},
					Context: map[string]any{
						"listener":   name,
						"session_id": sess.ID,
						"remote":     sess.Remote,
						"bytes_in":   sess.BytesIn,
						"open":       sess.Open,
						"tls":        sess.TLS,
					},
				}, notify)
			}
			return jsonResult(map[string]any{
				"name":     name,
				"sessions": sessions,
				"note":     "preview 是每个会话捕获的前 64KB；交互式接管用 Bash nc/socat 连本机端口",
			})
		},
	)
}
