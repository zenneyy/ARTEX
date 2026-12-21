package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 本文件实现「AI 环境修复」工具面（issue #104 第二条）：hostfix agent 通过它
// 读宿主环境体检结果、批量发起安装、读安装进度——用户在宿主环境页点一下
// 「AI 诊断修复」，模型自己决定装哪些、解释失败原因。
//
// 安装的真正执行面在 hostd 特权助手（白名单 Lookup / KindManual 拒 / 已装拒 /
// 装完复检，见 hostd/server.go start），server 侧只做转发；这里的三个工具都是
// 薄壳：Inventory 是只读体检，Install/Job 走 server 注入的回调。
//
// 范围收敛（代替审批门）：这三个工具默认只绑内置 hostfix agent（toolcatalog
// 的 seed），主对话/任务 agent 拿不到；hostfix 只能被宿主环境页的「AI 诊断修复」
// 显式触发。模型无法借道执行任意命令（没有 shell 类工具）。

// toolErrf 是工具错误的统一格式化（actool.Errorf 只收单参字符串）。
func toolErrf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// HostEnvCallbacks 是 server 注入的宿主环境操作回调——安装链路依赖 hostd
// Unix socket 与安装源设置，都在 server 侧，agent 包不直接依赖它们。
type HostEnvCallbacks struct {
	// Inventory 返回当前体检快照（hosttools.Inventory 的 JSON 形态）。
	Inventory func() (any, error)
	// Install 批量发起安装：ids 上限校验、白名单、顺序转发都在 server 侧。
	// 返回 {started:[{job_id,tool_id}], skipped:[{tool_id,reason}]}。
	Install func(ctx context.Context, ids []string) (any, error)
	// Job 按任务 id 读安装进度/终态（hostd /jobs/{id} 透传）。
	Job func(ctx context.Context, jobID string) (any, error)
}

// SetHostEnv 注入回调；nil 表示当前进程没有装配该能力（工具给可操作错误）。
func (t *ToolSet) SetHostEnv(cb *HostEnvCallbacks) { t.hostEnv = cb }

// HostEnvTools 返回宿主环境修复工具集（构造期不解引用回调，nil 安全——
// toolcatalog 的 seed 壳与 server 域注册表都靠这一点）。
func (t *ToolSet) HostEnvTools() []actool.CoreTool {
	return []actool.CoreTool{t.hostenvInventory(), t.hostenvInstall(), t.hostenvJob()}
}

func (t *ToolSet) hostenvReady() *HostEnvCallbacks {
	if t == nil || t.hostEnv == nil || t.hostEnv.Install == nil {
		return nil
	}
	return t.hostEnv
}

// hostenvInventory 只读：把体检快照交给模型。缺失项带「为什么需要/怎么装」，
// 模型据此决定装哪些、向用户解释什么。
func (t *ToolSet) hostenvInventory() actool.CoreTool {
	return readTool("hostenv_inventory",
		"读取宿主环境体检结果：全部安全工具的可用/缺失状态、安装方式（apt/github/pip/script/manual）与所属类别。"+
			"先调用它了解缺什么，再决定 hostenv_install 装哪些；manual 类无法自动安装，只能向用户给手工命令。",
		map[string]any{"type": "object", "properties": map[string]any{}},
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.hostEnv == nil || t.hostEnv.Inventory == nil {
				return actool.Errorf("hostenv_inventory 未启用：当前进程没有装配宿主环境体检回调"), nil
			}
			out, err := t.hostEnv.Inventory()
			if err != nil {
				return toolErrf("读取体检结果失败: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostenvInstall 批量发起安装（hostd 排队串行执行）。返回逐项 job_id 与跳过原因；
// 用 hostenv_job 读进度。手工类（manual）工具会被服务端拒——先读体检里的提示。
func (t *ToolSet) hostenvInstall() actool.CoreTool {
	return writeTool("hostenv_install",
		"批量发起宿主环境工具安装（如 [\"nmap\",\"sqlmap\"]）。服务端白名单校验，manual 类不可自动安装。"+
			"返回每项的 job_id（用 hostenv_job 查进度）或跳过原因（已安装/未知工具/助手不可用）。"+
			"一次最多 20 个；只装体检清单里缺失的、当前修复目标需要的，装完逐个确认再汇报。",
		map[string]any{
			"type":     "object",
			"required": []string{"tool_ids"},
			"properties": map[string]any{
				"tool_ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"minItems":    1,
					"maxItems":    20,
					"description": "要安装的工具 id 列表（来自 hostenv_inventory 的缺失项）",
				},
			},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			cb := t.hostenvReady()
			if cb == nil {
				return actool.Errorf("hostenv_install 未启用：当前进程没有装配宿主安装回调"), nil
			}
			var req struct {
				IDs []string `json:"tool_ids"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return toolErrf("参数不是合法 JSON 对象: %v", err), nil
			}
			if len(req.IDs) == 0 {
				return actool.Errorf("tool_ids 不能为空"), nil
			}
			if len(req.IDs) > 20 {
				return actool.Errorf("一次最多 20 个工具；请分批安装"), nil
			}
			out, err := cb.Install(ctx, req.IDs)
			if err != nil {
				return toolErrf("发起安装失败: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostenvJob 读单个安装任务的进度/终态（queued/running/done/failed/cancelled
// 与最近输出），模型据此向用户汇报或对失败项换路子。
func (t *ToolSet) hostenvJob() actool.CoreTool {
	return readTool("hostenv_job",
		"查询一个安装任务的进度与终态（job_id 来自 hostenv_install）。"+
			"终态 done=装成功（服务端已复检可用）；failed=装失败（读输出里的报错向用户解释）；cancelled=用户取消。",
		map[string]any{
			"type":     "object",
			"required": []string{"job_id"},
			"properties": map[string]any{
				"job_id": map[string]any{"type": "string", "description": "安装任务 id"},
			},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			cb := t.hostEnv
			if cb == nil || cb.Job == nil {
				return actool.Errorf("hostenv_job 未启用：当前进程没有装配宿主安装回调"), nil
			}
			var req struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return toolErrf("参数不是合法 JSON 对象: %v", err), nil
			}
			if strings.TrimSpace(req.JobID) == "" {
				return actool.Errorf("缺少 job_id"), nil
			}
			out, err := cb.Job(ctx, req.JobID)
			if err != nil {
				return toolErrf("查询安装任务失败: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostFixSystem 是 hostfix agent 的系统提示词。口径与 hosttools.Summary 的
// 「不要自行安装」不同——hostfix 的职责就是装；约束在「只装清单内的、逐项确认、
// 失败讲人话」。
func hostFixSystem(workDir string) string {
	return fmt.Sprintf(`你是破军的宿主环境修复助手（hostfix）。用户在「宿主环境」页点了「AI 诊断修复」，你的职责是把环境问题讲清楚并自动修复。

工作纪律：
1. 先 hostenv_inventory 看清缺失清单：优先补全深测工具链——(a) Web/API/浏览器侦察（httpx/ffuf/nuclei/dalfox/sqlmap/playwright）；(b) CRS 模糊测试与符号求解（clang/libFuzzer/jazzer/gdb/lldb/angr/z3）；(c) Cloud/K8s/Android 动态实验室（trivy/kubectl/adb/frida/jadx/apktool/emulator）与 PayloadsAllTheThings 语料支持；manual 类（无自动安装方式）不要尝试安装，汇总成手工命令给用户。
2. 只安装缺失清单里的工具，不要装清单外的任何东西；按合理分组批量安装，装完用 hostenv_job 逐个确认 done/failed 再汇报。
3. failed 项读输出里的报错：网络类（超时/被墙）提示用户配「装机代理」或安装源镜像；依赖类报错原样转述并给手工命令。不要对同一工具无脑重试。
4. 汇报用中文、按「已装好 / 装失败+原因 / 需要手工」三组列，给出验证命令（如 nmap --version）。
5. 你没有 shell、没有文件工具、不能联网；除了宿主环境三件工具什么都做不了——这之外的需求让用户去对话页找对应的 agent。

当前数据目录: %s`, workDir)
}
