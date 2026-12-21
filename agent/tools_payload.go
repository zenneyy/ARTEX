package agent

// Payload Lab 工具：模板/编码/哈希/自检。生成物只落任务/平台目录，
// 不执行、不自动投递；是否用于目标由后续 WebShell/C2 等执行类工具决定。
// 自检闸门：包含平台标识/私钥等 high 级发现的生成物拒绝落盘。

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/payload"
)

type PayloadLabStore interface {
	PayloadBuild(ctx context.Context, taskID int64, in payload.BuildInput) (map[string]any, error)
	PayloadBuilds(ctx context.Context, taskID int64) ([]db.PayloadBuild, error)
}

var payloadLab PayloadLabStore

func SetPayloadLabStore(s PayloadLabStore) { payloadLab = s }

func payloadModeGuidance(mode string) string {
	switch mode {
	case db.ExploitationModeDryRun:
		return "dry_run mode active: local payload artifact generation only; network delivery and remote execution remain blocked."
	case db.ExploitationModeMaximumDestructive:
		return "maximum_destructive mode active: full authorized PoV delivery permitted within task_scope/RoE."
	default:
		return "non_destructive mode active: use payloads strictly for reversible, read-only impact verification."
	}
}

func (t *ToolSet) payloadList() actool.CoreTool {
	return readTool("payload_list",
		"列出 Payload Lab 的可用模板与最近构建历史（模板 id/语言/参数；历史含 sha256/路径/自检摘要）。",
		obj(map[string]any{"history_limit": intp("历史条数，默认 20")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if payloadLab == nil {
				return actool.Errorf("Payload Lab 未启用"), nil
			}
			var a struct {
				Limit int `json:"history_limit"`
			}
			_ = json.Unmarshal(in, &a)
			rows, err := payloadLab.PayloadBuilds(ctx, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			if len(rows) > limit {
				rows = rows[:limit]
			}
			mode := t.EffectiveExploitationMode()
			return jsonResult(map[string]any{
				"templates":         payload.Templates(),
				"builds":            rows,
				"exploitation_mode": mode,
				"mode_guidance":     payloadModeGuidance(mode),
			})
		})
}

func (t *ToolSet) payloadGenerate() actool.CoreTool {
	return writeTool("payload_generate",
		"按模板生成一个经编码/哈希/静态自检的载荷文件（不执行、不投递）。模板/参数先用 payload_list 查；自检不通过会拒绝落盘。",
		obj(map[string]any{
			"template": str("模板 id，如 php-eval / ps1-iex"),
			"params":   map[string]any{"type": "object", "description": "模板参数，如 {\"param\":\"c\"} 或 {\"url\":\"https://...\"}"},
			"encoders": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选单层编码：base64 / hex / xor:<key>"},
			"task_id":  idp("可选：绑定任务（默认当前任务）"),
		}, "template"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if payloadLab == nil {
				return actool.Errorf("Payload Lab 未启用"), nil
			}
			var a struct {
				Template string            `json:"template"`
				Params   map[string]string `json:"params"`
				Encoders []string          `json:"encoders"`
				TaskID   json.RawMessage   `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			taskID := t.taskID
			if id := pid(a.TaskID); id > 0 {
				taskID = id
			}
			out, err := payloadLab.PayloadBuild(ctx, taskID, payload.BuildInput{
				Template: a.Template, Params: a.Params, Encoders: a.Encoders,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mode := t.EffectiveExploitationMode()
			out["exploitation_mode"] = mode
			out["mode_guidance"] = payloadModeGuidance(mode)
			return jsonResult(out)
		})
}

func (t *ToolSet) payloadScan() actool.CoreTool {
	return readTool("payload_scan",
		"对一个载荷文件（任务目录内相对路径）或直接给出的源码做本地静态自检：平台标识/私钥/硬编码凭据/执行面。不是 AV 结论。",
		obj(map[string]any{
			"path":   str("任务目录内相对路径（与 source 二选一）"),
			"source": str("直接给源码文本（与 path 二选一）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path   string `json:"path"`
				Source string `json:"source"`
			}
			_ = json.Unmarshal(in, &a)
			src := a.Source
			if strings.TrimSpace(a.Path) != "" {
				p, err := t.codeAuditResolve(a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				raw, err := os.ReadFile(p)
				if err != nil {
					return actool.Errorf("读取文件失败: " + err.Error()), nil
				}
				if len(raw) > 2<<20 {
					return actool.Errorf("文件超过 2MB，拒绝静态扫描"), nil
				}
				src = string(raw)
			}
			if strings.TrimSpace(src) == "" {
				return actool.Errorf("path 与 source 至少给一个"), nil
			}
			return jsonResult(payload.Scan(src))
		})
}

func (t *ToolSet) PayloadLabTools() []actool.CoreTool {
	return []actool.CoreTool{t.payloadList(), t.payloadGenerate(), t.payloadScan()}
}
