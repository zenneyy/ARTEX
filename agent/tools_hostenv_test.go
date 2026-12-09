package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestHostEnvSeedBindingOnlyHostfix（issue #104）：宿主环境三件默认只绑 hostfix。
// 主对话/任务 agent 的 seed 里没有它们——范围收敛代替审批门的落点。
func TestHostEnvSeedBindingOnlyHostfix(t *testing.T) {
	var inv, inst, job *ToolSeed
	for _, s := range BuiltinToolSeeds() {
		switch s.Key {
		case "hostenv_inventory":
			inv = &s
		case "hostenv_install":
			inst = &s
		case "hostenv_job":
			job = &s
		}
	}
	if inv == nil || inst == nil || job == nil {
		t.Fatalf("hostenv tools missing from seeds: inv=%v inst=%v job=%v", inv != nil, inst != nil, job != nil)
	}
	for name, s := range map[string]*ToolSeed{"inventory": inv, "install": inst, "job": job} {
		if len(s.Agents) != 1 || s.Agents[0] != "hostfix" {
			t.Fatalf("%s bound to %v, want [hostfix] only", name, s.Agents)
		}
	}
}

// TestHostEnvToolsGuardWithoutCallbacks：无回调时（seed 壳 / 任务级 ToolSet）
// 调用必须给可操作错误，而不是 panic 或假成功。
func TestHostEnvToolsGuardWithoutCallbacks(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.HostEnvTools() {
		res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tool.Name(), err)
		}
		out := res.Flatten()
		if !strings.Contains(out, "未启用") {
			t.Fatalf("%s without callbacks must say 未启用, got: %s", tool.Name(), out)
		}
	}
}

// TestHostEnvToolsWithCallbacks：回调注入后三件工具走通（stub 不碰 hostd）。
func TestHostEnvToolsWithCallbacks(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetHostEnv(&HostEnvCallbacks{
		Inventory: func() (any, error) {
			return map[string]any{"tools": []map[string]any{{"id": "nmap", "available": false}}, "missing_count": 1}, nil
		},
		Install: func(ctx context.Context, ids []string) (any, error) {
			if len(ids) != 2 || ids[0] != "nmap" {
				t.Fatalf("install ids=%v", ids)
			}
			return map[string]any{"started": []map[string]any{{"job_id": "j1", "tool_id": ids[0]}}}, nil
		},
		Job: func(ctx context.Context, jobID string) (any, error) {
			if jobID != "j1" {
				t.Fatalf("job id=%s", jobID)
			}
			return map[string]any{"id": "j1", "state": "done"}, nil
		},
	})
	tools := map[string]func(json.RawMessage) json.RawMessage{}
	for _, tool := range ts.HostEnvTools() {
		name := tool.Name()
		tools[name] = func(in json.RawMessage) json.RawMessage { return in }
		_ = name
	}
	call := func(name string, in string) string {
		for _, tool := range ts.HostEnvTools() {
			if tool.Name() != name {
				continue
			}
			res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return res.Flatten()
		}
		t.Fatalf("tool %s not found", name)
		return ""
	}
	if out := call("hostenv_inventory", `{}`); !strings.Contains(out, `"nmap"`) {
		t.Fatalf("inventory output: %s", out)
	}
	if out := call("hostenv_install", `{"tool_ids":["nmap","sqlmap"]}`); !strings.Contains(out, `"job_id":"j1"`) {
		t.Fatalf("install output: %s", out)
	}
	if out := call("hostenv_job", `{"job_id":"j1"}`); !strings.Contains(out, `"state":"done"`) {
		t.Fatalf("job output: %s", out)
	}
}

// TestHostEnvInstallCaps：超上限拒绝——模型乱来的第一道闸（在回调之前生效）。
func TestHostEnvInstallCaps(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetHostEnv(&HostEnvCallbacks{
		Install: func(ctx context.Context, ids []string) (any, error) {
			t.Fatal("超上限的安装不应到达回调")
			return nil, nil
		},
	})
	ids := make([]string, 21)
	for i := range ids {
		ids[i] = "t"
	}
	in, _ := json.Marshal(map[string]any{"tool_ids": ids})
	for _, tool := range ts.HostEnvTools() {
		if tool.Name() != "hostenv_install" {
			continue
		}
		res, err := tool.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Flatten(), "最多 20") {
			t.Fatalf("cap message missing: %s", res.Flatten())
		}
	}
}
