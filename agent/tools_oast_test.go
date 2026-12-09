package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// oast_token / oast_poll 必须注册到 worker/planner/mainagent 三张清单——
// worker 注入 payload 后轮询回连证据、planner 判目标时看带外命中、
// 人在环路上也要能铸造 token 验证盲打（AGENTS.md「工具实现了必须注册」）。
func TestOASTToolsRegisteredInAllToolSets(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(list []actool.CoreTool) bool {
		token, poll := false, false
		for _, c := range list {
			switch c.Name() {
			case "oast_token":
				token = true
			case "oast_poll":
				poll = true
			}
		}
		return token && poll
	}
	if !has(ts.WorkerTools()) {
		t.Error("worker 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.PlannerTools()) {
		t.Error("planner 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.MainAgentTools()) {
		t.Error("mainagent 工具集里没有 oast_token/oast_poll")
	}
}

// 工具目录种子必须包含 oast 两个工具（seed 由三张清单展开，这里是回归锁）。
func TestOASTToolsSeededInCatalog(t *testing.T) {
	byKey := map[string]bool{}
	for _, s := range BuiltinToolSeeds() {
		byKey[s.Key] = true
	}
	if !byKey["oast_token"] || !byKey["oast_poll"] {
		t.Fatal("oast_token/oast_poll 未进入 BuiltinToolSeeds——工具目录将无法绑定到 agent")
	}
}
