package server

import (
	"testing"
)

// agentRunSeconds 在读不到 DB / 读不到行时的兜底值必须是 DefaultAgentRunSeconds（3600 = 1 小时种子默认），
// 正数上限由 MaxAgentRunSeconds（7200 = 2 小时）夹逼，显式 0（不限时）保留不变。
func TestAgentRunSecondsFallbackMatchesSeedDefault(t *testing.T) {
	s := &Server{}
	got := s.agentRunSeconds("worker")
	if got != DefaultAgentRunSeconds {
		t.Errorf("agentRunSeconds 兜底 = %d, want %d（必须与 1 小时种子默认一致）", got, DefaultAgentRunSeconds)
	}
	if got == 0 {
		t.Error("兜底值不能是 0（不限时）")
	}
}

func TestClampAgentRunSeconds(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{-10, 0},
		{0, 0},
		{1800, 1800},
		{3600, 3600},
		{7200, 7200},
		{7201, MaxAgentRunSeconds},
		{86400, MaxAgentRunSeconds},
	}
	for _, tc := range cases {
		if got := clampAgentRunSeconds(tc.in); got != tc.want {
			t.Errorf("clampAgentRunSeconds(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestMergeAllRunsPreservesDistinctTaskIDs(t *testing.T) {
	merged := mergeAllRuns([]triggeredRun{
		{agentKey: "reporter", taskID: 11, message: "finding A"},
		{agentKey: "reporter", taskID: 22, message: "finding B"},
		{agentKey: "reporter", taskID: 11, message: "finding C"},
	})
	if len(merged.taskIDs) != 2 || merged.taskIDs[0] != 11 || merged.taskIDs[1] != 22 {
		t.Fatalf("expected distinct taskIDs [11 22], got %v", merged.taskIDs)
	}
}
