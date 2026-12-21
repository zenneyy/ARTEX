package server

import (
	"testing"
)

// agentRunSeconds 在读不到 DB / 读不到行时的兜底值必须是 DefaultAgentRunSeconds（0 = 不限时，受任务级截止时间约束），
// 正数上限由 MaxAgentRunSeconds（21600 = 6 小时）夹逼，显式 0（不限时）保留不变。
func TestAgentRunSecondsFallbackMatchesSeedDefault(t *testing.T) {
	s := &Server{}
	got := s.agentRunSeconds("worker")
	if got != DefaultAgentRunSeconds {
		t.Errorf("agentRunSeconds 兜底 = %d, want %d（必须与默认不限时一致）", got, DefaultAgentRunSeconds)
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
		{14400, 14400},
		{21600, 21600},
		{21601, MaxAgentRunSeconds},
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
