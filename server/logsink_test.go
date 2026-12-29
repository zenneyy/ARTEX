package server

import (
	"fmt"
	"os"
	"testing"
)

func TestLogSinkLevelOf(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{msg: "[kb] 内容包入库: 新增 0，已跳过 15，失败 0", want: "info"},
		{msg: "[kb] Content package seeding: new 0, failed 0", want: "info"},
		{msg: "[kb] seeding done: 0 errors, 0 failed", want: "info"},
		{msg: "[kb] 内容包入库: 新增 1，已跳过 14，失败 2", want: "error"},
		{msg: "[runner] exec error: exit status 1", want: "error"},
		{msg: "[vulnintel] nuclei 模板树更新失败: exit status 128", want: "error"},
		{msg: "[vulnintel] retry queued (重试)", want: "warn"},
	}
	for _, tc := range cases {
		if got := levelOf(tc.msg); got != tc.want {
			t.Errorf("levelOf(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestLogSinkCircularRingBuffer(t *testing.T) {
	sink := &logSinkT{cap: 4, ring: make([]LogLine, 4), subs: map[chan LogLine]struct{}{}, out: os.Stdout}
	for i := 1; i <= 7; i++ {
		sink.add(LogLine{Text: fmt.Sprintf("msg-%d", i), Level: "info"})
	}
	lines, cursor := sink.recent(0, 10)
	if cursor != 7 || len(lines) != 4 {
		t.Fatalf("cursor=%d len=%d, want 7 / 4", cursor, len(lines))
	}
	for idx, wantSeq := range []int64{4, 5, 6, 7} {
		if lines[idx].Seq != wantSeq || lines[idx].Text != fmt.Sprintf("msg-%d", wantSeq) {
			t.Fatalf("slot %d = %+v, want seq %d", idx, lines[idx], wantSeq)
		}
	}
	after5, _ := sink.recent(5, 10)
	if len(after5) != 2 || after5[0].Seq != 6 || after5[1].Seq != 7 {
		t.Fatalf("recent(since=5) = %+v, want seq 6,7", after5)
	}
}
