package server

import "testing"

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
