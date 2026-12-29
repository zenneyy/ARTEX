package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestU6_PentestTasklessScratchFindingStoreAndPrompts(t *testing.T) {
	dir := t.TempDir()
	ts := NewToolSet(nil, "pentest")
	ts.SetRunDir(dir)

	ev := strings.Repeat("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{\"admin\":true,\"user\":\"root\"}\r\n", 4)
	inBytes, _ := json.Marshal(map[string]any{
		"vulnclass": "AUTH_BYPASS",
		"name":      "Solo Pentest Admin Access",
		"severity":  "high",
		"summary":   "Verified unauthorized admin profile read during solo pentest",
		"evidence":  ev,
	})
	repRes, err := ts.addFinding().Call(context.Background(), inBytes, nil)
	if err != nil {
		t.Fatalf("report_finding failed in taskless solo mode: %v", err)
	}
	if !strings.Contains(repRes.Flatten(), "solo-1") {
		t.Fatalf("expected solo-1 recorded, got %s", repRes.Flatten())
	}

	listRes, err := ts.listFindings().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("list_findings failed in taskless solo mode: %v", err)
	}
	if !strings.Contains(listRes.Flatten(), "Solo Pentest Admin Access") {
		t.Fatalf("expected solo finding in list_findings, got %s", listRes.Flatten())
	}
	if _, serr := os.Stat(filepath.Join(dir, "solo_findings.jsonl")); serr != nil {
		t.Fatalf("expected solo_findings.jsonl persisted in runDir: %v", serr)
	}

	// Invalid severity must be rejected rather than silently downgraded.
	badBytes, _ := json.Marshal(map[string]any{
		"vulnclass": "AUTH_BYPASS",
		"name":      "Bad Severity",
		"severity":  "bogus_sev",
		"summary":   "invalid severity test",
		"evidence":  ev,
	})
	if badRes, err := ts.addFinding().Call(context.Background(), badBytes, nil); err != nil || !badRes.IsError {
		t.Fatalf("expected invalid severity error, got err=%v IsError=%v out=%s", err, badRes.IsError, badRes.Flatten())
	}

	if err := ts.CleanupSoloScratchFindings(); err != nil {
		t.Fatalf("CleanupSoloScratchFindings err: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "solo_findings.jsonl")); !os.IsNotExist(serr) {
		t.Fatalf("expected solo_findings.jsonl removed after cleanup, stat err=%v", serr)
	}

	// Verify hostfix and planreview are seeded in BuiltinPromptSeeds.
	seeds := BuiltinPromptSeeds()
	if strings.TrimSpace(seeds["hostfix"]) == "" {
		t.Fatalf("expected hostfix prompt in BuiltinPromptSeeds")
	}
	if strings.TrimSpace(seeds["planreview"]) == "" {
		t.Fatalf("expected planreview prompt in BuiltinPromptSeeds")
	}
}

func TestU6_ResolveSpecialist_BilingualAndBolaRouting(t *testing.T) {
	cases := []struct {
		payload string
		want    SpecialistRole
	}{
		{`{"summary":"测试 BOLA 越权接口权限矩阵"}`, RoleRecon},
		{`{"summary":"执行全程序源码审计与污点追踪"}`, RoleStaticResearch},
		{`{"summary":"启动模糊测试并变异语料提升覆盖率"}`, RoleFuzzer},
		{`{"summary":"分析进程崩溃寄存器与堆栈根因分析"}`, RoleDebuggerTriage},
		{`{"hypothesis":"构造多跳利用链实现提权与横向移动"}`, RoleExploitArchitect},
	}
	for _, tc := range cases {
		got := ResolveSpecialist(&db.Node{Payload: json.RawMessage(tc.payload)})
		if got != tc.want {
			t.Errorf("payload=%s: got %q, want %q", tc.payload, got, tc.want)
		}
	}
}
