package server

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/norma/llm"
)

type stubRepairProvider struct {
	lastReq llm.CompletionRequest
	reply   string
}

func (p *stubRepairProvider) Name() string { return "stub-repair" }

func (p *stubRepairProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.lastReq = req
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: p.reply}},
	}, "end_turn", llm.Usage{}, nil
}

func (p *stubRepairProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestPlan2B_BuildLLMRepairHook_MultiLangCPGAndSingleFileCompat(t *testing.T) {
	prov := &stubRepairProvider{
		reply: "```diff\n--- a/app.c\n+++ b/app.c\n@@ -1 +1 @@\n-bad();\n+good();\n```",
	}
	s := &Server{
		llmProv: prov,
		llmOn:   true,
	}
	hook := s.buildLLMRepairHook()

	// 1. Single-file backward compatibility
	diff1, err := hook(context.Background(), remediation.LLMRepairRequest{
		SourceFile:   "/tmp/app.c",
		VulnClass:    "heap-buffer-overflow",
		FaultLine:    1,
		OriginalCode: "bad();\n",
		Diagnostics:  "BUILD_FAILURE",
		Attempt:      1,
	})
	if err != nil {
		t.Fatalf("single-file hook failed: %v", err)
	}
	if !strings.Contains(diff1, "--- a/app.c") || strings.Contains(diff1, "```") {
		t.Fatalf("unexpected cleaned diff1: %q", diff1)
	}
	prompt1 := prov.lastReq.Messages[0].Text()
	if !strings.Contains(prompt1, "Language: c") || !strings.Contains(prompt1, "```c\n") {
		t.Fatalf("expected C language fence in prompt1, got:\n%s", prompt1)
	}

	// 2. Multi-language / multi-file CPG-context diff
	prov.reply = "Here is the fix:\n--- a/api/handler.py\n+++ b/api/handler.py\n@@ -1 +1 @@\n-run(x)\n+run(sanitize(x))\n--- a/api/util.py\n+++ b/api/util.py\n@@ -1 +1 @@\n+def sanitize(v): return str(v)\n"
	diff2, err := hook(context.Background(), remediation.LLMRepairRequest{
		SourceFile:   "/proj/api/handler.py",
		ProjectDir:   "/proj",
		VulnClass:    "CMDI",
		FaultLine:    1,
		OriginalCode: "run(x)\n",
		Diagnostics:  "POV_STILL_EXPLOITABLE",
		CPGContext:   "caller handler.py:1 -> callee util.py:2",
		RelatedFiles: map[string]string{"api/util.py": "def helper(): pass\n"},
		Attempt:      2,
	})
	if err != nil {
		t.Fatalf("multi-file hook failed: %v", err)
	}
	if !strings.Contains(diff2, "--- a/api/handler.py") || !strings.Contains(diff2, "--- a/api/util.py") {
		t.Fatalf("expected multi-file diff preserved cleanly, got:\n%s", diff2)
	}
	prompt2 := prov.lastReq.Messages[0].Text()
	if !strings.Contains(prompt2, "Language: python") ||
		!strings.Contains(prompt2, "```python\n") ||
		!strings.Contains(prompt2, "CPG / Root-Cause Context:") ||
		!strings.Contains(prompt2, "caller handler.py:1 -> callee util.py:2") ||
		!strings.Contains(prompt2, "File: api/util.py") ||
		!strings.Contains(prompt2, "multi-file unified diffs are supported") {
		t.Fatalf("expected multi-language CPG & related-files context in prompt2, got:\n%s", prompt2)
	}
}
