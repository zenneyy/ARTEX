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

func TestWiring_PatchSourceNormalizationAndExtensionDrafts(t *testing.T) {
	cases := map[string]string{
		"wordpress":         "wp_plugin",
		"packagist":         "composer",
		"crates":            "cargo",
		"git_repo":          "git",
		"api_schema":        "openapi",
		"cloud_iac":         "iac_helm",
		"k8s":               "k8s_cluster",
		"android_apk":       "apk",
		"browser_extension": "browser_extension",
	}
	for eco, want := range cases {
		if got := normalizePatchWatchSourceType(eco, ""); got != want {
			t.Errorf("normalizePatchWatchSourceType(%q) = %q, want %q", eco, got, want)
		}
	}

	tools := recommendedToolsForDomain("browser_extension", "extension_manifest_widening", "auth")
	joined := strings.Join(tools, ",")
	if !strings.Contains(joined, "ext_acquire_and_audit") || !strings.Contains(joined, "ext_dynamic_probe") {
		t.Fatalf("unexpected browser_extension recommended tools: %v", tools)
	}

	drafts := buildDraftsFromFindingWithIntel(db.PatchSemanticFinding{
		FindingKind:       "extension_manifest_widening",
		DomainKind:        "browser_extension",
		SymbolName:        "externally_connectable",
		RouteOrEntrypoint: "manifest.externally_connectable",
		SinkClass:         "EXT_IPC",
	}, "", nil)
	if len(drafts) == 0 || drafts[0].StandaloneCmd == "" {
		t.Fatalf("expected extension_manifest_widening draft with StandaloneCmd, got %+v", drafts)
	}
}

func TestWiring_CompactionBlockSplittingAndSkillDirResolution(t *testing.T) {
	members := make([]int64, 26)
	for i := range members {
		members[i] = int64(i + 1)
	}
	chunks := splitBlockByMaxMembers(block{Members: members, Anchors: []int64{99}}, 9, 2)
	total := 0
	for _, c := range chunks {
		if len(c.Members) < 2 || len(c.Members) > 9 {
			t.Fatalf("chunk size out of [2..9] bounds: %d (%v)", len(c.Members), c.Members)
		}
		total += len(c.Members)
	}
	if total != 26 {
		t.Fatalf("expected total 26 members across chunks, got %d", total)
	}

	tmpSkillRoot := t.TempDir()
	customScript := filepath.Join(tmpSkillRoot, "patch-watch", "scripts", "semantic_diff_engine.py")
	if err := os.MkdirAll(filepath.Dir(customScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customScript, []byte("# test"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILL_DIR", tmpSkillRoot)
	got := resolveSkillScript("skills", "patch-watch", "scripts", "semantic_diff_engine.py")
	if got != customScript {
		t.Fatalf("resolveSkillScript did not prioritize ARTEX_SKILL_DIR: got %q, want %q", got, customScript)
	}
}

func TestWiring_ToolSetCRSSingletonAndExtensionStoreSpoofBlocked(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(889911)
	rt := ts.CRSRuntime()
	if rt == nil {
		t.Fatal("expected non-nil CRSRuntime")
	}
	if ts.APIFuzzMgr() != rt.APIFuzzMgr {
		t.Fatalf("APIFuzzMgr singleton mismatch between ToolSet and attached CRSRuntime")
	}

	ts.SetProgramProfile(&db.ProgramProfile{Scope: []string{"example.com"}})
	tool := ts.extAcquireAndAudit()
	raw, _ := json.Marshal(map[string]any{
		"source_url": "https://evil.com/?q=chromewebstore.google.com/detail/abcdef",
	})
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("unexpected Call error: %v", err)
	}
	flat := res.Flatten()
	if !strings.Contains(flat, "范围安全拦截") && !strings.Contains(flat, "rejected by scope policy") && !strings.Contains(flat, "not in allowed scope") {
		t.Fatalf("expected spoofed store query param URL to be rejected by scope policy, got: %s", flat)
	}
}
