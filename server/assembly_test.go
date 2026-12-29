package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	agent.SetToolResolve(nil)
	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() {
		agent.ToolAugment = nil
		agent.SetToolResolve(nil)
	})

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	InvalidateAssemblySnapshot()
	t.Cleanup(func() {
		_ = pg.SetAgentSkillVisibility(ag.ID, orig)
		InvalidateAssemblySnapshot()
	})

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	InvalidateAssemblySnapshot()
	t.Cleanup(func() {
		_ = pg.ToggleSkillVisibility(ag.ID, skillName, false)
		InvalidateAssemblySnapshot()
	})

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

func TestParseSkillMarkdownYAMLMultilineAndTags(t *testing.T) {
	raw := `---
name: multiline-skill
description: >
  First line of folded description
  and second line joined cleanly.
when-to-use: |
  Use when auditing auth flows.
mcps:
  - playwright
tags:
  cwe: [cwe-89, "CWE-79"]
  attack: [t1190]
  class: [SQLi, XSS]
---
Body instructions here.`

	sk, tags := parseSkillMarkdownYAML(raw, "fallback-dir", "/tmp/skills/multiline-skill")
	if sk.Name != "multiline-skill" {
		t.Fatalf("name=%q", sk.Name)
	}
	wantDesc := "First line of folded description and second line joined cleanly."
	if sk.Description != wantDesc {
		t.Fatalf("description=%q want=%q", sk.Description, wantDesc)
	}
	if sk.WhenToUse != "Use when auditing auth flows." {
		t.Fatalf("when_to_use=%q", sk.WhenToUse)
	}
	if len(sk.MCPs) != 1 || sk.MCPs[0] != "playwright" {
		t.Fatalf("mcps=%v", sk.MCPs)
	}
	if len(tags.CWE) != 2 || tags.CWE[0] != "CWE-89" || tags.CWE[1] != "CWE-79" {
		t.Fatalf("cwe tags=%v", tags.CWE)
	}
	if len(tags.Attack) != 1 || tags.Attack[0] != "T1190" {
		t.Fatalf("attack tags=%v", tags.Attack)
	}
	if len(tags.Class) != 2 || tags.Class[0] != "sqli" || tags.Class[1] != "xss" {
		t.Fatalf("class tags=%v", tags.Class)
	}
}

func TestLoadSkillsSnapshotFiltersIgnoredAndInvalidates(t *testing.T) {
	skillDir := t.TempDir()
	for _, ignored := range []string{"_common", "__pycache__", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(skillDir, ignored), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, ignored, "SKILL.md"), []byte("---\nname: "+ignored+"\ndescription: ignore\n---\nbody"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(skillDir, "junk.pyc"), []byte("compiled"), 0o644); err != nil {
		t.Fatal(err)
	}
	validDir := filepath.Join(skillDir, "real-skill")
	if err := os.MkdirAll(validDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(validDir, "SKILL.md"), []byte("---\nname: real-skill\ndescription: v1\n---\nbody1"), 0o644); err != nil {
		t.Fatal(err)
	}

	InvalidateSkillSnapshot()
	t.Cleanup(InvalidateSkillSnapshot)

	snap1 := loadSkillsSnapshot(skillDir)
	if _, ok := snap1.byDir["_common"]; ok {
		t.Fatalf("_common should be filtered from skill snapshot")
	}
	if _, ok := snap1.byDir["__pycache__"]; ok {
		t.Fatalf("__pycache__ should be filtered from skill snapshot")
	}
	if sk, ok := snap1.byDir["real-skill"]; !ok || sk.Description != "v1" {
		t.Fatalf("real-skill missing or wrong desc: ok=%v sk=%+v", ok, sk)
	}

	// Update on disk: cached snapshot stays v1 until invalidated.
	if err := os.WriteFile(filepath.Join(validDir, "SKILL.md"), []byte("---\nname: real-skill\ndescription: v2\n---\nbody2"), 0o644); err != nil {
		t.Fatal(err)
	}
	snapCached := loadSkillsSnapshot(skillDir)
	if snapCached.byDir["real-skill"].Description != "v1" {
		t.Fatalf("expected atomic cached v1 before invalidation, got %q", snapCached.byDir["real-skill"].Description)
	}

	InvalidateAssemblySnapshot()
	snap2 := loadSkillsSnapshot(skillDir)
	if snap2.byDir["real-skill"].Description != "v2" {
		t.Fatalf("expected v2 after InvalidateAssemblySnapshot, got %q", snap2.byDir["real-skill"].Description)
	}
}

type assemblyStubCoreTool struct {
	actool.CoreTool
	name     string
	readOnly bool
}

func (s assemblyStubCoreTool) Name() string                    { return s.name }
func (s assemblyStubCoreTool) Description() string             { return s.name }
func (s assemblyStubCoreTool) IsReadOnly(json.RawMessage) bool { return s.readOnly }

func TestIsReadOnlyFallbackTool(t *testing.T) {
	if !isReadOnlyFallbackTool(assemblyStubCoreTool{name: "custom_reader", readOnly: true}) {
		t.Fatal("expected uncategorized CoreTool with IsReadOnly=true to be allowed in read-only fallback")
	}
	if isReadOnlyFallbackTool(assemblyStubCoreTool{name: "Bash", readOnly: false}) {
		t.Fatal("expected Bash (IsReadOnly=false) to be rejected")
	}
	if isReadOnlyFallbackTool(assemblyStubCoreTool{name: "report_finding", readOnly: true}) {
		t.Fatal("expected report_finding (Mutating=true) to be rejected even if IsReadOnly=true")
	}
	if isReadOnlyFallbackTool(assemblyStubCoreTool{name: "web_test_race_condition", readOnly: true}) {
		t.Fatal("expected web_test_race_condition (Destructive=true) to be rejected")
	}
	if isReadOnlyFallbackTool(assemblyStubCoreTool{name: "fuzz_param", readOnly: true}) {
		t.Fatal("expected fuzz_param (non-ReadOnly categorized tool) to be rejected")
	}
	if !isReadOnlyFallbackTool(assemblyStubCoreTool{name: "http_probe", readOnly: false}) {
		t.Fatal("expected http_probe (declared ReadOnly=true) to be accepted")
	}
	if !isReadOnlyFallbackTool(assemblyStubCoreTool{name: "list_findings", readOnly: false}) {
		t.Fatal("expected list_findings (declared ReadOnly=true) to be accepted")
	}
}
