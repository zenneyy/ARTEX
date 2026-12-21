package db

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// TestDeepSkillsAndKBPacksValidateWithoutPostgres verifies shipped P1-P6 skills,
// visibility bindings, reference docs, and strict KB pack SHA-256 checksums without requiring Postgres.
func TestDeepSkillsAndKBPacksValidateWithoutPostgres(t *testing.T) {
	skillRoot := shippedSkillDir(t)
	reg, err := skill.LoadDir(skillRoot)
	if err != nil {
		t.Fatalf("skill.LoadDir(%s): %v", skillRoot, err)
	}
	loaded := map[string]skill.Skill{}
	for _, s := range reg.List() {
		loaded[s.Name] = s
	}

	requiredSkills := []struct {
		name      string
		minRefs   int
		wantPack  string
		wantAgent string
	}{
		{"payloads-all-the-things", 1, "kb-patt-bypass", "worker"},
		{"payload-craft-and-waf-bypass", 3, "", "worker_fuzzer"},
		{"web-advanced-protocols-and-client", 2, "kb-web-client-protocols", "worker_exploit_architect"},
		{"code-variant-and-diff-audit", 2, "kb-code-variant-diff", "worker_static_research"},
		{"api-protocols-and-auth-abuse", 2, "kb-api-graphql-auth", "worker_recon"},
		{"cloud-iam-cicd-and-saas-attack", 2, "kb-cloud-k8s-cicd", "worker"},
		{"k8s-rbac-and-runtime-escape", 2, "", "worker_recon"},
		{"android-mastg-deep-audit", 2, "kb-android-mastg-firebase", "worker_debugger_triage"},
		{"mobile-firebase-and-backend-audit", 2, "", "worker_exploit_architect"},
	}

	for _, req := range requiredSkills {
		sk, ok := loaded[req.name]
		if !ok {
			t.Errorf("shipped skill %q missing or failed norma frontmatter load", req.name)
			continue
		}
		if sk.Description == "" {
			t.Errorf("skill %q has empty description", req.name)
		}
		vis, ok := builtinSkillVisibility[req.name]
		if !ok || len(vis) == 0 {
			t.Errorf("skill %q missing from builtinSkillVisibility", req.name)
		} else {
			hasAgent := false
			for _, a := range vis {
				if a == req.wantAgent {
					hasAgent = true
					break
				}
			}
			if !hasAgent {
				t.Errorf("skill %q missing expected agent %q in visibility (%v)", req.name, req.wantAgent, vis)
			}
		}
		refEntries, err := os.ReadDir(filepath.Join(skillRoot, req.name, "references"))
		if err != nil {
			t.Errorf("skill %q missing references/: %v", req.name, err)
		} else if len(refEntries) < req.minRefs {
			t.Errorf("skill %q expected >=%d references/*.md, got %d", req.name, req.minRefs, len(refEntries))
		}
		if req.wantPack != "" {
			packDir := filepath.Join(skillRoot, req.name, "kb-packs", req.wantPack)
			p, err := LoadKBPack(packDir)
			if err != nil {
				t.Errorf("LoadKBPack(%s): %v", packDir, err)
			} else if len(p.Entries) == 0 {
				t.Errorf("KB pack %s has 0 entries", packDir)
			}
		}
	}

	// Verify helper script exists alongside payloads-all-the-things.
	scriptPath := filepath.Join(skillRoot, "payloads-all-the-things", "scripts", "patt_query.py")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Errorf("missing patt_query.py helper: %v", err)
	}

	// Validate EVERY shipped KB pack under skills/*/kb-packs/*.
	packDirs, err := DiscoverKBPacks(skillRoot)
	if err != nil {
		t.Fatalf("DiscoverKBPacks: %v", err)
	}
	if len(packDirs) < 7 {
		t.Fatalf("expected >=7 total shipped KB packs, got %d", len(packDirs))
	}
	for _, dir := range packDirs {
		if _, err := LoadKBPack(dir); err != nil {
			t.Errorf("shipped KB pack %s failed strict SHA-256/schema validation: %v", dir, err)
		}
	}

	foundAgents := map[string]bool{}
	for _, a := range builtinAgents {
		foundAgents[a.key] = true
		if (a.key == "worker_bypass" || a.key == "worker_payload_crafter") && (a.runSeconds == nil || *a.runSeconds != 0) {
			t.Errorf("expected unlimited run_seconds=0 on %s, got %v", a.key, a.runSeconds)
		}
	}
	for _, want := range []string{"worker_bypass", "worker_payload_crafter"} {
		if !foundAgents[want] {
			t.Errorf("builtinAgents missing %q", want)
		}
	}
}
