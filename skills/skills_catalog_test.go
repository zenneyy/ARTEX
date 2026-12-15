package skills_test

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var expectedSkills = []string{
	// 11 Native CRS Skills
	"api-recon",
	"build-engine",
	"cpg-taint",
	"debugger",
	"forge",
	"fuzz-brain",
	"playwright-cli",
	"remediation",
	"reporting",
	"scopesentry",
	"web-hunter",

	// 24 Imported Skills
	"active-directory-attack",
	"ai-llm-app-attack",
	"api-security-testing",
	"apk-reverse",
	"attack-surface-recon",
	"binary-mobile-reversing",
	"cairn-ooda-hunting",
	"cloud-attack-methods",
	"component-vuln-intel",
	"exploit-agent-weaponization",
	"mini-program",
	"pentest-output-standards",
	"pentest-verification",
	"redteam-ops",
	"redteam-opsec",
	"smart-contract-audit",
	"source-code-hunting",
	"src-acceptance",
	"src-hunting",
	"threat-modeling",
	"vuln-hunting",
	"web-attack-methods",
	"wireless-hardware-attack",
	"zero-day-research",
}

func TestSkillsCatalog_AllExistAndValid(t *testing.T) {
	skillsDir := "."
	// If running from repo root or package dir
	if _, err := os.Stat("skills"); err == nil {
		skillsDir = "skills"
	}

	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		t.Fatalf("Failed to read skills directory: %v", err)
	}

	foundSkills := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() {
			name := entry.Name()
			if name == "_common" || strings.HasPrefix(name, ".") {
				continue
			}
			foundSkills[name] = true
		}
	}

	// 1. Verify every expected skill exists
	for _, expected := range expectedSkills {
		if !foundSkills[expected] {
			t.Errorf("Missing expected skill directory: %q", expected)
		}
	}

	// 2. Verify EVERY non-_common skill directory on disk has a valid SKILL.md and frontmatter.
	for skillName := range foundSkills {
		skillPath := filepath.Join(skillsDir, skillName)
		skillMdPath := filepath.Join(skillPath, "SKILL.md")

		info, err := os.Stat(skillMdPath)
		if err != nil || info.IsDir() {
			t.Errorf("Skill %q is missing SKILL.md", skillName)
			continue
		}

		name, desc, err := parseSkillFrontmatter(skillMdPath)
		if err != nil {
			t.Errorf("Skill %q has invalid frontmatter: %v", skillName, err)
			continue
		}

		if name == "" {
			t.Errorf("Skill %q SKILL.md missing 'name' in frontmatter", skillName)
		}
		if desc == "" {
			t.Errorf("Skill %q SKILL.md missing 'description' in frontmatter", skillName)
		}
	}

	// 4. Verify Total Count is at least 35
	if len(foundSkills) < 35 {
		t.Errorf("Expected at least 35 skills in catalog, found %d", len(foundSkills))
	} else {
		t.Logf("Successfully verified %d skills in catalog with 100%% frontmatter compliance", len(foundSkills))
	}
}

func parseSkillFrontmatter(path string) (name string, desc string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	inFrontmatter := false
	frontmatterLines := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "---" {
			if !inFrontmatter {
				inFrontmatter = true
				continue
			} else {
				// End of frontmatter
				break
			}
		}

		if inFrontmatter {
			frontmatterLines++
			if strings.HasPrefix(line, "name:") {
				name = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
				name = strings.Trim(name, "\"'")
			} else if strings.HasPrefix(line, "description:") {
				desc = strings.TrimSpace(strings.TrimPrefix(line, "description:"))
				desc = strings.Trim(desc, "\"'")
			}
		}
	}

	return name, desc, scanner.Err()
}
