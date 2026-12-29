package skills_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var expectedSkills = []string{
	// Native CRS, Automation & Bridge Skills
	"api-fuzz-brain",
	"api-recon",
	"browser-extension-audit",
	"build-engine",
	"cpg-taint",
	"debugger",
	"forge",
	"fuzz-brain",
	"hexstrike-bridge",
	"patch-watch",
	"playwright-cli",
	"remediation",
	"reporting",
	"scopesentry",
	"web-hunter",

	// Domain, Research, Mobile, Cloud, REA & Methodology Skills
	"active-directory-attack",
	"ai-llm-app-attack",
	"android-mastg-deep-audit",
	"api-protocols-and-auth-abuse",
	"api-security-testing",
	"apk-reverse",
	"attack-surface-recon",
	"binary-mobile-reversing",
	"blackgray-hunting",
	"business-fraud-testing",
	"cairn-ooda-hunting",
	"cloud-attack-methods",
	"cloud-iam-cicd-and-saas-attack",
	"cloud-k8s-hunting",
	"cn-oa-hunting",
	"code-variant-and-diff-audit",
	"component-vuln-intel",
	"exploit-agent-weaponization",
	"java-middleware-hunting",
	"k8s-rbac-and-runtime-escape",
	"mini-program",
	"mobile-firebase-and-backend-audit",
	"network-service-enumeration",
	"payload-craft-and-waf-bypass",
	"payloads-all-the-things",
	"payment-security",
	"pentest-output-standards",
	"pentest-verification",
	"rea-app-behavior-analysis",
	"rea-binary-reversing",
	"rea-vuln-verification",
	"redteam-ops",
	"redteam-opsec",
	"smart-contract-audit",
	"source-code-hunting",
	"src-acceptance",
	"src-hunting",
	"threat-modeling",
	"vuln-hunting",
	"web-advanced-protocols-and-client",
	"web-attack-methods",
	"wireless-hardware-attack",
	"zero-day-research",
}

var (
	reCWEID    = regexp.MustCompile(`^CWE-\d+$`)
	reAttackID = regexp.MustCompile(`^T\d{4}(?:\.\d{3})?$`)
)

type yamlStringOrList []string

func (s *yamlStringOrList) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	var str string
	if err := value.Decode(&str); err == nil {
		str = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(str, "["), "]"))
		if str == "" {
			return nil
		}
		var out []string
		for _, part := range strings.Split(str, ",") {
			if p := strings.TrimSpace(strings.Trim(part, `"' `)); p != "" {
				out = append(out, p)
			}
		}
		*s = out
		return nil
	}
	var list []string
	if err := value.Decode(&list); err == nil {
		out := make([]string, 0, len(list))
		for _, part := range list {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		*s = out
		return nil
	}
	return nil
}

type skillFrontmatter struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Tags        struct {
		CWE    yamlStringOrList `yaml:"cwe"`
		Attack yamlStringOrList `yaml:"attack"`
		Class  yamlStringOrList `yaml:"class"`
	} `yaml:"tags"`
}

func TestSkillsCatalog_AllExistAndValid(t *testing.T) {
	skillsDir := "."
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

	// 1. Verify every expected skill exists.
	for _, expected := range expectedSkills {
		if !foundSkills[expected] {
			t.Errorf("Missing expected skill directory: %q", expected)
		}
	}

	// 2. Verify EVERY non-_common skill directory on disk has valid yaml.v3 frontmatter,
	// matching name, single-line description, and complete structured tags.
	for skillName := range foundSkills {
		skillPath := filepath.Join(skillsDir, skillName)
		skillMdPath := filepath.Join(skillPath, "SKILL.md")

		info, err := os.Stat(skillMdPath)
		if err != nil || info.IsDir() {
			t.Errorf("Skill %q is missing SKILL.md", skillName)
			continue
		}

		fm, rawHead, err := parseSkillFrontmatter(skillMdPath)
		if err != nil {
			t.Errorf("Skill %q has invalid frontmatter: %v", skillName, err)
			continue
		}

		if strings.TrimSpace(fm.Name) == "" {
			t.Errorf("Skill %q SKILL.md missing 'name' in frontmatter", skillName)
		} else if fm.Name != skillName {
			t.Errorf("Skill %q SKILL.md frontmatter name %q does not match directory name", skillName, fm.Name)
		}

		desc := strings.TrimSpace(fm.Description)
		if desc == "" || desc == ">" || desc == "|" {
			t.Errorf("Skill %q SKILL.md missing or invalid 'description' in frontmatter (%q)", skillName, fm.Description)
		}
		if strings.Contains(desc, "\n") {
			t.Errorf("Skill %q SKILL.md description must be single-line for rewriteSkillFrontmatter compatibility", skillName)
		}
		if strings.Contains(rawHead, "\ndescription: >") || strings.Contains(rawHead, "\ndescription: |") {
			t.Errorf("Skill %q SKILL.md uses unsafe multiline YAML block scalar for description", skillName)
		}

		if len(fm.Tags.CWE) == 0 {
			t.Errorf("Skill %q SKILL.md missing non-empty 'tags.cwe'", skillName)
		} else {
			for _, cwe := range fm.Tags.CWE {
				if !reCWEID.MatchString(strings.ToUpper(strings.TrimSpace(cwe))) {
					t.Errorf("Skill %q has invalid CWE tag %q (expected CWE-NNN)", skillName, cwe)
				}
			}
		}

		if len(fm.Tags.Attack) == 0 {
			t.Errorf("Skill %q SKILL.md missing non-empty 'tags.attack'", skillName)
		} else {
			for _, atk := range fm.Tags.Attack {
				if !reAttackID.MatchString(strings.ToUpper(strings.TrimSpace(atk))) {
					t.Errorf("Skill %q has invalid ATT&CK technique tag %q (expected Txxxx or Txxxx.xxx, not tactic TA* or keyword)", skillName, atk)
				}
			}
		}

		if len(fm.Tags.Class) == 0 {
			t.Errorf("Skill %q SKILL.md missing non-empty 'tags.class'", skillName)
		}
	}

	// 3. Verify total count is at least 58.
	if len(foundSkills) < 58 {
		t.Errorf("Expected at least 58 skills in catalog, found %d", len(foundSkills))
	} else if !t.Failed() {
		t.Logf("Successfully verified %d skills in catalog with 100%% yaml.v3 frontmatter and tag compliance", len(foundSkills))
	}
}

func parseSkillFrontmatter(path string) (skillFrontmatter, string, error) {
	var fm skillFrontmatter
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return fm, "", err
	}
	raw := strings.TrimPrefix(string(rawBytes), "\xef\xbb\xbf")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")

	if !strings.HasPrefix(raw, "---\n") {
		return fm, "", os.ErrInvalid
	}
	rest := strings.TrimPrefix(raw, "---\n")
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return fm, "", os.ErrInvalid
	}
	head := rest[:idx]

	if err := yaml.Unmarshal([]byte(head), &fm); err != nil {
		return fm, head, err
	}
	return fm, head, nil
}
