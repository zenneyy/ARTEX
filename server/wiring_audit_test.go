package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestWiring_BuildUnifiedLineDiffMinimalHunks(t *testing.T) {
	var prevLines, currLines []string
	for i := 1; i <= 50; i++ {
		line := "line_" + string(rune('a'+i%26))
		prevLines = append(prevLines, line)
		if i == 25 {
			currLines = append(currLines, "if !authorized() { return ErrForbidden }")
		} else {
			currLines = append(currLines, line)
		}
	}
	diff := buildUnifiedLineDiff("handler.go", strings.Join(prevLines, "\n"), strings.Join(currLines, "\n"))
	if !strings.Contains(diff, "--- a/handler.go") || !strings.Contains(diff, "+++ b/handler.go") {
		t.Fatalf("missing unified diff header:\n%s", diff)
	}
	if !strings.Contains(diff, "@@ -22,7 +22,7 @@") {
		t.Fatalf("expected localized 3-line context hunk @@ -22,7 +22,7 @@, got:\n%s", diff)
	}
	if strings.Contains(diff, "-line_a") && strings.Count(diff, "\n-") > 2 {
		t.Fatalf("expected minimal single-line removal, got:\n%s", diff)
	}
}

func TestWiring_MigrateTaskStagingUploads(t *testing.T) {
	dataDir := t.TempDir()
	stagedDir := filepath.Join(dataDir, "drafts", "stg-1", "uploads")
	if err := os.MkdirAll(stagedDir, 0o770); err != nil {
		t.Fatal(err)
	}
	stagedFile := filepath.Join(stagedDir, "demo.apk")
	if err := os.WriteFile(stagedFile, []byte("PK\x03\x04test"), 0o640); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: dataDir}}
	arts := []createTaskTargetArtifactReq{
		{Kind: "android", Path: "drafts/stg-1/uploads/demo.apk"},
	}
	if !s.migrateTaskStagingUploads(77, arts) {
		t.Fatal("expected migrateTaskStagingUploads to return true")
	}
	if arts[0].Path != "uploads/demo.apk" {
		t.Fatalf("expected rewritten path uploads/demo.apk, got %q", arts[0].Path)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tasks", "77", "uploads", "demo.apk")); err != nil {
		t.Fatalf("migrated file missing in task dir: %v", err)
	}
	if _, err := os.Stat(stagedFile); !os.IsNotExist(err) {
		t.Fatalf("expected original staged file to be removed")
	}
}

func TestWiring_ApplyEffortToConfigIsolation(t *testing.T) {
	base := agent.Config{Model: "gpt-test", ReasoningEffort: "low"}
	ov := applyEffortToConfig(base, "xhigh")
	if base.ReasoningEffort != "low" {
		t.Fatalf("applyEffortToConfig mutated baseline effort: got %q", base.ReasoningEffort)
	}
	if ov.ReasoningEffort != "xhigh" || ov.Model != "gpt-test" {
		t.Fatalf("applyEffortToConfig mismatch: %+v", ov)
	}
}
