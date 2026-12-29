package remediation

import (
	"strings"
	"testing"
)

func TestParseUnifiedDiffSingleAndMultiHunk(t *testing.T) {
	diff := `--- a/src/parser.c
+++ b/src/parser.c
@@ -10,6 +10,8 @@ int parse_header(const char *buf, size_t len) {
     if (buf == NULL) {
         return -1;
     }
+    /* ARTEX Bounds Check */
+    if (len > 4096) return -1;
     return 0;
 }
@@ -40,5 +42,6 @@ void cleanup() {
-    free(global_ptr);
+    if (global_ptr != NULL) {
+        free(global_ptr);
+        global_ptr = NULL;
+    }
 }
--- a/include/parser.h
+++ b/include/parser.h
@@ -5,3 +5,4 @@
 #define MAX_PAYLOAD 4096
+#define ARTEX_HARDENED 1
`

	ud, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatalf("ParseUnifiedDiff failed: %v", err)
	}

	if len(ud.Patches) != 2 {
		t.Fatalf("expected 2 file patches, got %d", len(ud.Patches))
	}

	p1 := ud.Patches[0]
	if p1.OldPath != "src/parser.c" || p1.NewPath != "src/parser.c" {
		t.Fatalf("unexpected patch 1 paths: %s -> %s", p1.OldPath, p1.NewPath)
	}
	if len(p1.Hunks) != 2 {
		t.Fatalf("expected 2 hunks for parser.c, got %d", len(p1.Hunks))
	}
	if p1.Hunks[0].OldStart != 10 || p1.Hunks[0].NewStart != 10 {
		t.Fatalf("unexpected hunk 1 coordinates: -%d +%d", p1.Hunks[0].OldStart, p1.Hunks[0].NewStart)
	}

	p2 := ud.Patches[1]
	if p2.OldPath != "include/parser.h" || p2.NewPath != "include/parser.h" {
		t.Fatalf("unexpected patch 2 paths: %s -> %s", p2.OldPath, p2.NewPath)
	}
	if len(p2.Hunks) != 1 {
		t.Fatalf("expected 1 hunk for parser.h, got %d", len(p2.Hunks))
	}
}

func TestApplyPatchFuzzy(t *testing.T) {
	orig := `line 1
line 2
line 3
target start
old value to replace
target end
line 7
line 8`

	diff := `--- a/target.txt
+++ b/target.txt
@@ -4,3 +4,4 @@
 target start
-old value to replace
+new value line A
+new value line B
 target end`

	ud, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatalf("ParseUnifiedDiff failed: %v", err)
	}

	res, err := ApplyPatch([]byte(orig), ud.Patches[0], 3)
	if err != nil {
		t.Fatalf("ApplyPatch failed: %v", err)
	}
	if !res.Success || res.HunksApplied != 1 {
		t.Fatalf("expected 1 hunk applied, got %d", res.HunksApplied)
	}

	patchedText := string(res.PatchedBytes)
	if !strings.Contains(patchedText, "new value line A") || !strings.Contains(patchedText, "new value line B") {
		t.Fatalf("patched text missing replacement lines: %s", patchedText)
	}
	if strings.Contains(patchedText, "old value to replace") {
		t.Fatalf("patched text still contains replaced line: %s", patchedText)
	}

	// Test fuzzy line drift: insert 2 extra lines at top of original to drift the target offset
	driftedOrig := `inserted top 1
inserted top 2
` + orig

	resDrift, err := ApplyPatch([]byte(driftedOrig), ud.Patches[0], 3)
	if err != nil {
		t.Fatalf("ApplyPatch failed with line drift: %v", err)
	}
	if !resDrift.Success {
		t.Fatalf("expected fuzzy patch success")
	}
	if resDrift.Reports[0].FuzzUsed == 0 {
		t.Fatalf("expected non-zero fuzz used, got %d", resDrift.Reports[0].FuzzUsed)
	}
}

func TestGenerateReversePatch(t *testing.T) {
	orig := `alpha
beta
gamma`

	diff := `--- a/test.txt
+++ b/test.txt
@@ -1,3 +1,3 @@
 alpha
-beta
+beta_modified
 gamma`

	ud, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatalf("failed to parse diff: %v", err)
	}

	// 1. Apply forward patch
	resForward, err := ApplyPatch([]byte(orig), ud.Patches[0], 3)
	if err != nil {
		t.Fatalf("forward patch failed: %v", err)
	}
	if !strings.Contains(string(resForward.PatchedBytes), "beta_modified") {
		t.Fatalf("expected forward patch modification")
	}

	// 2. Generate reverse patch
	revPatch := GenerateReversePatch(ud.Patches[0])

	// 3. Apply reverse patch
	resReverse, err := ApplyPatch(resForward.PatchedBytes, revPatch, 3)
	if err != nil {
		t.Fatalf("reverse patch failed: %v", err)
	}

	// 4. Verify exact match with original
	if string(resReverse.PatchedBytes) != orig {
		t.Fatalf("reverse patch did not restore original: expected %q, got %q", orig, string(resReverse.PatchedBytes))
	}
}

func TestParseAndApplyPatch_LargeLineOver64KiB(t *testing.T) {
	longLine := "const char *blob = \"" + strings.Repeat("A", 96*1024) + "\";"
	orig := "int header = 1;\n" + longLine + "\nint footer = 0;\n"
	diff := "--- a/big.c\n+++ b/big.c\n@@ -1,3 +1,3 @@\n int header = 1;\n " + longLine + "\n-int footer = 0;\n+int footer = 1;\n"

	ud, err := ParseUnifiedDiff(diff)
	if err != nil {
		t.Fatalf("ParseUnifiedDiff failed on >64KiB line: %v", err)
	}
	if len(ud.Patches) != 1 {
		t.Fatalf("expected 1 patch, got %d", len(ud.Patches))
	}
	res, err := ApplyPatch([]byte(orig), ud.Patches[0], 3)
	if err != nil {
		t.Fatalf("ApplyPatch failed on >64KiB line: %v", err)
	}
	patched := string(res.PatchedBytes)
	if !strings.Contains(patched, longLine) || !strings.Contains(patched, "int footer = 1;") {
		t.Fatalf("patched output truncated or missing replacement (len=%d)", len(patched))
	}
}
