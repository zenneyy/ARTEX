package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesJavaTools(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"java_build_project", "java_synthesize_jazzer_harness", "java_run_fuzzer"} {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_Fuzzer_HasJavaTools(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleFuzzer)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"java_build_project", "java_synthesize_jazzer_harness", "java_run_fuzzer"} {
		if !toolMap[name] {
			t.Errorf("RoleFuzzer missing expected tool: %s", name)
		}
	}
}

func TestJavaBuildInterceptor_MavenProject(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_maven_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	pomXML := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.artex.test</groupId>
  <artifactId>fuzz-codec</artifactId>
  <version>2.0.0</version>
  <dependencies>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
      <version>2.11.0</version>
    </dependency>
  </dependencies>
</project>`
	if err := os.WriteFile(filepath.Join(tempDir, "pom.xml"), []byte(pomXML), 0644); err != nil {
		t.Fatalf("failed to write pom.xml: %v", err)
	}

	srcDir := filepath.Join(tempDir, "src", "main", "java", "com", "artex", "test")
	_ = os.MkdirAll(srcDir, 0755)

	javaSource := `package com.artex.test;
import java.io.InputStream;

public class PacketParser {
    public static int parsePayload(byte[] rawBytes, int length) {
        return 0;
    }

    public void processStream(InputStream stream) {
    }
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "PacketParser.java"), []byte(javaSource), 0644); err != nil {
		t.Fatalf("failed to write PacketParser.java: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	buildTool := ts.javaBuildProject()

	input, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"build_tool":  "maven",
	})

	res, err := buildTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("java_build_project tool call failed: %v", err)
	}

	var out struct {
		Status           string `json:"status"`
		BuildTool        string `json:"build_tool"`
		ProjectName      string `json:"project_name"`
		EntrypointsCount int    `json:"entrypoints_count"`
		Entrypoints      []struct {
			ClassName    string `json:"class_name"`
			MethodName   string `json:"method_name"`
			HasFuzzInput bool   `json:"has_fuzz_input"`
		} `json:"entrypoints"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.BuildTool != "maven" {
		t.Errorf("expected build_tool maven, got: %s", out.BuildTool)
	}
	if out.ProjectName != "fuzz-codec" {
		t.Errorf("expected project_name fuzz-codec, got: %s", out.ProjectName)
	}
	if out.EntrypointsCount == 0 {
		t.Fatalf("expected discovered entrypoints, got 0")
	}

	foundParsePayload := false
	for _, ep := range out.Entrypoints {
		if ep.MethodName == "parsePayload" && ep.HasFuzzInput {
			foundParsePayload = true
			break
		}
	}
	if !foundParsePayload {
		t.Errorf("expected to find parsePayload entrypoint with fuzz input")
	}
}

func TestJazzerHarnessSynthesis_AndSecurityHooks(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_jazzer_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	synthTool := ts.javaSynthesizeJazzerHarness()

	input, _ := json.Marshal(map[string]any{
		"class_name":      "com.artex.test.PacketParser",
		"method_name":     "parsePayload",
		"param_types":     "byte[],int",
		"is_static":       true,
		"out_dir":         tempDir,
		"with_sanitizers": true,
	})

	res, err := synthTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("java_synthesize_jazzer_harness failed: %v", err)
	}

	var out struct {
		Status             string `json:"status"`
		HarnessClass       string `json:"harness_class"`
		HarnessFile        string `json:"harness_file"`
		SecuritySanitizers struct {
			HooksFile  string `json:"hooks_file"`
			TotalHooks int    `json:"total_hooks"`
		} `json:"security_sanitizers"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.HarnessClass != "FuzzPacketParser_parsePayload" {
		t.Errorf("expected harness class FuzzPacketParser_parsePayload, got: %s", out.HarnessClass)
	}

	// Verify generated Java harness content
	content, rErr := os.ReadFile(out.HarnessFile)
	if rErr != nil {
		t.Fatalf("failed to read generated harness: %v", rErr)
	}
	codeStr := string(content)
	if !containsStr(codeStr, "fuzzerTestOneInput") {
		t.Errorf("expected harness to implement fuzzerTestOneInput")
	}
	if !containsStr(codeStr, "PacketParser.parsePayload(") {
		t.Errorf("expected harness to invoke PacketParser.parsePayload")
	}

	// Verify generated ArtexSecurityHooks.java
	if out.SecuritySanitizers.TotalHooks < 5 {
		t.Errorf("expected at least 5 security hooks, got: %d", out.SecuritySanitizers.TotalHooks)
	}
	hooksContent, hErr := os.ReadFile(out.SecuritySanitizers.HooksFile)
	if hErr != nil {
		t.Fatalf("failed to read hooks file: %v", hErr)
	}
	hooksStr := string(hooksContent)
	if !containsStr(hooksStr, "readObject") {
		t.Errorf("expected hooks to intercept Insecure Deserialization readObject")
	}
	if !containsStr(hooksStr, "lookup") {
		t.Errorf("expected hooks to intercept JNDI Lookup")
	}
}

func TestJavaRunFuzzer_Preparation(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_run_jazzer_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	dummyHarness := filepath.Join(tempDir, "FuzzTest.java")
	_ = os.WriteFile(dummyHarness, []byte("// dummy"), 0644)

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	runTool := ts.javaRunFuzzer()

	input, _ := json.Marshal(map[string]any{
		"harness_file": dummyHarness,
		"classpath":    "target/classes:target/libs/*",
		"runs":         50,
		"timeout":      10,
		"prepare_only": true,
	})

	res, err := runTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("java_run_fuzzer failed: %v", err)
	}

	var out struct {
		Status      string `json:"status"`
		RunScript   string `json:"run_script"`
		JazzerReady bool   `json:"jazzer_ready"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "prepared" {
		t.Errorf("expected status prepared, got: %s", out.Status)
	}
	if out.JazzerReady != resolveJazzerRuntime().Ready() {
		t.Errorf("expected jazzer_ready=%v to match host runtime", resolveJazzerRuntime().Ready())
	}
	if out.RunScript == "" {
		t.Errorf("expected run_script path")
	}
}

func TestParseJazzerTelemetry(t *testing.T) {
	sample := `#10 INITED cov: 42 ft: 95 corp: 2/12b exec/s: 0 rss: 110Mb
== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical: Remote Code Execution via JNDI lookup
#15 DONE cov: 88 ft: 210 corp: 5/64b exec/s: 150 rss: 128Mb`

	cov, issues := parseJazzerTelemetry(sample)
	if cov["edges"] != 88 || cov["features"] != 210 || cov["execs_per_sec"] != 150 {
		t.Fatalf("unexpected parsed coverage: %+v", cov)
	}
	if len(issues) == 0 {
		t.Fatalf("expected critical security issue to be extracted")
	}
}

func TestJavaRunFuzzer_IncludesCustomHooksWhenPresent(t *testing.T) {
	tempDir := t.TempDir()
	dummyHarness := filepath.Join(tempDir, "FuzzTest.java")
	_ = os.WriteFile(dummyHarness, []byte("// dummy"), 0o644)
	_ = os.WriteFile(filepath.Join(tempDir, "ArtexSecurityHooks.java"), []byte("package fuzz.sanitizers; public class ArtexSecurityHooks {}"), 0o644)

	ts := NewToolSet(nil, "worker-test")
	input, _ := json.Marshal(map[string]any{
		"harness_file": dummyHarness,
		"prepare_only": true,
	})
	res, err := ts.javaRunFuzzer().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("java_run_fuzzer failed: %v", err)
	}
	var out struct {
		RunScript string `json:"run_script"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	scriptBytes, err := os.ReadFile(out.RunScript)
	if err != nil {
		t.Fatalf("read run_script: %v", err)
	}
	if !containsStr(string(scriptBytes), "--custom_hooks=fuzz.sanitizers.ArtexSecurityHooks") {
		t.Fatalf("expected --custom_hooks=fuzz.sanitizers.ArtexSecurityHooks in run_jazzer.sh, got:\n%s", string(scriptBytes))
	}
}
