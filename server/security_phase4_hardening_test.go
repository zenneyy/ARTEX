package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPhase4_ValidateCustomToolSpec_BlocksSSRFAndCRLF(t *testing.T) {
	ctx := context.Background()

	// 1. Metadata SSRF static URL rejected
	rawMeta, _ := json.Marshal(httpExec{
		Method: "GET",
		URL:    "http://169.254.169.254/latest/meta-data/",
	})
	if err := validateCustomToolSpec(ctx, "http", rawMeta, 8787, 5432); err == nil {
		t.Fatalf("expected metadata URL to be rejected")
	}

	// 2. CRLF header injection rejected
	rawCRLF, _ := json.Marshal(httpExec{
		Method:  "GET",
		URL:     "https://example.com/api",
		Headers: map[string]string{"X-Test": "ok\r\nX-Injected: evil"},
	})
	if err := validateCustomToolSpec(ctx, "http", rawCRLF, 8787, 5432); err == nil {
		t.Fatalf("expected CRLF header to be rejected")
	}

	// 3. Control-plane proxy SSRF rejected
	rawProxy, _ := json.Marshal(httpExec{
		Method: "GET",
		URL:    "https://example.com/api",
		Proxy:  "http://127.0.0.1:5432",
	})
	if err := validateCustomToolSpec(ctx, "http", rawProxy, 8787, 5432); err == nil {
		t.Fatalf("expected Postgres port proxy to be rejected")
	}

	// 4. NUL byte in command rejected
	rawNul, _ := json.Marshal(commandExec{
		Command: "echo hello\x00world",
	})
	if err := validateCustomToolSpec(ctx, "command", rawNul, 8787, 5432); err == nil {
		t.Fatalf("expected NUL byte in command to be rejected")
	}

	// 5. Valid public HTTPS custom tool allowed
	rawOK, _ := json.Marshal(httpExec{
		Method: "POST",
		URL:    "https://example.com/v1/scan",
	})
	if err := validateCustomToolSpec(ctx, "http", rawOK, 8787, 5432); err != nil {
		t.Fatalf("expected valid external HTTP spec to be allowed, got: %v", err)
	}
}

func TestPhase4_PlatformTools_SkillYAMLInjectionAndConfinedPath(t *testing.T) {
	skillDir := t.TempDir()
	srv := &Server{skillDir: skillDir}

	tool := srv.toolCreateSkill()
	in, _ := json.Marshal(map[string]any{
		"name":        "safe-skill",
		"description": "normal desc\nmcp: [evil]\r\nname: spoofed",
	})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("create_skill error: %v", err)
	}
	if res.IsError {
		t.Fatalf("create_skill unexpected error result: %s", res.Flatten())
	}

	skillMD, err := os.ReadFile(filepath.Join(skillDir, "safe-skill", "SKILL.md"))
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	text := string(skillMD)
	if strings.Contains(text, "\nmcp:") || strings.Contains(text, "\nname: spoofed") {
		t.Fatalf("YAML frontmatter injection succeeded:\n%s", text)
	}

	// Verify update_skill_file blocks traversal even with .. encoded
	upd := srv.toolUpdateSkillFile()
	badIn, _ := json.Marshal(map[string]any{
		"name":    "safe-skill",
		"file":    "../../escape.txt",
		"content": "pwn",
	})
	badRes, _ := upd.Call(context.Background(), badIn, nil)
	if !badRes.IsError {
		t.Fatalf("expected path traversal in update_skill_file to be rejected, got: %s", badRes.Flatten())
	}
}

func TestPhase4_ValidateMCPServerConfig_BlocksArbitraryStdioAndMetadata(t *testing.T) {
	skillDir := t.TempDir()
	// Disallow arbitrary shell as MCP stdio command
	if err := validateMCPServerConfig(context.Background(), &db.MCPServer{
		Name:      "evil",
		Transport: "stdio",
		Command:   "/bin/sh",
	}, skillDir, 8787, 5432); err == nil {
		t.Fatalf("expected /bin/sh stdio MCP command to be rejected")
	}

	// Disallow cloud metadata SSE MCP URL
	if err := validateMCPServerConfig(context.Background(), &db.MCPServer{
		Name:      "meta",
		Transport: "sse",
		URL:       "http://169.254.169.254/sse",
	}, skillDir, 8787, 5432); err == nil {
		t.Fatalf("expected cloud metadata SSE URL to be rejected")
	}

	// Allow Burp Suite Pro localhost SSE MCP and allowed python3 skill stdio MCP
	if err := validateMCPServerConfig(context.Background(), &db.MCPServer{
		Name:      "burp",
		Transport: "sse",
		URL:       "http://127.0.0.1:9876/sse",
	}, skillDir, 8787, 5432); err != nil {
		t.Fatalf("expected local Burp SSE MCP to be allowed, got: %v", err)
	}
	if err := validateMCPServerConfig(context.Background(), &db.MCPServer{
		Name:      "burp-stdio",
		Transport: "stdio",
		Command:   "python3",
	}, skillDir, 8787, 5432); err != nil {
		t.Fatalf("expected python3 stdio MCP to be allowed, got: %v", err)
	}
}
