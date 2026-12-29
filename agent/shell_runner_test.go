package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func findShellTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("missing shell tool %q", name)
	return nil
}

func TestHardenedShellSessionToolsRoundTripAndFloor(t *testing.T) {
	sandbox.SetActiveRunner(sandbox.NewLocalRunner())
	tools := NewHardenedShellSessionTools()
	if len(tools) != 5 {
		t.Fatalf("expected 5 hardened shell tools, got %d", len(tools))
	}

	openTool := findShellTool(t, tools, "shell_open")
	sendTool := findShellTool(t, tools, "shell_send")
	readTool := findShellTool(t, tools, "shell_read")
	listTool := findShellTool(t, tools, "shell_list")
	closeTool := findShellTool(t, tools, "shell_close")

	// Safety floor must deny catastrophic commands at Permissions check.
	deniedArgs, _ := json.Marshal(map[string]any{"command": "rm -rf /"})
	if dec := openTool.CheckPermissions(context.Background(), deniedArgs, permission.Context{}); dec.Behavior != permission.Deny {
		t.Fatalf("expected permission deny for catastrophic command, got %+v", dec)
	}

	// Set a secret env var on parent process and ensure ScrubEnvironment strips it inside shell session.
	os.Setenv("ARTEX_TEST_SECRET_ENV", "super-secret-value-xyz")
	defer os.Unsetenv("ARTEX_TEST_SECRET_ENV")

	openArgs, _ := json.Marshal(map[string]any{
		"command":          "sh",
		"mode":             "hands-free",
		"quiet_ms":         200,
		"startup_grace_ms": 1500,
	})
	tc := &actool.ToolContext{WorkingDir: t.TempDir()}
	res, err := openTool.Call(context.Background(), openArgs, tc)
	if err != nil {
		t.Fatalf("shell_open failed: %v", err)
	}
	var openOut struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &openOut); err != nil {
		t.Fatalf("unmarshal shell_open output (%q): %v", res.Flatten(), err)
	}
	if !strings.HasPrefix(openOut.SessionID, "sh_") {
		t.Fatalf("unexpected session_id %q", openOut.SessionID)
	}
	defer func() {
		closeArgs, _ := json.Marshal(map[string]any{"session_id": openOut.SessionID})
		_, _ = closeTool.Call(context.Background(), closeArgs, tc)
	}()

	// List should contain our active session.
	listRes, err := listTool.Call(context.Background(), json.RawMessage(`{}`), tc)
	if err != nil || !strings.Contains(listRes.Flatten(), openOut.SessionID) {
		t.Fatalf("shell_list unexpected: err=%v out=%q", err, listRes.Flatten())
	}

	// Send command that prints a marker and checks scrubbed secret env.
	sendArgs, _ := json.Marshal(map[string]any{
		"session_id": openOut.SessionID,
		"text":       `printf "MARKER_OK=%s\n" "${ARTEX_TEST_SECRET_ENV:-scrubbed}"`,
		"submit":     true,
		"quiet_ms":   200,
		"timeout_ms": 2000,
	})
	sendRes, err := sendTool.Call(context.Background(), sendArgs, tc)
	if err != nil {
		t.Fatalf("shell_send failed: %v", err)
	}
	if !strings.Contains(sendRes.Flatten(), "MARKER_OK=scrubbed") {
		// Read any trailing buffered output.
		readArgs, _ := json.Marshal(map[string]any{"session_id": openOut.SessionID, "cursor": 0})
		readRes, rerr := readTool.Call(context.Background(), readArgs, tc)
		if rerr != nil || !strings.Contains(readRes.Flatten(), "MARKER_OK=scrubbed") {
			t.Fatalf("expected scrubbed secret env output, send=%q read=%q readErr=%v", sendRes.Flatten(), readRes.Flatten(), rerr)
		}
	}
}

func TestShellRunnerUTF8SafeSlicing(t *testing.T) {
	sess := &runnerShellSession{
		id:         "sh_utf8",
		lastOutput: time.Now(),
		notifyCh:   make(chan struct{}),
	}
	payload := strings.Repeat("中", 2000) // 6000 bytes
	sess.buf.WriteString(payload)
	sess.done = true

	chunk1, cur1, running := sess.readSince(0, 10) // 10 bytes -> must cut at 9 bytes (3 runes)
	if running {
		t.Fatal("expected done session to report running=false")
	}
	if !utf8.ValidString(chunk1) || len(chunk1) != 9 {
		t.Fatalf("expected valid 9-byte UTF-8 prefix, got len=%d valid=%v %q", len(chunk1), utf8.ValidString(chunk1), chunk1)
	}
	chunk2, _, _ := sess.readSince(cur1, 10)
	if !utf8.ValidString(chunk2) || chunk1+chunk2 != strings.Repeat("中", 6) {
		t.Fatalf("expected seamless UTF-8 continuation across cursors, got %q + %q", chunk1, chunk2)
	}

	tail := utf8Tail("a"+strings.Repeat("汉", 2000), 4096)
	if !utf8.ValidString(tail) || len(tail) > 4096 {
		t.Fatalf("utf8Tail produced invalid UTF-8 or exceeded 4096 bytes: len=%d valid=%v", len(tail), utf8.ValidString(tail))
	}
}
