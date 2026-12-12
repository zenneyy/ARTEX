package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	browserGateMu             sync.RWMutex
	browserControlWaitHook    func(ctx context.Context, taskID int64) error
	browserActionObserver     func(taskID int64, toolName, phase, summary string)
	taskBrowserEndpointHook   func(ctx context.Context, taskID int64) string
)

// SetBrowserControlWaitHook registers the server-side arbitrator that pauses ONLY
// agent browser actions (mcp__browser__*) while a human holds "Take control".
// Unset in CLI/unit contexts -> zero overhead.
func SetBrowserControlWaitHook(fn func(ctx context.Context, taskID int64) error) {
	browserGateMu.Lock()
	browserControlWaitHook = fn
	browserGateMu.Unlock()
}

// WaitForBrowserControl blocks only when a human operator is in Take control mode
// for taskID; Watching mode returns nil immediately.
func WaitForBrowserControl(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	browserGateMu.RLock()
	fn := browserControlWaitHook
	browserGateMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, taskID)
}

// SetBrowserActionObserver registers a best-effort hook reporting agent browser MCP activity.
func SetBrowserActionObserver(fn func(taskID int64, toolName, phase, summary string)) {
	browserGateMu.Lock()
	browserActionObserver = fn
	browserGateMu.Unlock()
}

// NotifyBrowserAction notifies any live Computer UI listener of agent browser MCP calls.
func NotifyBrowserAction(taskID int64, toolName, phase, summary string) {
	if taskID <= 0 {
		return
	}
	browserGateMu.RLock()
	fn := browserActionObserver
	browserGateMu.RUnlock()
	if fn != nil {
		fn(taskID, toolName, phase, summary)
	}
}

// SetTaskBrowserEndpointResolver registers a resolver that returns the persistent
// task-scoped Chromium CDP endpoint URL for attaching @playwright/mcp (--cdp-endpoint).
func SetTaskBrowserEndpointResolver(fn func(ctx context.Context, taskID int64) string) {
	browserGateMu.Lock()
	taskBrowserEndpointHook = fn
	browserGateMu.Unlock()
}

// ResolveTaskBrowserEndpoint returns http://127.0.0.1:<cdpPort> when active/supported, or "".
func ResolveTaskBrowserEndpoint(ctx context.Context, taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	browserGateMu.RLock()
	fn := taskBrowserEndpointHook
	browserGateMu.RUnlock()
	if fn == nil {
		return ""
	}
	return strings.TrimSpace(fn(ctx, taskID))
}

type browserGatedTool struct {
	actool.CoreTool
	taskID int64
}

func (b *browserGatedTool) AcceptsRawInput() bool {
	if r, ok := b.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (b *browserGatedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := WaitForBrowserControl(ctx, b.taskID); err != nil {
		return actool.Errorf(fmt.Sprintf("browser control wait interrupted: %v", err)), nil
	}
	toolName := b.CoreTool.Name()
	NotifyBrowserAction(b.taskID, toolName, "start", summarizeBrowserToolArgs(in))
	res, err := b.CoreTool.Call(ctx, in, tc)
	if err := WaitForBrowserControl(ctx, b.taskID); err == nil {
		phase := "done"
		if err != nil {
			phase = "error"
		}
		NotifyBrowserAction(b.taskID, toolName, phase, "")
	}
	return res, err
}

func summarizeBrowserToolArgs(in json.RawMessage) string {
	if len(in) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(in, &m) != nil {
		return ""
	}
	for _, k := range []string{"url", "element", "ref", "text", "key"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			if len(s) > 120 {
				return s[:117] + "..."
			}
			return s
		}
	}
	return ""
}

// IsBrowserMCPName reports whether mcpName identifies a Browser or DevTools MCP server
// that should share task CDP state and respect Take control human gating.
func IsBrowserMCPName(mcpName string) bool {
	low := strings.ToLower(strings.TrimSpace(mcpName))
	if low == "" {
		return false
	}
	return low == "browser" || low == "playwright" || low == "chrome-devtools" ||
		strings.Contains(low, "playwright") || strings.Contains(low, "chrome-devtools")
}

// WrapTaskBrowserTool wraps tools belonging to shared Browser/DevTools MCP servers so
// they respect human Take control mode for taskID cleanly without affecting non-browser tools.
func WrapTaskBrowserTool(taskID int64, mcpName string, t actool.CoreTool) actool.CoreTool {
	if taskID <= 0 || t == nil || !IsBrowserMCPName(mcpName) {
		return t
	}
	return &browserGatedTool{CoreTool: t, taskID: taskID}
}

// TaskScopedBountyPolicy returns the active compiled BountyScopePolicy for taskID.
func TaskScopedBountyPolicy(taskID int64) guard.BountyScopePolicy {
	return getOrInitTaskBountyGovernor(taskID).Policy()
}

// ValidateTaskTargetURL checks rawURL against the task's BountyScopeGovernor (RoE scope + SSRF).
func ValidateTaskTargetURL(taskID int64, rawURL string) (bool, string) {
	return getOrInitTaskBountyGovernor(taskID).ValidateTarget(rawURL)
}

// TaskScopedPythonEnv exports the task's SSRF, StrictDNS, and ARTEX_PROGRAM_* scope
// variables for server-launched Python bridges cleanly.
func TaskScopedPythonEnv(taskID int64) []string {
	pol := TaskScopedBountyPolicy(taskID)
	var extra []string
	allowLab := strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1" ||
		pol.AllowPrivateLab
	if allowLab {
		extra = append(extra, "ARTEX_ALLOW_INTERNAL_TARGETS=1", "ARTEX_ALLOW_PRIVATE_LAB=1")
	}
	if pol.StrictDNS && !allowLab {
		extra = append(extra, "ARTEX_STRICT_DNS=1")
	}
	var allowed []string
	for _, d := range pol.InScopeDomains {
		d = strings.TrimSpace(d)
		if d != "" && d != "*" {
			allowed = append(allowed, d)
		}
	}
	if len(allowed) > 0 {
		extra = append(extra, "ARTEX_PROGRAM_ALLOWED_HOSTS="+strings.Join(allowed, ","))
	}
	var denied []string
	for _, d := range pol.OutOfScopeDomains {
		d = strings.TrimSpace(d)
		if d != "" {
			denied = append(denied, d)
		}
	}
	if len(denied) > 0 {
		extra = append(extra, "ARTEX_PROGRAM_DENIED_HOSTS="+strings.Join(denied, ","))
	}
	if pol.MaxRequestsPerSec > 0 {
		extra = append(extra, "ARTEX_PROGRAM_MAX_RPS="+strconv.FormatFloat(pol.MaxRequestsPerSec, 'f', -1, 64))
	}
	if prof := GetTaskProgramProfile(taskID); prof != nil && !prof.IsZero() {
		extra = append(extra, ExportProgramProfileEnv(prof, prof.DryRun)...)
	}
	return extra
}
