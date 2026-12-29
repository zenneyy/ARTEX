package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// HumanClearanceRequest describes an interactive challenge (CAPTCHA, MFA, manual login gate)
// that must be solved manually by the operator in the task's Computer Use browser.
type HumanClearanceRequest struct {
	TaskID        int64  `json:"task_id"`
	URL           string `json:"url"`
	ChallengeType string `json:"challenge_type,omitempty"`
	WorkerRole    string `json:"worker_role,omitempty"`
	IntentID      int64  `json:"intent_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
	StatusCode    int    `json:"status_code,omitempty"`
	Wait          bool   `json:"wait,omitempty"`
	TimeoutSec    int    `json:"timeout_sec,omitempty"`
}

// HumanClearanceResult captures the operator clearance outcome before resuming the requesting worker.
type HumanClearanceResult struct {
	ChallengeID string `json:"challenge_id,omitempty"`
	Opened      bool   `json:"opened"`
	Resolved    bool   `json:"resolved"`
	Skipped     bool   `json:"skipped,omitempty"`
	TimedOut    bool   `json:"timed_out,omitempty"`
	URL         string `json:"url"`
	WorkerRole  string `json:"worker_role,omitempty"`
	Message     string `json:"message,omitempty"`
}

var (
	browserGateMu             sync.RWMutex
	browserControlWaitHook    func(ctx context.Context, taskID int64) error
	browserActionObserver     func(taskID int64, toolName, phase, summary string)
	taskBrowserEndpointHook   func(ctx context.Context, taskID int64) string
	humanBrowserClearanceHook func(ctx context.Context, req HumanClearanceRequest) (HumanClearanceResult, error)
)

// SetHumanBrowserClearanceHook registers the server-side bridge that opens a URL in Computer Use,
// notifies the operator, waits (when req.Wait is true) for manual completion, syncs session auth,
// and returns control to the requesting worker.
func SetHumanBrowserClearanceHook(fn func(ctx context.Context, req HumanClearanceRequest) (HumanClearanceResult, error)) {
	browserGateMu.Lock()
	humanBrowserClearanceHook = fn
	browserGateMu.Unlock()
}

// RequestHumanBrowserClearance opens req.URL in the task Computer Use tab and alerts the operator
// to solve the gate manually before resuming req.WorkerRole. Never bypasses CAPTCHAs automatically.
func RequestHumanBrowserClearance(ctx context.Context, req HumanClearanceRequest) (HumanClearanceResult, error) {
	if req.TaskID <= 0 {
		return HumanClearanceResult{URL: req.URL, WorkerRole: req.WorkerRole, Message: "taskID unset"}, nil
	}
	browserGateMu.RLock()
	fn := humanBrowserClearanceHook
	browserGateMu.RUnlock()
	if fn == nil {
		return HumanClearanceResult{
			Opened:     false,
			Resolved:   false,
			URL:        req.URL,
			WorkerRole: req.WorkerRole,
			Message:    "Computer Use human-clearance bridge is unavailable in offline/headless mode",
		}, nil
	}
	return fn(ctx, req)
}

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
	if werr := WaitForBrowserControl(ctx, b.taskID); werr == nil {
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

const (
	recentChallengeTTL     = 20 * time.Second
	maxRecentChallengeSeen = 512
)

var (
	recentChallengeMu   sync.Mutex
	recentChallengeSeen = map[string]time.Time{}
)

// MaybeTriggerHumanClearanceForTask dispatches a host-deduped Computer Use clearance gate
// whenever any HTTP component (ToolSet tools or API FuzzBrain daemon) encounters a human challenge.
func MaybeTriggerHumanClearanceForTask(ctx context.Context, taskID int64, workerRole string, ownerNode int64, rawURL string, statusCode int, fc FailureClassification, wait bool) *HumanClearanceResult {
	if taskID <= 0 || fc.Class != FailHumanChallenge {
		return nil
	}
	cleanURL := strings.TrimSpace(rawURL)
	if cleanURL == "" {
		return nil
	}
	role := strings.TrimSpace(workerRole)
	if role == "" {
		role = "worker"
	}
	dedupKey := fmt.Sprintf("%d|%s|%s", taskID, role, extractHostFromRawURL(cleanURL))
	now := time.Now()
	recentChallengeMu.Lock()
	if last, ok := recentChallengeSeen[dedupKey]; ok && now.Sub(last) < recentChallengeTTL {
		recentChallengeMu.Unlock()
		return nil
	}
	for k, ts := range recentChallengeSeen {
		if now.Sub(ts) >= recentChallengeTTL {
			delete(recentChallengeSeen, k)
		}
	}
	for len(recentChallengeSeen) >= maxRecentChallengeSeen {
		var oldestKey string
		var oldestTS time.Time
		for k, ts := range recentChallengeSeen {
			if oldestKey == "" || ts.Before(oldestTS) {
				oldestKey = k
				oldestTS = ts
			}
		}
		if oldestKey == "" {
			break
		}
		delete(recentChallengeSeen, oldestKey)
	}
	recentChallengeSeen[dedupKey] = now
	recentChallengeMu.Unlock()

	timeoutSec := 300
	if !wait {
		timeoutSec = 0
	}
	res, err := RequestHumanBrowserClearance(ctx, HumanClearanceRequest{
		TaskID:        taskID,
		URL:           cleanURL,
		ChallengeType: "captcha_or_verification",
		WorkerRole:    role,
		IntentID:      ownerNode,
		Reason:        fc.Directive,
		StatusCode:    statusCode,
		Wait:          wait,
		TimeoutSec:    timeoutSec,
	})
	if err != nil {
		return &HumanClearanceResult{URL: cleanURL, WorkerRole: role, Message: err.Error()}
	}
	return &res
}

func (t *ToolSet) maybeTriggerHumanClearance(ctx context.Context, rawURL string, statusCode int, fc FailureClassification, wait bool) *HumanClearanceResult {
	if t == nil {
		return nil
	}
	return MaybeTriggerHumanClearanceForTask(ctx, t.taskID, t.worker, t.ownerNode, rawURL, statusCode, fc, wait)
}

func (t *ToolSet) requestHumanBrowserClearance() actool.CoreTool {
	return writeTool(
		"request_human_browser_clearance",
		"Whenever hitting a CAPTCHA, Cloudflare Turnstile, human verification, MFA, or interactive login gate, immediately open the target URL in the task's Computer Use browser tab, alert the user to solve it manually, sync session cookies/JWT/storage once solved, and resume THIS exact worker/agent.",
		obj(map[string]any{
			"url":            str("Target URL displaying the CAPTCHA, MFA, or interactive login gate"),
			"challenge_type": str("Challenge category: captcha | turnstile | mfa | login_gate | interstitial (default captcha)"),
			"reason":         str("Short explanation shown to the user in the Computer Use banner"),
			"wait_for_solve": boolp("Wait until the user resolves the challenge in Computer Use and clicks Resume (default true)"),
			"timeout_sec":    intp("Max seconds to wait for manual completion before continuing (default 300)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL           string `json:"url"`
				ChallengeType string `json:"challenge_type"`
				Reason        string `json:"reason"`
				WaitForSolve  *bool  `json:"wait_for_solve"`
				TimeoutSec    int    `json:"timeout_sec"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			targetURL := strings.TrimSpace(args.URL)
			if targetURL == "" {
				return toolError("url is required"), nil
			}
			if ok, reason := ValidateTaskTargetURL(t.taskID, targetURL); !ok {
				return toolErrorf("URL outside task RoE scope: %s", reason), nil
			}
			wait := args.WaitForSolve == nil || *args.WaitForSolve
			timeoutSec := args.TimeoutSec
			if timeoutSec <= 0 && wait {
				timeoutSec = 300
			}
			ctype := strings.TrimSpace(args.ChallengeType)
			if ctype == "" {
				ctype = "captcha"
			}
			role := strings.TrimSpace(t.worker)
			if role == "" {
				role = "worker"
			}
			res, err := RequestHumanBrowserClearance(ctx, HumanClearanceRequest{
				TaskID:        t.taskID,
				URL:           targetURL,
				ChallengeType: ctype,
				WorkerRole:    role,
				IntentID:      t.ownerNode,
				Reason:        strings.TrimSpace(args.Reason),
				Wait:          wait,
				TimeoutSec:    timeoutSec,
			})
			if err != nil {
				return jsonResult(map[string]any{"ok": false, "error": err.Error(), "result": res})
			}
			return jsonResult(map[string]any{"ok": true, "result": res})
		},
	)
}
