package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func taskPathPolicy(workDir, runDir string, extraReadRoots ...string) guard.PathPolicy {
	skillDir := strings.TrimSpace(config.SkillDir())
	if skillDir == "" {
		skillDir = filepath.Join(workDir, "skills")
	}
	pp := guard.DefaultTaskPathPolicy(workDir, runDir, skillDir, config.SecretDir(), config.Path())
	if workDir != "" {
		workDirSkills := filepath.Clean(filepath.Join(workDir, "skills"))
		if workDirSkills != filepath.Clean(skillDir) {
			pp.AllowedReadRoots = append(pp.AllowedReadRoots, workDirSkills)
		}
	}
	if abs, err := filepath.Abs("skills"); err == nil {
		cleanAbs := filepath.Clean(abs)
		if cleanAbs != filepath.Clean(skillDir) {
			pp.AllowedReadRoots = append(pp.AllowedReadRoots, cleanAbs)
		}
	}
	for _, r := range extraReadRoots {
		if t := strings.TrimSpace(r); t != "" {
			pp.AllowedReadRoots = append(pp.AllowedReadRoots, filepath.Clean(t))
		}
	}
	return pp
}

func allowUnsandboxedBash() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_UNSANDBOXED_BASH"))) {
	case "1", "true", "yes", "on":
		return true
	}
	if snap := RuntimeConfigSnapshot(); snap != nil && snap.AllowUnsandboxedBash {
		return true
	}
	return false
}

var catastrophicBashSafetyFloor = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`),
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),
}

// NewHardenedBashTool returns the drop-in hardened replacement for norma's Bash tool.
// In remote-runner deployments (ARTEX_RUNNER_ADDR set), every command executes inside the
// isolated unprivileged artex-runner container; locally, it runs with ScrubEnvironment,
// SafeGitEnv overrides, and norma background task lifecycle preserved.
func NewHardenedBashTool() actool.CoreTool {
	props := map[string]any{
		"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
		"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 300000, max 1800000)."},
	}
	desc := "Executes a shell command in the working directory and returns combined stdout and stderr. Use for running tests, builds, package managers, and git. Prefer the dedicated file tools for file work."
	prompt := "The command runs through the shell, so you are not limited to one command: chain steps with && or ;, use pipes, and pass multi-line scripts or heredocs. For anything beyond a simple one-liner — loops, parsing, string/JSON handling, HTTP logic, computation — prefer writing a short script (Python, Node, shell, etc.) and executing it (e.g. via a heredoc or by writing a file then running it) rather than forcing everything into a single command. A timeout (default 300s, max 1800s) applies. Avoid commands needing interactive input."
	if !actool.BackgroundTasksDisabled() {
		props["run_in_background"] = map[string]any{
			"type":        "boolean",
			"description": "Run in the background and return immediately; read its output later with TaskOutput or Read, and you are notified when it completes. A foreground command that exceeds its timeout is also moved to the background automatically.",
		}
		desc += " Set run_in_background to return immediately and read the output later."
	}

	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: desc,
		Prompt:      prompt,
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"command"},
		},
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &in)
			for _, re := range catastrophicBashSafetyFloor {
				if re.MatchString(in.Command) {
					return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
				}
			}
			return permission.AskUser("run shell command: " + in.Command)
		},
		Run: runHardenedBash,
	})
}

func runHardenedBash(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}

	defaultTimeout, maxTimeout := EffectiveBashTimeouts()
	timeout := defaultTimeout
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}
	if maxTimeout > 0 && timeout > maxTimeout {
		timeout = maxTimeout
	}

	var workDir string
	var cleanEnv []string
	if tc != nil {
		workDir = tc.WorkingDir
		cleanEnv = sandbox.ScrubEnvironment(tc.Env)
	} else {
		cleanEnv = sandbox.ScrubEnvironment(nil)
	}

	runner := sandbox.ActiveRunner()

	// Local runner mode: only delegate to norma's bare unsandboxed host Bash when bwrap is
	// unavailable, tc.Tasks is wired (preserving TaskOutput), bwrap is not required, AND
	// unsandboxed host bash is explicitly opted in. Otherwise keep Bash functional via
	// sandbox.ActiveRunner() (LocalRunner / ProcessJailSandbox / Windows job-object fallback).
	if !runner.IsRemote() && tc != nil && tc.Tasks != nil && !actool.BackgroundTasksDisabled() && !sandbox.ProbeBwrap() && !sandbox.RequireBwrap() && allowUnsandboxedBash() {
		scrubbedTC := *tc
		scrubbedTC.Env = cleanEnv
		return actool.NewBash().Call(ctx, input, &scrubbedTC)
	}

	return execRunnerBash(ctx, tc, runner, sandbox.ExecRequest{
		ShellCommand: in.Command,
		WorkingDir:   workDir,
		Env:          cleanEnv,
		Timeout:      timeout,
	}, in.RunInBackground && !actool.BackgroundTasksDisabled())
}

func execRunnerBash(ctx context.Context, tc *actool.ToolContext, runner sandbox.Runner, req sandbox.ExecRequest, background bool) (actool.Result, error) {
	if background {
		st, err := runner.StartBackground(ctx, "", req)
		if err != nil {
			prefix := "Error: failed to start background command: "
			if runner.IsRemote() {
				prefix = "Error: failed to start remote background command: "
			}
			return actool.Errorf(prefix + err.Error()), nil
		}
		return actool.Text(fmt.Sprintf(
			"Running in isolated runner background as %s (pid=%d). Output file: %s\nUse job_status/Read on %s to inspect its output.",
			st.JobID, st.PID, st.LogFile, st.LogFile)), nil
	}
	res, err := runner.Exec(ctx, req)
	if err != nil {
		if runner.IsRemote() {
			return actool.Errorf("Error: remote runner failed: " + err.Error()), nil
		}
		return actool.Errorf("Error: " + err.Error()), nil
	}
	out := actool.Capture(tc, res.Output)
	if res.TimedOut {
		if req.Timeout > 0 {
			return actool.Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", req.Timeout)), nil
		}
		return actool.Errorf(out + "\n\n[command timed out]"), nil
	}
	if res.Error != "" {
		return actool.Errorf(fmt.Sprintf("%s\n\n[failed to run: %s]", out, res.Error)), nil
	}
	if res.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out), nil
}
