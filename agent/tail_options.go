package agent

import (
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// The constructors below are the single source of truth for the
// TailOptions each runtime builder hands to the shared assembly
// (RuntimeSystem). The runtime builders and their anti-drift tests both call
// them, so changing which fields an agent's tails interpolate is a one-line
// edit that the projection/runtime comparison test sees immediately, instead
// of two hand-written literals that could silently diverge.

// PlannerTailOptions builds the planner's tail options.
func PlannerTailOptions(workDir string) TailOptions {
	return TailOptions{WorkDir: workDir}
}

// PlannerTailOptionsFor builds task-aware planner tail options with active capability/surface context.
func PlannerTailOptionsFor(taskID int64, workDir string, surfaces ...string) TailOptions {
	return TailOptions{TaskID: taskID, WorkDir: workDir, TargetSurfaces: append([]string(nil), surfaces...)}
}

// WorkerTailOptions builds the worker's tail options. CAEnabled is true exactly
// when a CA cert is present, which is when the recording MITM (and thus the
// traffic_* tools) is on.
func WorkerTailOptions(proxyAddr, caCert, runDir string) TailOptions {
	return TailOptions{RunDir: runDir, ProxyAddr: proxyAddr, CAEnabled: caCert != "", IncludeHostTools: true}
}

// WorkerTailOptionsFor builds task-aware worker tail options with active capability/surface context.
func WorkerTailOptionsFor(taskID int64, proxyAddr, caCert, runDir string, surfaces ...string) TailOptions {
	return TailOptions{
		TaskID:           taskID,
		RunDir:           runDir,
		ProxyAddr:        proxyAddr,
		CAEnabled:        caCert != "",
		IncludeHostTools: true,
		TargetSurfaces:   append([]string(nil), surfaces...),
	}
}

// MainAgentTailOptions builds the main agent's tail options. It includes the
// host-tools list because mainagent also has a Bash tool and may inspect hosts.
func MainAgentTailOptions(workDir string) TailOptions {
	return TailOptions{WorkDir: workDir, IncludeHostTools: true}
}

// MainAgentTailOptionsFor builds task-aware main agent tail options.
func MainAgentTailOptionsFor(taskID int64, workDir string) TailOptions {
	return TailOptions{TaskID: taskID, WorkDir: workDir, IncludeHostTools: true}
}

// ChatTailOptions builds a conversational agent's tail options.
func ChatTailOptions(workDir string) TailOptions {
	return TailOptions{WorkDir: workDir}
}

// ChatTailOptionsFor builds mode/posture-aware conversational agent tail options.
func ChatTailOptionsFor(mode string, posture PostExPosture, workDir string) TailOptions {
	return TailOptions{WorkDir: workDir, ExploitationMode: mode, PostExPosture: posture}
}

// ChatTailOptionsForTask builds task-, mode-, and posture-aware conversational agent tail options.
func ChatTailOptionsForTask(taskID int64, mode string, posture PostExPosture, workDir string) TailOptions {
	return TailOptions{TaskID: taskID, WorkDir: workDir, ExploitationMode: mode, PostExPosture: posture}
}

// GoalsTailOptions builds the one-shot goals decomposer's tail options. goalScope
// is true only when a task plus an asset library are in context.
func GoalsTailOptions(goalScope bool) TailOptions {
	return TailOptions{GoalScope: goalScope}
}

func resolveTailContext(o TailOptions) (db.CapabilityProfile, *db.ProgramProfile, string, PostExPosture) {
	capProf := EffectiveCapabilityProfile(o.TaskID)
	var progProf *db.ProgramProfile
	if o.TaskID > 0 {
		progProf = GetTaskProgramProfile(o.TaskID)
	}
	posture := o.PostExPosture
	if posture == "" {
		ts := NewToolSet(nil, "")
		ts.SetTaskID(o.TaskID)
		ts.SetProgramProfile(progProf)
		posture = ts.ResolvePostExPosture()
	}
	mode := o.ExploitationMode
	if mode == "" {
		if progProf != nil {
			mode = progProf.EffectiveExploitationMode()
		} else if capProf.IsUnlimited && posture == PostExFullAuthorized {
			// Unrestricted tasks running under Unlimited capability (Level 22) should not
			// silently downgrade code-owned tails to non_destructive.
			mode = db.ExploitationModeMaximumDestructive
		} else {
			mode = db.ExploitationModeNonDestructive
		}
	}
	if o.PostExPosture == "" {
		if mode == db.ExploitationModeDryRun {
			posture = PostExBlockedDryRun
		} else if mode == db.ExploitationModeMaximumDestructive {
			posture = PostExFullAuthorized
		}
	}
	return capProf, progProf, mode, posture
}

// detectTaskSurfaces collects canonical active attack surfaces from CRSRuntime queues,
// live fuzzers, workspace code/binary artifacts, and an optional intent payload.
func detectTaskSurfaces(taskID int64, rt *CRSRuntime, pg *PrimitiveGraph, ts *db.ExplorationStore, workDir string, intent *db.Node) []string {
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			seen[s] = true
		}
	}

	if rt == nil && taskID > 0 {
		rt = PeekTaskCRSRuntime(taskID)
	}
	if rt != nil {
		qSum := rt.ReconQueuesSummary()
		if qSum["pending_endpoints"] > 0 || qSum["pending_http_seeds"] > 0 {
			add("api")
			add("web")
		}
		if qSum["pending_binary_targets"] > 0 || qSum["pending_binary_seeds"] > 0 {
			add("binary")
		}
		if qSum["pending_mobile_targets"] > 0 {
			add("mobile")
		}
		if qSum["pending_extension_targets"] > 0 {
			add("extension")
		}
		if qSum["pending_cloud_surfaces"] > 0 {
			add("cloud")
			add("k8s")
		}
		if rt.FuzzMgr != nil && len(rt.FuzzMgr.ListSessions()) > 0 {
			add("binary")
		}
		if rt.APIFuzzMgr != nil && len(rt.APIFuzzMgr.ListSessions()) > 0 {
			add("api")
		}
		if len(rt.PeekTechFingerprints()) > 0 || len(rt.PeekAuthArtifacts()) > 0 {
			add("web")
		}
	}

	if taskID > 0 && GetAndroidSurfaceSnapshot(taskID) != nil {
		add("mobile")
	}
	if DetectCodeOrBinarySurface(taskID, pg, ts, workDir) {
		add("code")
		add("binary")
	}

	if intent != nil {
		switch ResolveSpecialist(intent) {
		case RoleStaticResearch:
			add("code")
		case RoleFuzzer:
			add("binary")
			add("api")
		case RoleDebuggerTriage:
			add("binary")
		case RoleExtensionAuditor:
			add("extension")
		}
		low := strings.ToLower(string(intent.Payload))
		if strings.Contains(low, "k8s") || strings.Contains(low, "kubernetes") {
			add("k8s")
			add("cloud")
		}
		if strings.Contains(low, "cloud") || strings.Contains(low, "imds") || strings.Contains(low, "aws") || strings.Contains(low, "iam") {
			add("cloud")
		}
		if strings.Contains(low, ".apk") || strings.Contains(low, "frida") || strings.Contains(low, "android") {
			add("mobile")
		}
		if strings.Contains(low, ".crx") || strings.Contains(low, ".xpi") || strings.Contains(low, "extension") {
			add("extension")
		}
		if strings.Contains(low, "graphql") || strings.Contains(low, "grpc") || strings.Contains(low, "/api") || strings.Contains(low, "openapi") {
			add("api")
		}
		if strings.Contains(low, "http://") || strings.Contains(low, "https://") {
			add("web")
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
