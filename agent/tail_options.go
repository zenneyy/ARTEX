package agent

import "github.com/Autumn-27/artex/db"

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
	mode := o.ExploitationMode
	if mode == "" {
		if progProf != nil {
			mode = progProf.EffectiveExploitationMode()
		} else {
			mode = db.ExploitationModeNonDestructive
		}
	}
	posture := o.PostExPosture
	if posture == "" {
		ts := NewToolSet(nil, "")
		ts.SetTaskID(o.TaskID)
		ts.SetProgramProfile(progProf)
		posture = ts.ResolvePostExPosture()
		if mode == db.ExploitationModeDryRun {
			posture = PostExBlockedDryRun
		} else if mode == db.ExploitationModeMaximumDestructive {
			posture = PostExFullAuthorized
		}
	}
	return capProf, progProf, mode, posture
}
