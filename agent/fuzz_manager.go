package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func isELFBinary(path string) bool {
	if path == "" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	if n, err := f.Read(hdr[:]); err != nil || n < 4 {
		return false
	}
	return hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F'
}

func discoverCMPLogCompanion(binary string) string {
	if strings.TrimSpace(binary) == "" {
		return ""
	}
	absBin, err := filepath.Abs(binary)
	if err != nil {
		absBin = binary
	}
	dir := filepath.Dir(absBin)
	base := filepath.Base(absBin)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	var cands []string
	if strings.HasSuffix(stem, "_bin") {
		cands = append(cands, filepath.Join(dir, strings.TrimSuffix(stem, "_bin")+"_cmplog_bin"+ext))
	}
	cands = append(cands,
		filepath.Join(dir, stem+"_cmplog"+ext),
		absBin+"_cmplog",
		absBin+".cmplog",
	)
	for _, cand := range cands {
		if cand == absBin {
			continue
		}
		if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

// ─── Fuzz Session Telemetry ──────────────────────────────────────────────

// FuzzTelemetry holds a live telemetry snapshot from a running fuzzer daemon.
type FuzzTelemetry struct {
	SessionID        string  `json:"session_id"`
	IsRunning        bool    `json:"is_running"`
	PID              int     `json:"pid"`
	Engine           string  `json:"engine"`
	RuntimeSeconds   float64 `json:"runtime_seconds"`
	TotalExecs       int64   `json:"total_execs"`
	ExecsPerSec      int     `json:"execs_per_sec"`
	CurrentCoverage  int     `json:"current_coverage"`
	BitmapCvg        float64 `json:"bitmap_cvg,omitempty"`
	PeakFeatures     int     `json:"peak_features"`
	CorpusCount      int     `json:"corpus_count"`
	RSSMB            int     `json:"rss_mb"`
	IsStagnated      bool    `json:"is_stagnated"`
	SecsSinceNewCov  float64 `json:"seconds_since_new_cov"`
	CovRatePerSec    float64 `json:"coverage_rate_per_sec"`
	SeedsInjected    int     `json:"seeds_injected"`
	CrashesFound     int     `json:"crashes_found"`
	StagnationEvents int     `json:"stagnation_events"`
}

// FuzzCrash represents a crash detected by the fuzzer daemon.
type FuzzCrash struct {
	Event          string `json:"event"`
	CrashType      string `json:"crash_type"`
	FaultAddress   string `json:"fault_address"`
	TraceExcerpt   string `json:"trace_excerpt"`
	CrashInputPath string `json:"crash_input_path"`
	Timestamp      string `json:"timestamp"`
}

// FuzzStagnation represents a coverage plateau event.
type FuzzStagnation struct {
	Event             string         `json:"event"`
	StagnationSeconds float64        `json:"stagnation_seconds"`
	LastCoverage      map[string]any `json:"last_coverage"`
	CorpusDir         string         `json:"corpus_dir"`
	Timestamp         string         `json:"timestamp"`
}

// FuzzSessionSummary is the final summary from a stopped session.
type FuzzSessionSummary struct {
	FuzzTelemetry
	Binary              string           `json:"binary,omitempty"`
	CorpusDir           string           `json:"corpus_dir,omitempty"`
	Status              string           `json:"status"`
	ExitCode            *int             `json:"exit_code"`
	Crashes             []FuzzCrash      `json:"crashes"`
	StagnationEventList []FuzzStagnation `json:"stagnation_events_list"`
	CoverageProgression map[string]any   `json:"coverage_progression,omitempty"`
}

// ─── Managed Session ─────────────────────────────────────────────────────

// managedFuzzSession wraps a running Python fuzz_daemon oneshot subprocess.
type managedFuzzSession struct {
	mu sync.Mutex

	sessionID   string
	binary      string
	corpusDir   string
	engine      string
	dictPath    string
	maxTime     int
	plateauSec  int
	artifactDir string
	extraArgs   []string

	stream  sandbox.StreamHandle
	cancel  context.CancelFunc
	started time.Time

	// Latest telemetry, populated from subprocess JSON events
	latestTelemetry  *FuzzTelemetry
	crashes          []FuzzCrash
	stagnationEvents []FuzzStagnation
	finalSummary     *FuzzSessionSummary

	// Channel for event notifications (crashes, stagnation)
	eventCh           chan map[string]any
	done              chan struct{}
	suppressEvents    atomic.Bool
	plateauInFlight   atomic.Bool
	lastPlateauAt     atomic.Int64
	zeroYieldPlateaus atomic.Int32
}

func (s *managedFuzzSession) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// ─── Fuzz Manager ────────────────────────────────────────────────────────

// FuzzManager manages multiple concurrent fuzzing sessions as background goroutines.
// It launches fuzz_daemon.py in oneshot mode as child processes and reads their
// streaming JSON events (telemetry, crashes, stagnation) in real time.
type FuzzManager struct {
	mu             sync.RWMutex
	sessions       map[string]*managedFuzzSession
	suppressEvents atomic.Bool
	eventCb        func(kind, sessionID, summary string, payload any)
	taskID         int64
}

// SetTaskID associates this FuzzManager with its parent taskID for FailureIntelligence updates.
func (m *FuzzManager) SetTaskID(taskID int64) {
	m.mu.Lock()
	m.taskID = taskID
	m.mu.Unlock()
}

// SetEventCallback attaches a real-time callback fired on CRASH_DETECTED / STAGNATION_EVENT.
func (m *FuzzManager) SetEventCallback(fn func(kind, sessionID, summary string, payload any)) {
	m.mu.Lock()
	m.eventCb = fn
	m.mu.Unlock()
}

// SuppressEvents disables event wakeups cleanly while pausing or tearing down daemons.
func (m *FuzzManager) SuppressEvents(suppress bool) {
	m.suppressEvents.Store(suppress)
	m.mu.RLock()
	for _, s := range m.sessions {
		s.suppressEvents.Store(suppress)
	}
	m.mu.RUnlock()
}

// NewFuzzManager creates a new FuzzManager.
func NewFuzzManager() *FuzzManager {
	return &FuzzManager{
		sessions: make(map[string]*managedFuzzSession),
	}
}

// StartSession launches a new fuzzing campaign as a background goroutine.
// Returns immediately with the session metadata.
func (m *FuzzManager) StartSession(
	ctx context.Context,
	sessionID string,
	binary string,
	corpusDir string,
	engine string,
	dictPath string,
	maxTime int,
	plateauSec int,
	artifactDir string,
	extraArgs []string,
) (*FuzzTelemetry, error) {

	m.mu.Lock()
	if _, exists := m.sessions[sessionID]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("session %q already exists", sessionID)
	}

	if artifactDir == "" && corpusDir != "" {
		absCorpus, aerr := filepath.Abs(corpusDir)
		if aerr != nil {
			absCorpus = corpusDir
		}
		artifactDir = filepath.Join(absCorpus, "artifacts")
	}

	daemonCtx, cancel := context.WithCancel(ctx)

	sess := &managedFuzzSession{
		sessionID:   sessionID,
		binary:      binary,
		corpusDir:   corpusDir,
		engine:      engine,
		dictPath:    dictPath,
		maxTime:     maxTime,
		plateauSec:  plateauSec,
		artifactDir: artifactDir,
		extraArgs:   extraArgs,
		cancel:      cancel,
		started:     time.Now(),
		eventCh:     make(chan map[string]any, 64),
		done:        make(chan struct{}),
		latestTelemetry: &FuzzTelemetry{
			SessionID: sessionID,
			IsRunning: true,
			Engine:    engine,
		},
	}

	m.sessions[sessionID] = sess
	m.mu.Unlock()

	// Build the daemon command
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "fuzz_daemon.py")
	useWSL := runtime.GOOS == "windows" && !sandbox.ActiveRunner().IsRemote() && isELFBinary(binary)
	convPath := func(p string) string {
		if useWSL && p != "" {
			return toWSLPath(p)
		}
		return p
	}
	var prog string
	var cmdArgs []string
	if useWSL {
		prog = "wsl"
		cmdArgs = []string{"-e", "python3", convPath(scriptPath)}
	} else {
		prog = resolvePythonBin()
		cmdArgs = []string{scriptPath}
	}
	cmdArgs = append(cmdArgs, "oneshot",
		"--binary", convPath(binary),
		"--corpus", convPath(corpusDir),
		"--engine", engine,
		"--session-id", sessionID,
	)
	if dictPath != "" {
		cmdArgs = append(cmdArgs, "--dict", convPath(dictPath))
	}
	if maxTime > 0 {
		cmdArgs = append(cmdArgs, "--max-time", fmt.Sprintf("%d", maxTime))
	}
	if plateauSec > 0 {
		cmdArgs = append(cmdArgs, "--plateau-timeout", fmt.Sprintf("%d", plateauSec))
	}
	if artifactDir != "" {
		cmdArgs = append(cmdArgs, "--artifact-dir", convPath(artifactDir))
	}
	if len(extraArgs) > 0 {
		cmdArgs = append(cmdArgs, extraArgs...)
	}

	runWorkDir := artifactDir
	if runWorkDir == "" {
		runWorkDir = filepath.Dir(corpusDir)
		if runWorkDir == "" || runWorkDir == "." {
			runWorkDir = corpusDir
		}
	}
	if artifactDir != "" {
		_ = os.MkdirAll(artifactDir, 0o770)
	}
	if runWorkDir != "" {
		_ = os.MkdirAll(runWorkDir, 0o770)
	}
	cmpLogPath := filepath.Join(runWorkDir, "cmp_trace.log")
	daemonEnv := []string{"ARTEX_CMP_LOG=" + convPath(cmpLogPath)}
	if cmplogBin := discoverCMPLogCompanion(binary); cmplogBin != "" {
		daemonEnv = append(daemonEnv, "ARTEX_CMPLOG_BINARY="+convPath(cmplogBin))
	}
	m.mu.RLock()
	tid := m.taskID
	m.mu.RUnlock()
	if tid > 0 {
		daemonEnv = append(daemonEnv, EffectiveCapabilityEnv(tid)...)
		if pp := GetTaskProgramProfile(tid); pp != nil {
			daemonEnv = append(daemonEnv, ExportProgramProfileEnv(pp, pp.DryRun)...)
		}
	}
	if useWSL {
		var wslKeys []string
		for _, kv := range daemonEnv {
			if k, _, ok := strings.Cut(kv, "="); ok && k != "" {
				if k == "ARTEX_CMP_LOG" || k == "ARTEX_CMPLOG_BINARY" {
					wslKeys = append(wslKeys, k+"/u")
				} else {
					wslKeys = append(wslKeys, k)
				}
			}
		}
		daemonEnv = append(daemonEnv, "WSLENV="+strings.Join(wslKeys, ":"))
	}
	stream, err := sandbox.ActiveRunner().StartStream(daemonCtx, sandbox.ExecRequest{
		Program:    prog,
		Args:       cmdArgs,
		Env:        daemonEnv,
		WorkingDir: runWorkDir,
	})
	if err != nil {
		cancel()
		m.removeSession(sessionID)
		return nil, fmt.Errorf("failed to start fuzz daemon: %w", err)
	}

	sess.mu.Lock()
	sess.stream = stream
	sess.latestTelemetry.PID = stream.PID()
	telCopy := *sess.latestTelemetry
	sess.mu.Unlock()

	// Background goroutine: read streaming JSON events from daemon stdout (unbounded line length with safe cap)
	go func() {
		defer close(sess.done)
		stdout := stream.StdoutReader()
		if stdout != nil {
			reader := bufio.NewReaderSize(stdout, 64*1024)
			for {
				line, err := reader.ReadBytes('\n')
				if len(line) > 0 {
					trimmed := strings.TrimSpace(string(line))
					if trimmed != "" {
						var evt map[string]any
						if uErr := json.Unmarshal([]byte(trimmed), &evt); uErr == nil {
							m.processEvent(sessionID, evt)
						}
					}
				}
				if err != nil {
					if err != io.EOF {
						break
					}
					break
				}
			}
		}
		_ = stream.Close()
	}()

	return &telCopy, nil
}

// processEvent handles a JSON event from the daemon subprocess.
func (m *FuzzManager) processEvent(sessionID string, evt map[string]any) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	cb := m.eventCb
	m.mu.RUnlock()
	if !ok {
		return
	}

	var (
		emitKind    string
		emitSummary string
		emitPayload any
	)

	sess.mu.Lock()
	eventType, _ := evt["event"].(string)

	switch eventType {
	case "CRASH_DETECTED":
		crash := FuzzCrash{
			Event:          "CRASH_DETECTED",
			CrashType:      strVal(evt, "crash_type"),
			FaultAddress:   strVal(evt, "fault_address"),
			TraceExcerpt:   strVal(evt, "trace_excerpt"),
			CrashInputPath: strVal(evt, "crash_input_path"),
			Timestamp:      strVal(evt, "timestamp"),
		}
		const maxCrashesRing = 512
		if len(sess.crashes) >= maxCrashesRing {
			copy(sess.crashes, sess.crashes[1:])
			sess.crashes[len(sess.crashes)-1] = crash
		} else {
			sess.crashes = append(sess.crashes, crash)
		}
		if sess.latestTelemetry != nil {
			sess.latestTelemetry.CrashesFound = len(sess.crashes)
		}
		emitKind = "crs_fuzz_crash"
		emitSummary = fmt.Sprintf("session=%s crash_type=%s fault=%s seed=%s", sessionID, crash.CrashType, crash.FaultAddress, crash.CrashInputPath)
		emitPayload = crash

	case "STAGNATION_EVENT":
		stag := FuzzStagnation{
			Event:             "STAGNATION_EVENT",
			StagnationSeconds: floatVal(evt, "stagnation_seconds"),
			CorpusDir:         strVal(evt, "corpus_dir"),
			Timestamp:         strVal(evt, "timestamp"),
		}
		if lc, ok := evt["last_coverage"].(map[string]any); ok {
			stag.LastCoverage = lc
		}
		sess.stagnationEvents = append(sess.stagnationEvents, stag)
		if sess.latestTelemetry != nil {
			sess.latestTelemetry.IsStagnated = true
			sess.latestTelemetry.StagnationEvents = len(sess.stagnationEvents)
		}
		cmpLog := filepath.Join(sess.artifactDir, "cmp_trace.log")
		cmpHint := ""
		if st, err := os.Stat(cmpLog); err == nil && st.Size() > 0 {
			cmpHint = " cmp_trace=" + cmpLog
		}
		actionDirective := "ACTION=invoke fuzz_cmp_mutate or forge_concolic_solve_path + fuzz_inject_seed"
		if len(sess.stagnationEvents) >= 3 {
			actionDirective = "ACTION=persistent plateau (rotate engine libfuzzer/aflpp/honggfuzz or pivot harness)"
		}
		emitKind = "crs_fuzz_stagnation"
		emitSummary = fmt.Sprintf("session=%s stagnation_sec=%.1f count=%d corpus=%s%s %s", sessionID, stag.StagnationSeconds, len(sess.stagnationEvents), stag.CorpusDir, cmpHint, actionDirective)
		emitPayload = stag

	default:
		// Telemetry / status update
		tel := sess.latestTelemetry
		if tel == nil {
			tel = &FuzzTelemetry{SessionID: sessionID}
			sess.latestTelemetry = tel
		}
		if v, ok := evt["is_running"].(bool); ok {
			tel.IsRunning = v
		}
		if v, ok := evt["total_execs"].(float64); ok {
			tel.TotalExecs = int64(v)
		}
		if v, ok := evt["execs_per_sec"].(float64); ok {
			tel.ExecsPerSec = int(v)
		}
		if v, ok := evt["current_coverage"].(float64); ok {
			tel.CurrentCoverage = int(v)
		}
		if v, ok := evt["bitmap_cvg"].(float64); ok {
			tel.BitmapCvg = v
		}
		if v, ok := evt["peak_features"].(float64); ok {
			tel.PeakFeatures = int(v)
		}
		if v, ok := evt["corpus_count"].(float64); ok {
			tel.CorpusCount = int(v)
		}
		if v, ok := evt["rss_mb"].(float64); ok {
			tel.RSSMB = int(v)
		}
		if v, ok := evt["is_stagnated"].(bool); ok {
			tel.IsStagnated = v
		}
		if v, ok := evt["runtime_seconds"].(float64); ok {
			tel.RuntimeSeconds = v
		}
		if v, ok := evt["seconds_since_new_cov"].(float64); ok {
			tel.SecsSinceNewCov = v
		}
		if v, ok := evt["coverage_rate_per_sec"].(float64); ok {
			tel.CovRatePerSec = v
		}
		if v, ok := evt["seeds_injected"].(float64); ok {
			tel.SeedsInjected = int(v)
		}
		if v, ok := evt["crashes_found"].(float64); ok {
			tel.CrashesFound = int(v)
		}

		// If this is the final summary (has "status": "stopped"), build it and wake planner immediately.
		if status, _ := evt["status"].(string); status == "stopped" {
			tel.IsRunning = false
			summary := &FuzzSessionSummary{
				FuzzTelemetry:       *tel,
				Binary:              sess.binary,
				CorpusDir:           sess.corpusDir,
				Status:              "stopped",
				Crashes:             sess.crashes,
				StagnationEventList: sess.stagnationEvents,
			}
			if ec, ok := evt["exit_code"].(float64); ok {
				ecInt := int(ec)
				summary.ExitCode = &ecInt
			}
			if cp, ok := evt["coverage_progression"].(map[string]any); ok {
				summary.CoverageProgression = cp
			}
			sess.finalSummary = summary
			if emitKind == "" {
				emitKind = "crs_fuzz_stagnation"
				emitSummary = fmt.Sprintf("session=%s stopped execs=%d peak_features=%d crashes=%d", sessionID, tel.TotalExecs, tel.PeakFeatures, len(sess.crashes))
			}
		}
	}

	// Priority event notification: never drop critical crash/stagnation events behind stale telemetry.
	select {
	case sess.eventCh <- evt:
	default:
		if eventType == "CRASH_DETECTED" || eventType == "STAGNATION_EVENT" || emitKind != "" {
			select {
			case <-sess.eventCh:
			default:
			}
			select {
			case sess.eventCh <- evt:
			default:
			}
		}
	}
	suppressed := m.suppressEvents.Load() || sess.suppressEvents.Load()
	var (
		triggerEsc     bool
		escBin         string
		escCorpus      string
		escArtifactDir string
		escStagCount   int
	)
	stagBin := sess.binary
	stagCount := len(sess.stagnationEvents)
	if eventType == "STAGNATION_EVENT" && !suppressed && sess.binary != "" && sess.corpusDir != "" {
		triggerEsc = true
		escBin = sess.binary
		escCorpus = sess.corpusDir
		escArtifactDir = sess.artifactDir
		escStagCount = stagCount
	}
	sess.mu.Unlock()

	if eventType == "STAGNATION_EVENT" {
		m.mu.RLock()
		tid := m.taskID
		m.mu.RUnlock()
		if tid > 0 {
			stagDirective := "ACTION=invoke fuzz_cmp_mutate or forge_concolic_solve_path + fuzz_inject_seed"
			if stagCount >= 3 {
				stagDirective = "ACTION=persistent plateau (rotate engine libfuzzer/aflpp/honggfuzz or pivot harness)"
			}
			stagHost := ""
			if stagBin != "" {
				stagHost = filepath.Base(stagBin)
			}
			tb := GetTaskBlackboard(tid)
			tb.RecordFailure(FailureClassification{
				Class:     FailStalledRepeat,
				Pivots:    []string{"fuzz_cmp_mutate", "forge_concolic_solve_path", "fuzz_inject_seed"},
				Directive: stagDirective,
			})
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            stagHost,
				EndpointPattern: sessionID,
				ToolName:        "fuzz_manager",
				Class:           FailStalledRepeat,
				Success:         false,
				Technique:       "fuzzer_plateau",
				Directive:       stagDirective,
				ErrorSample:     emitSummary,
			})
		}
	}
	if !suppressed && cb != nil && emitKind != "" {
		cb(emitKind, sessionID, emitSummary, emitPayload)
	}
	if triggerEsc {
		m.maybeTriggerPlateauEscape(sess, sessionID, escBin, escCorpus, escArtifactDir, escStagCount)
	}
}

func (m *FuzzManager) plateauStagesLimit() (int, bool) {
	prof := EffectiveCapabilityProfile(m.taskID)
	if prof.IsKnobUnlimited(prof.FuzzPlateauStages) {
		return 0, true
	}
	if prof.FuzzPlateauStages > 0 {
		return prof.FuzzPlateauStages, false
	}
	return 6, false
}

// maybeTriggerPlateauEscape autonomously launches bounded CMP/dictionary mutation (Stage 1),
// symbolic Driller path-frontier exploration (Stage 2), and grammar corpus re-seeding (Stage 3+)
// on STAGNATION_EVENT, feeding witnesses straight into FuzzManager.InjectSeed without waiting for LLM polling.
func (m *FuzzManager) maybeTriggerPlateauEscape(sess *managedFuzzSession, sessionID, binaryPath, corpusDir, artifactDir string, stagCount int) {
	if m == nil || sess == nil || !sess.isRunning() || binaryPath == "" || corpusDir == "" {
		return
	}
	maxStages, unlimitedStages := m.plateauStagesLimit()
	if !unlimitedStages && stagCount > maxStages {
		return
	}
	stallCutoff := EffectiveCapabilityProfile(m.taskID).Protection.UnlimitedStallCutoff
	if stallCutoff <= 0 {
		stallCutoff = 4
	}
	if unlimitedStages && int(sess.zeroYieldPlateaus.Load()) >= stallCutoff {
		return
	}
	nowUnix := time.Now().Unix()
	prev := sess.lastPlateauAt.Load()
	if nowUnix-prev < 10 {
		return
	}
	if !sess.plateauInFlight.CompareAndSwap(false, true) {
		return
	}
	sess.lastPlateauAt.Store(nowUnix)

	go func() {
		defer sess.plateauInFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		workRoot := artifactDir
		if workRoot == "" {
			workRoot = filepath.Dir(corpusDir)
		}
		injected := 0

		// Stage 1: CMP trace / dictionary-guided mutation on latest corpus seed
		var seedPath string
		if entries, err := os.ReadDir(corpusDir); err == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					seedPath = filepath.Join(corpusDir, ent.Name())
					break
				}
			}
		}
		if seedPath == "" {
			seedPath = filepath.Join(workRoot, "seed_plateau_init.bin")
			_ = os.WriteFile(seedPath, make([]byte, 64), 0o644)
		}
		cmpLog := filepath.Join(workRoot, "cmp_trace.log")
		if _, stErr := os.Stat(cmpLog); stErr != nil {
			altLog := filepath.Join(corpusDir, "cmp_trace.log")
			if st2, err2 := os.Stat(altLog); err2 == nil && st2.Size() > 0 {
				cmpLog = altLog
			}
		}
		if st, err := os.Stat(cmpLog); err == nil && st.Size() > 0 {
			cmpOutDir := filepath.Join(workRoot, "auto_cmp_mutated")
			cmpScript := resolveSkillScript("skills", "fuzz-brain", "scripts", "cmp_directed_mutator.py")
			useWSL := runtime.GOOS == "windows" && !sandbox.ActiveRunner().IsRemote() && isELFBinary(binaryPath)
			s1Prog := resolvePythonBin()
			s1Args := []string{cmpScript, "--seed", seedPath, "--trace-log", cmpLog, "--out-dir", cmpOutDir}
			s1Work := workRoot
			if useWSL {
				s1Prog = "wsl"
				s1Args = []string{"-e", "python3", toWSLPath(cmpScript), "--seed", toWSLPath(seedPath), "--trace-log", toWSLPath(cmpLog), "--out-dir", toWSLPath(cmpOutDir)}
				s1Work = ""
			}
			if out, cerr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    s1Prog,
				Args:       s1Args,
				WorkingDir: s1Work,
				Timeout:    15 * time.Second,
			}); cerr == nil && out != nil {
				if ents, rerr := os.ReadDir(cmpOutDir); rerr == nil {
					for _, e := range ents {
						if e.IsDir() || strings.HasSuffix(e.Name(), ".json") {
							continue
						}
						if raw, ferr := os.ReadFile(filepath.Join(cmpOutDir, e.Name())); ferr == nil && len(raw) > 0 {
							if _, ierr := m.InjectSeed(sessionID, raw, "auto_cmp_plateau"); ierr == nil {
								injected++
							}
						}
					}
				}
			}
		}

		// Stage 2: Concolic / Driller path solver on persistent stagnation (or if Stage 1 produced 0 new seeds)
		if stagCount >= 2 || injected == 0 {
			drillerOut := filepath.Join(workRoot, "auto_driller_seeds")
			concolicScript := resolveSkillScript("skills", "forge", "scripts", "concolic_engine.py")
			useWSL := runtime.GOOS == "windows" && !sandbox.ActiveRunner().IsRemote() && isELFBinary(binaryPath)
			cProg := resolvePythonBin()
			var cArgs []string
			if useWSL {
				cProg = "wsl"
				cArgs = []string{
					"-e", "python3", toWSLPath(concolicScript),
					"--binary", toWSLPath(binaryPath),
					"--corpus-dir", toWSLPath(corpusDir),
					"--out-dir", toWSLPath(drillerOut),
					"--max-seeds", "4", "--timeout", "18",
				}
			} else {
				cArgs = []string{concolicScript, "--binary", binaryPath, "--corpus-dir", corpusDir, "--out-dir", drillerOut, "--max-seeds", "4", "--timeout", "18"}
			}
			if res, derr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    cProg,
				Args:       cArgs,
				WorkingDir: workRoot,
				Timeout:    22 * time.Second,
			}); derr == nil && res != nil {
				if ents, rerr := os.ReadDir(drillerOut); rerr == nil {
					for _, e := range ents {
						if e.IsDir() || strings.HasSuffix(e.Name(), ".json") {
							continue
						}
						if raw, ferr := os.ReadFile(filepath.Join(drillerOut, e.Name())); ferr == nil && len(raw) > 0 {
							if _, ierr := m.InjectSeed(sessionID, raw, "auto_driller_angr"); ierr == nil {
								injected++
							} else if m.taskID > 0 {
								if rt := PeekTaskCRSRuntime(m.taskID); rt != nil {
									rt.QueueBinarySeed(CRSSeedPayload{
										Kind:      "binary",
										SinkClass: "CONCOLIC_BRANCH",
										RawBytes:  raw,
										Source:    "auto_driller_angr",
									})
								}
							}
						}
					}
				}
			}
		}

		// Stage 3+: Grammar-structured corpus synthesis (JSON/XML/TLV/HTTP) up to FuzzPlateauStages
		if (unlimitedStages || maxStages >= 3) && (stagCount >= 3 || injected == 0) {
			grammars := []string{"json", "xml", "tlv", "http", "sql", "binary"}
			gKind := grammars[(stagCount-1)%len(grammars)]
			grammarOut := filepath.Join(workRoot, fmt.Sprintf("auto_grammar_%s_%d", gKind, stagCount))
			grammarScript := resolveSkillScript("skills", "fuzz-brain", "scripts", "grammar_engine.py")
			if grammarScript != "" {
				useWSL := runtime.GOOS == "windows" && !sandbox.ActiveRunner().IsRemote() && isELFBinary(binaryPath)
				gProg := resolvePythonBin()
				gArgs := []string{grammarScript, "--grammar", gKind, "--count", "6", "--out-dir", grammarOut}
				if useWSL {
					gProg = "wsl"
					gArgs = []string{"-e", "python3", toWSLPath(grammarScript), "--grammar", gKind, "--count", "6", "--out-dir", toWSLPath(grammarOut)}
				}
				if res, gerr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
					Program:    gProg,
					Args:       gArgs,
					WorkingDir: workRoot,
					Timeout:    15 * time.Second,
				}); gerr == nil && res != nil {
					if ents, rerr := os.ReadDir(grammarOut); rerr == nil {
						for _, e := range ents {
							if e.IsDir() {
								continue
							}
							if raw, ferr := os.ReadFile(filepath.Join(grammarOut, e.Name())); ferr == nil && len(raw) > 0 {
								if _, ierr := m.InjectSeed(sessionID, raw, "auto_grammar_"+gKind); ierr == nil {
									injected++
								}
							}
						}
					}
				}
			}
		}
		if injected == 0 {
			sess.zeroYieldPlateaus.Add(1)
		} else {
			sess.zeroYieldPlateaus.Store(0)
		}
	}()
}

// SessionBinary returns the binary path associated with sessionID if present.
func (m *FuzzManager) SessionBinary(sessionID string) string {
	if m == nil || sessionID == "" {
		return ""
	}
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok || sess == nil {
		return ""
	}
	sess.mu.Lock()
	bin := sess.binary
	sess.mu.Unlock()
	return bin
}

// GetStatus returns the latest telemetry for a session.
func (m *FuzzManager) GetStatus(sessionID string) (*FuzzTelemetry, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.latestTelemetry == nil {
		return &FuzzTelemetry{SessionID: sessionID}, nil
	}

	telCopy := *sess.latestTelemetry
	telCopy.RuntimeSeconds = time.Since(sess.started).Seconds()

	return &telCopy, nil
}

// GetCrashes returns all crashes detected so far for a session.
func (m *FuzzManager) GetCrashes(sessionID string) ([]FuzzCrash, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out := make([]FuzzCrash, len(sess.crashes))
	copy(out, sess.crashes)
	return out, nil
}

// GetStagnationEvents returns all stagnation events for a session.
func (m *FuzzManager) GetStagnationEvents(sessionID string) ([]FuzzStagnation, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out := make([]FuzzStagnation, len(sess.stagnationEvents))
	copy(out, sess.stagnationEvents)
	return out, nil
}

// InjectSeed writes a seed into the active corpus of a running session.
func (m *FuzzManager) InjectSeed(sessionID string, seedData []byte, label string) (map[string]any, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}

	if !sess.isRunning() {
		return nil, fmt.Errorf("session %q is not running", sessionID)
	}

	// Write the seed directly into the corpus directory
	corpusDir := sess.corpusDir
	if err := os.MkdirAll(corpusDir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create corpus dir: %w", err)
	}

	seedHash := fmt.Sprintf("%x", seedData)
	if len(seedHash) > 16 {
		seedHash = seedHash[:16]
	}
	seedName := fmt.Sprintf("seed_injected_%s_%d", seedHash, time.Now().UnixNano())
	seedPath := filepath.Join(corpusDir, seedName)

	if err := os.WriteFile(seedPath, seedData, 0o644); err != nil {
		return nil, fmt.Errorf("failed to write seed: %w", err)
	}
	markerPath := filepath.Join(corpusDir, ".artex_seed_injected")
	_ = os.WriteFile(markerPath, []byte(fmt.Sprintf("%d|%s\n", time.Now().UnixNano(), label)), 0o644)

	sess.mu.Lock()
	var injectedIdx int
	engLow := strings.ToLower(sess.engine)
	artDir := sess.artifactDir
	if sess.latestTelemetry != nil {
		injectedIdx = sess.latestTelemetry.SeedsInjected
		sess.latestTelemetry.SeedsInjected++
	}
	sess.mu.Unlock()

	aflSyncPath := ""
	if artDir == "" && corpusDir != "" {
		absCorpus, aerr := filepath.Abs(corpusDir)
		if aerr != nil {
			absCorpus = corpusDir
		}
		artDir = filepath.Join(absCorpus, "artifacts")
	}
	if artDir != "" && (engLow == "afl" || engLow == "afl++" || engLow == "aflpp") {
		syncQueue := filepath.Join(artDir, "afl_findings", "artex_injected", "queue")
		if err := os.MkdirAll(syncQueue, 0o755); err == nil {
			aflSyncPath = filepath.Join(syncQueue, fmt.Sprintf("id:%06d,src:artex_%s", injectedIdx%999999, seedHash))
			_ = os.WriteFile(aflSyncPath, seedData, 0o644)
		}
	}

	return map[string]any{
		"status":        "injected",
		"session_id":    sessionID,
		"seed_path":     seedPath,
		"afl_sync_path": aflSyncPath,
		"seed_size":     len(seedData),
		"label":         label,
	}, nil
}

// StopSession gracefully terminates a fuzzing session.
func (m *FuzzManager) StopSession(sessionID string) (*FuzzSessionSummary, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}

	// Cancel the context & close stream → terminates runner subprocess
	sess.mu.Lock()
	cancel := sess.cancel
	st := sess.stream
	done := sess.done
	sess.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if st != nil {
		_ = st.Close()
		if done != nil {
			select {
			case <-done:
			case <-time.After(15 * time.Second):
			}
		}
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	summary := sess.finalSummary
	if summary == nil {
		tel := sess.latestTelemetry
		if tel == nil {
			tel = &FuzzTelemetry{SessionID: sessionID}
		}
		tel.IsRunning = false
		tel.RuntimeSeconds = time.Since(sess.started).Seconds()
		summary = &FuzzSessionSummary{
			FuzzTelemetry:       *tel,
			Binary:              sess.binary,
			CorpusDir:           sess.corpusDir,
			Status:              "stopped",
			Crashes:             sess.crashes,
			StagnationEventList: sess.stagnationEvents,
		}
	}

	m.removeSession(sessionID)
	return summary, nil
}

// StopAll gracefully stops every active fuzzing session managed by this FuzzManager.
func (m *FuzzManager) StopAll() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.RUnlock()

	for _, id := range ids {
		m.mu.RLock()
		if s, ok := m.sessions[id]; ok {
			s.suppressEvents.Store(true)
		}
		m.mu.RUnlock()
		_, _ = m.StopSession(id)
	}
}

// ListSessions returns metadata for all active sessions.
func (m *FuzzManager) ListSessions() []FuzzTelemetry {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]FuzzTelemetry, 0, len(m.sessions))
	for _, sess := range m.sessions {
		sess.mu.Lock()
		if sess.latestTelemetry != nil {
			tel := *sess.latestTelemetry
			tel.RuntimeSeconds = time.Since(sess.started).Seconds()
			out = append(out, tel)
		}
		sess.mu.Unlock()
	}
	return out
}

func (m *FuzzManager) removeSession(sessionID string) {
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

// ─── Helpers ─────────────────────────────────────────────────────────────

func strVal(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func floatVal(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	return v
}
