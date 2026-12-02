package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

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
	Event              string         `json:"event"`
	StagnationSeconds  float64        `json:"stagnation_seconds"`
	LastCoverage       map[string]any `json:"last_coverage"`
	CorpusDir          string         `json:"corpus_dir"`
	Timestamp          string         `json:"timestamp"`
}

// FuzzSessionSummary is the final summary from a stopped session.
type FuzzSessionSummary struct {
	FuzzTelemetry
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

	cmd     *exec.Cmd
	cancel  context.CancelFunc
	started time.Time

	// Latest telemetry, populated from subprocess JSON events
	latestTelemetry  *FuzzTelemetry
	crashes          []FuzzCrash
	stagnationEvents []FuzzStagnation
	finalSummary     *FuzzSessionSummary

	// Channel for event notifications (crashes, stagnation)
	eventCh chan map[string]any
	done    chan struct{}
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
	mu       sync.RWMutex
	sessions map[string]*managedFuzzSession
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
	cmdArgs := []string{
		scriptPath, "oneshot",
		"--binary", binary,
		"--corpus", corpusDir,
		"--engine", engine,
		"--session-id", sessionID,
	}
	if dictPath != "" {
		cmdArgs = append(cmdArgs, "--dict", dictPath)
	}
	if maxTime > 0 {
		cmdArgs = append(cmdArgs, "--max-time", fmt.Sprintf("%d", maxTime))
	}
	if plateauSec > 0 {
		cmdArgs = append(cmdArgs, "--plateau-timeout", fmt.Sprintf("%d", plateauSec))
	}
	if artifactDir != "" {
		cmdArgs = append(cmdArgs, "--artifact-dir", artifactDir)
	}
	if len(extraArgs) > 0 {
		cmdArgs = append(cmdArgs, extraArgs...)
	}

	sess.cmd = sandbox.CommandContext(daemonCtx, resolvePythonBin(), cmdArgs...)
	stdout, err := sess.cmd.StdoutPipe()
	if err != nil {
		cancel()
		m.removeSession(sessionID)
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	sess.cmd.Stderr = os.Stderr // let daemon stderr pass through for debugging

	if err := sess.cmd.Start(); err != nil {
		cancel()
		m.removeSession(sessionID)
		return nil, fmt.Errorf("failed to start fuzz daemon: %w", err)
	}

	sess.mu.Lock()
	sess.latestTelemetry.PID = sess.cmd.Process.Pid
	sess.mu.Unlock()

	// Background goroutine: read streaming JSON events from daemon stdout
	go func() {
		defer close(sess.done)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024) // 1MB line buffer for large traces
		for scanner.Scan() {
			line := scanner.Bytes()
			var evt map[string]any
			if err := json.Unmarshal(line, &evt); err != nil {
				continue
			}
			m.processEvent(sessionID, evt)
		}
		// Process has ended — wait for exit
		_ = sess.cmd.Wait()
	}()

	return sess.latestTelemetry, nil
}

// processEvent handles a JSON event from the daemon subprocess.
func (m *FuzzManager) processEvent(sessionID string, evt map[string]any) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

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
		sess.crashes = append(sess.crashes, crash)
		if sess.latestTelemetry != nil {
			sess.latestTelemetry.CrashesFound = len(sess.crashes)
		}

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

		// If this is the final summary (has "status": "stopped"), build it
		if status, _ := evt["status"].(string); status == "stopped" {
			tel.IsRunning = false
			summary := &FuzzSessionSummary{
				FuzzTelemetry:       *tel,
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
		}
	}

	// Non-blocking event notification
	select {
	case sess.eventCh <- evt:
	default:
	}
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

	tel := sess.latestTelemetry
	if tel == nil {
		return &FuzzTelemetry{SessionID: sessionID}, nil
	}

	// Update runtime
	tel.RuntimeSeconds = time.Since(sess.started).Seconds()

	return tel, nil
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

	sess.mu.Lock()
	if sess.latestTelemetry != nil {
		sess.latestTelemetry.SeedsInjected++
	}
	sess.mu.Unlock()

	return map[string]any{
		"status":     "injected",
		"session_id": sessionID,
		"seed_path":  seedPath,
		"seed_size":  len(seedData),
		"label":      label,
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

	// Cancel the context → kills the subprocess
	sess.cancel()

	// Wait for the reader goroutine to finish (with timeout)
	select {
	case <-sess.done:
	case <-time.After(15 * time.Second):
		// Force kill if still alive
		if sess.cmd != nil && sess.cmd.Process != nil {
			_ = sess.cmd.Process.Kill()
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
