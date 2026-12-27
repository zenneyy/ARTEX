package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
)

// ─── API FuzzBrain Telemetry & Anomaly Types ──────────────────────────────

// APIFuzzTelemetry holds a live snapshot from an active API fuzzing campaign.
type APIFuzzTelemetry struct {
	SessionID            string  `json:"session_id"`
	IsRunning            bool    `json:"is_running"`
	BaseURL              string  `json:"base_url"`
	TotalRequests        int64   `json:"total_requests"`
	ReqPerSec            float64 `json:"rps"`
	UniqueResponseShapes int     `json:"unique_shapes"`
	EndpointsTested      int     `json:"endpoints_tested"`
	EndpointsTotal       int     `json:"endpoints_total"`
	ParamMutations       int64   `json:"param_mutations"`
	AnomaliesFound       int     `json:"anomalies_found"`
	SeedsInjected        int     `json:"seeds_injected"`
	IsStagnated          bool    `json:"is_stagnated"`
	RuntimeSeconds       float64 `json:"runtime_seconds"`
	Status               string  `json:"status,omitempty"`
}

// APIFuzzAnomaly represents a deduplicated candidate security finding discovered by API FuzzBrain.
type APIFuzzAnomaly struct {
	ID               string              `json:"id"`
	DedupKey         string              `json:"dedup_key"`
	OracleType       string              `json:"oracle_type"`
	Severity         string              `json:"severity"`
	EndpointID       string              `json:"endpoint_id"`
	Method           string              `json:"method"`
	URL              string              `json:"url"`
	Path             string              `json:"path"`
	Protocol         string              `json:"protocol,omitempty"`
	SessionRole      string              `json:"session_role"`
	MutatedParam     string              `json:"mutated_param,omitempty"`
	MutatedValue     string              `json:"mutated_value,omitempty"`
	RequestHeaders   map[string]string   `json:"request_headers,omitempty"`
	RequestBody      any                 `json:"request_body,omitempty"`
	RawBodyTemplate  string              `json:"raw_body_template,omitempty"`
	ProtoFields      []apiProtoFieldSpec `json:"proto_fields,omitempty"`
	Status           int                 `json:"status"`
	BaselineStatus   int                 `json:"baseline_status"`
	LatencyMs        int64               `json:"latency_ms"`
	Evidence         string              `json:"evidence"`
	ValidationMarker string              `json:"validation_marker,omitempty"`
	BodyExcerpt      string              `json:"body_excerpt"`
	Verified         bool                `json:"verified"`
	Occurrences      int                 `json:"occurrences"`
	OwnerMarkers     []string            `json:"owner_markers,omitempty"`
	Timestamp        string              `json:"timestamp"`
}

// APIFuzzStagnation records a coverage plateau notification from api_fuzz_brain.py.
type APIFuzzStagnation struct {
	Event             string         `json:"event"`
	StagnationSeconds float64        `json:"stagnation_seconds"`
	LastCoverage      map[string]any `json:"last_coverage"`
	Timestamp         string         `json:"timestamp"`
}

// APIFuzzSummary is the final summary produced when a campaign completes or stops.
type APIFuzzSummary struct {
	APIFuzzTelemetry
	Anomalies        []APIFuzzAnomaly    `json:"anomalies"`
	StagnationEvents []APIFuzzStagnation `json:"stagnation_events,omitempty"`
}

// APIFuzzStartRequest configures an asynchronous API FuzzBrain campaign.
type APIFuzzStartRequest struct {
	SessionID        string
	TaskID           int64
	RunDir           string
	HarnessPath      string
	BaseURL          string
	MaxRequests      int
	MaxTimeSec       int
	PlateauSec       int
	Workers          int
	RPSLimit         float64
	DryRun           bool
	RouteThroughBurp *bool
	AllowDestructive bool
	DisableRace      bool
}

// APIFuzzAuthFunc enforces ScopeEngine/BountyScopePolicy, SSRF DNS/IP rules, dry-run, and program RPS on every probe.
type APIFuzzAuthFunc func(ctx context.Context, method, fullURL string) (allowed bool, release func(), reason string)

// APIFuzzOASTFunc provisions and polls per-probe out-of-band HTTP callbacks via port_oast / listener.
type APIFuzzOASTFunc func(ctx context.Context, tag string) (callbackURL string, pollFn func(wait time.Duration) bool)

type apiProtoFieldSpec struct {
	Name     string `json:"name"`
	FieldNum int    `json:"field_num"`
	WireType string `json:"wire_type"`
	Type     string `json:"type"`
}

type apiBrainProbe struct {
	ProbeID              string              `json:"probe_id"`
	EndpointID           string              `json:"endpoint_id"`
	Method               string              `json:"method"`
	Path                 string              `json:"path"`
	Protocol             string              `json:"protocol,omitempty"`
	Headers              map[string]string   `json:"headers"`
	Query                map[string]any      `json:"query"`
	Body                 any                 `json:"body"`
	RawBodyTemplate      string              `json:"raw_body_template,omitempty"`
	ProtoFields          []apiProtoFieldSpec `json:"proto_fields,omitempty"`
	ExpectedResponseKeys []string            `json:"expected_response_keys,omitempty"`
	SessionRole          string              `json:"session_role"`
	OracleHint           string              `json:"oracle_hint"`
	MutatedParam         string              `json:"mutated_param"`
	MutatedToken         string              `json:"mutated_token"`
	IsBolaReplay         bool                `json:"is_bola_replay"`
	CreatedByRole        string              `json:"created_by_role"`
	OwnerMarkers         []string            `json:"owner_markers"`
	FollowupGetPath      string              `json:"followup_get_path"`
	RetryCount           int                 `json:"retry_count,omitempty"`
	AuthRetryCount       int                 `json:"auth_retry_count,omitempty"`
	WAFRetryCount        int                 `json:"waf_retry_count,omitempty"`
	RateRetryCount       int                 `json:"rate_retry_count,omitempty"`
	SchemaRetryCount     int                 `json:"schema_retry_count,omitempty"`
}

type apiOwnerRecord struct {
	EndpointID   string
	OwnerRole    string
	OwnerMarkers []string
	OwnerBody    string
	AnonStatus   int
}

type managedAPIFuzzSession struct {
	mu      sync.Mutex
	writeMu sync.Mutex

	sessionID        string
	taskID           int64
	runDir           string
	baseURL          string
	harnessPath      string
	proxyURL         string
	dryRun           bool
	allowDestructive bool
	allowRace        bool
	insecureTLS      bool

	authFn APIFuzzAuthFunc
	oastFn APIFuzzOASTFunc

	anonClient *http.Client
	stream     sandbox.StreamHandle
	cancel     context.CancelFunc
	started    time.Time

	telemetry       APIFuzzTelemetry
	anomalies       []APIFuzzAnomaly
	anomalyByDedup  map[string]int
	stagnations     []APIFuzzStagnation
	baselineByEP    map[string]int
	baselineBodies  map[string]string
	ownerByPath     map[string]*apiOwnerRecord
	anonBlocked         map[string]bool
	authFailsByRole     map[string]int
	lastAuthRefreshUnix map[string]int64
	consecWAFBlocks     atomic.Int64

	queueMu        sync.Mutex
	probeQueue     []apiBrainProbe
	probeWake      chan struct{}
	probeClosed    bool
	done           chan struct{}
	closed         atomic.Bool
	suppressEvents atomic.Bool
	adaptiveDelayMs atomic.Int64
	droppedProbes  atomic.Int64
}

const maxAPIFuzzQueueCap = 4096

func isHighPriorityOracle(hint string) bool {
	return hint == "validation_solved" || hint == "adaptive_schema_repair" || hint == "bfla_role_escalation" || strings.HasPrefix(hint, "post_auth_refresh") || strings.Contains(hint, "dag")
}

func apiProbePriority(hint string) int {
	switch {
	case hint == "validation_solved" || hint == "adaptive_schema_repair" || hint == "bfla_role_escalation" || strings.HasPrefix(hint, "post_auth_refresh") || hint == "injected_seed":
		return 3
	case strings.Contains(hint, "dag") || strings.HasPrefix(hint, "bola_") || strings.Contains(hint, "waf_bypass"):
		return 2
	case hint == "stagnation_escape_ct_diff":
		return 0
	default:
		return 1
	}
}

func (s *managedAPIFuzzSession) enqueueProbe(p apiBrainProbe) {
	s.queueMu.Lock()
	if !s.probeClosed {
		pPrio := apiProbePriority(p.OracleHint)
		if len(s.probeQueue) >= maxAPIFuzzQueueCap {
			minIdx := 0
			minPrio := apiProbePriority(s.probeQueue[0].OracleHint)
			for i := 1; i < len(s.probeQueue); i++ {
				pr := apiProbePriority(s.probeQueue[i].OracleHint)
				if pr < minPrio {
					minPrio = pr
					minIdx = i
				}
			}
			if pPrio < minPrio || (pPrio == minPrio && pPrio < 2) {
				s.droppedProbes.Add(1)
				s.queueMu.Unlock()
				return
			}
			s.probeQueue = append(s.probeQueue[:minIdx], s.probeQueue[minIdx+1:]...)
		}
		if pPrio >= 3 || isHighPriorityOracle(p.OracleHint) {
			s.probeQueue = append([]apiBrainProbe{p}, s.probeQueue...)
		} else if pPrio == 2 {
			insertAt := len(s.probeQueue)
			for i := range s.probeQueue {
				if apiProbePriority(s.probeQueue[i].OracleHint) < 2 {
					insertAt = i
					break
				}
			}
			s.probeQueue = append(s.probeQueue, apiBrainProbe{})
			copy(s.probeQueue[insertAt+1:], s.probeQueue[insertAt:])
			s.probeQueue[insertAt] = p
		} else {
			s.probeQueue = append(s.probeQueue, p)
		}
	}
	s.queueMu.Unlock()
	select {
	case s.probeWake <- struct{}{}:
	default:
	}
}

func (s *managedAPIFuzzSession) closeProbeQueue() {
	s.queueMu.Lock()
	s.probeClosed = true
	s.queueMu.Unlock()
	select {
	case s.probeWake <- struct{}{}:
	default:
	}
}

func (s *managedAPIFuzzSession) dequeueProbe(ctx context.Context) (apiBrainProbe, bool) {
	for {
		s.queueMu.Lock()
		if len(s.probeQueue) > 0 {
			p := s.probeQueue[0]
			s.probeQueue[0] = apiBrainProbe{}
			s.probeQueue = s.probeQueue[1:]
			if len(s.probeQueue) == 0 {
				s.probeQueue = nil
			} else {
				select {
				case s.probeWake <- struct{}{}:
				default:
				}
			}
			s.queueMu.Unlock()
			return p, true
		}
		if s.probeClosed {
			s.queueMu.Unlock()
			return apiBrainProbe{}, false
		}
		s.queueMu.Unlock()

		select {
		case <-ctx.Done():
			return apiBrainProbe{}, false
		case <-s.probeWake:
		}
	}
}

func (s *managedAPIFuzzSession) isRunning() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// ─── APIFuzzManager ──────────────────────────────────────────────────────

// APIFuzzManager supervises continuous stateful API fuzzing campaigns, coordinating
// the runner-confined Python brain over StartStream with Control-Plane SSRF-guarded HTTP execution.
type APIFuzzManager struct {
	mu             sync.RWMutex
	sessions       map[string]*managedAPIFuzzSession
	stopped        map[string]*managedAPIFuzzSession
	suppressEvents atomic.Bool
	eventCb        func(kind, sessionID, summary string)
	primitiveCb    func(p Primitive, promote bool)
}

// SetEventCallback attaches a real-time wakeup callback fired on new anomalies or stagnation.
func (m *APIFuzzManager) SetEventCallback(fn func(kind, sessionID, summary string)) {
	m.mu.Lock()
	m.eventCb = fn
	m.mu.Unlock()
}

// SetPrimitiveCallback attaches a TaskBlackboard/PrimitiveGraph dual-write hook for confirmed API oracle hits.
func (m *APIFuzzManager) SetPrimitiveCallback(fn func(p Primitive, promote bool)) {
	m.mu.Lock()
	m.primitiveCb = fn
	m.mu.Unlock()
}

// SuppressEvents disables event wakeups while pausing or tearing down API fuzz daemons.
func (m *APIFuzzManager) SuppressEvents(suppress bool) {
	m.suppressEvents.Store(suppress)
	m.mu.RLock()
	for _, s := range m.sessions {
		s.suppressEvents.Store(suppress)
	}
	m.mu.RUnlock()
}

// NewAPIFuzzManager constructs a task-scoped APIFuzzManager.
func NewAPIFuzzManager() *APIFuzzManager {
	return &APIFuzzManager{
		sessions: make(map[string]*managedAPIFuzzSession),
		stopped:  make(map[string]*managedAPIFuzzSession),
	}
}

func (m *APIFuzzManager) lookupSession(sessionID string) (*managedAPIFuzzSession, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s, ok := m.sessions[sessionID]; ok {
		return s, true
	}
	if s, ok := m.stopped[sessionID]; ok {
		return s, true
	}
	return nil, false
}

var (
	reAPI5xxLeak = regexp.MustCompile(`(?i)(SQL syntax|SQLSTATE\[|PSQLException|ORA-\d{5}|pg_query\(|mysql_fetch|You have an error in your SQL|HibernateException|freemarker\.template|TemplateSyntaxError|Traceback \(most recent call|NullPointerException|System\.NullReferenceException|unterminated quoted string|Fatal error:.*on line \d+)`)
	reAPISecret  = regexp.MustCompile(`(-----BEGIN [A-Z ]*PRIVATE KEY-----|A(?:KI|SI)A[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})`)
	reDestructivePath = regexp.MustCompile(`(?i)(?:^|/)(?:logout|signout|auth/logout|account/delete|billing/charge)(?:/|$)`)
	reAPIHexNorm      = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,}`)
)

// StartSession launches a background API FuzzBrain campaign bound to CRSRuntime lifetime.
func (m *APIFuzzManager) StartSession(
	ctx context.Context,
	req APIFuzzStartRequest,
	authFn APIFuzzAuthFunc,
	oastFn APIFuzzOASTFunc,
) (*APIFuzzTelemetry, error) {
	if strings.TrimSpace(req.SessionID) == "" {
		req.SessionID = "apifuzz_" + randomHex(4)
	}
	if strings.TrimSpace(req.HarnessPath) == "" {
		return nil, fmt.Errorf("harness_path is required")
	}
	if _, err := os.Stat(req.HarnessPath); err != nil {
		return nil, fmt.Errorf("harness_path inaccessible: %w", err)
	}

	rawHarness, err := os.ReadFile(req.HarnessPath)
	if err != nil {
		return nil, fmt.Errorf("read harness_path: %w", err)
	}
	var harnessDoc struct {
		BaseURL string `json:"base_url"`
		Targets []any  `json:"targets"`
	}
	_ = json.Unmarshal(rawHarness, &harnessDoc)
	baseURL := strings.TrimSpace(req.BaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(harnessDoc.BaseURL)
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("base_url missing in request and harness")
	}

	if req.MaxRequests <= 0 {
		dyn := len(harnessDoc.Targets) * 40
		if dyn < 1000 {
			dyn = 1000
		}
		req.MaxRequests = dyn
	}
	capStartProf := EffectiveCapabilityProfile(req.TaskID)
	if req.MaxTimeSec <= 0 {
		baseSec := 600
		if capStartProf.Level >= 13 {
			baseSec = 900
		}
		scaledDur := ResolveStealthExecTimeout(ctx, time.Duration(baseSec)*time.Second, capStartProf, req.MaxRequests)
		req.MaxTimeSec = int(math.Ceil(scaledDur.Seconds()))
		if req.MaxTimeSec < baseSec {
			req.MaxTimeSec = baseSec
		}
	}
	if req.PlateauSec <= 0 {
		req.PlateauSec = 60
		if capStartProf.Level >= 13 {
			req.PlateauSec = 90
		}
		switch capStartProf.StealthMode {
		case db.StealthBalanced:
			if req.PlateauSec < 180 {
				req.PlateauSec = 180
			}
		case db.StealthStrict:
			if req.PlateauSec < 360 {
				req.PlateauSec = 360
			}
		}
	}
	if req.Workers <= 0 {
		req.Workers = 8
	}
	if req.Workers > 32 {
		req.Workers = 32
	}
	if req.RPSLimit <= 0 {
		req.RPSLimit = 20
	}
	if capStartProf.StealthMaxConcurrent > 0 && req.Workers > capStartProf.StealthMaxConcurrent {
		req.Workers = capStartProf.StealthMaxConcurrent
	}
	if capStartProf.StealthMaxRPS > 0 && req.RPSLimit > capStartProf.StealthMaxRPS {
		req.RPSLimit = capStartProf.StealthMaxRPS
	}
	if pp := GetTaskProgramProfile(req.TaskID); pp != nil {
		if pp.MaxConcurrent > 0 && req.Workers > pp.MaxConcurrent {
			req.Workers = pp.MaxConcurrent
		}
		if pp.RPS > 0 && req.RPSLimit > pp.RPS {
			req.RPSLimit = pp.RPS
		}
	}
	if req.Workers < 1 {
		req.Workers = 1
	}
	if req.RPSLimit <= 0 {
		req.RPSLimit = 1
	}

	m.mu.Lock()
	if existing, exists := m.sessions[req.SessionID]; exists && existing.isRunning() {
		m.mu.Unlock()
		return nil, fmt.Errorf("session %q already exists", req.SessionID)
	}
	delete(m.stopped, req.SessionID)

	daemonCtx, cancel := context.WithTimeout(ctx, time.Duration(req.MaxTimeSec)*time.Second)

	scriptPath := resolveSkillScript("skills", "api-fuzz-brain", "scripts", "api_fuzz_brain.py")
	cmdArgs := []string{
		scriptPath, "oneshot",
		"--harness", req.HarnessPath,
		"--session-id", req.SessionID,
		"--max-requests", fmt.Sprintf("%d", req.MaxRequests),
		"--plateau-sec", fmt.Sprintf("%d", req.PlateauSec),
	}

	workDir := filepath.Dir(req.HarnessPath)
	stream, err := sandbox.ActiveRunner().StartStream(daemonCtx, sandbox.ExecRequest{
		Program:    resolvePythonBin(),
		Args:       cmdArgs,
		WorkingDir: workDir,
		Env:        EffectiveCapabilityEnv(req.TaskID),
	})
	if err != nil {
		m.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("start api_fuzz_brain stream: %w", err)
	}

	proxyURL := resolveSessionProxyURL(req.RouteThroughBurp)
	sess := &managedAPIFuzzSession{
		sessionID:        req.SessionID,
		taskID:           req.TaskID,
		runDir:           req.RunDir,
		baseURL:          baseURL,
		harnessPath:      req.HarnessPath,
		proxyURL:         proxyURL,
		dryRun:           req.DryRun,
		allowDestructive: req.AllowDestructive,
		allowRace:        !req.DisableRace,
		authFn:           authFn,
		oastFn:           oastFn,
		anonClient: &http.Client{
			Transport: buildTaskSessionTransport(req.TaskID, proxyURL),
			Jar:       nil,
			Timeout:   15 * time.Second,
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("stopped after 10 redirects")
				}
				if r != nil && r.URL != nil {
					lowLoc := strings.ToLower(r.URL.String())
					if strings.Contains(lowLoc, "artex-redirect.invalid") || strings.Contains(lowLoc, "//evil.artex") {
						return http.ErrUseLastResponse
					}
					if authFn != nil {
						allowed, rel, reason := authFn(r.Context(), r.Method, r.URL.String())
						if rel != nil {
							rel()
						}
						if !allowed {
							return fmt.Errorf("redirect blocked by policy: %s", reason)
						}
					}
				}
				return nil
			},
		},
		stream:  stream,
		cancel:  cancel,
		started: time.Now(),
		telemetry: APIFuzzTelemetry{
			SessionID:      req.SessionID,
			IsRunning:      true,
			BaseURL:        baseURL,
			EndpointsTotal: len(harnessDoc.Targets),
			Status:         "running",
		},
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:         make(map[string]bool),
		authFailsByRole:     make(map[string]int),
		lastAuthRefreshUnix: make(map[string]int64),
		probeWake:           make(chan struct{}, 1),
		done:            make(chan struct{}),
	}
	m.sessions[req.SessionID] = sess
	m.mu.Unlock()

	go m.superviseSession(daemonCtx, sess, req.Workers, req.RPSLimit)

	sess.mu.Lock()
	telCopy := sess.telemetry
	sess.mu.Unlock()
	return &telCopy, nil
}

func (m *APIFuzzManager) superviseSession(ctx context.Context, sess *managedAPIFuzzSession, workers int, rps float64) {
	defer func() {
		sess.closed.Store(true)
		close(sess.done)
		_ = sess.stream.Close()
		sess.mu.Lock()
		sess.telemetry.IsRunning = false
		if sess.telemetry.Status == "running" {
			sess.telemetry.Status = "stopped"
		}
		sess.telemetry.RuntimeSeconds = time.Since(sess.started).Seconds()
		reqs := sess.telemetry.TotalRequests
		shapes := sess.telemetry.UniqueResponseShapes
		anomCount := len(sess.anomalies)
		suppressed := m.suppressEvents.Load() || sess.suppressEvents.Load()
		sess.mu.Unlock()
		if !suppressed {
			m.mu.RLock()
			cb := m.eventCb
			m.mu.RUnlock()
			if cb != nil {
				cb("crs_api_stagnation", sess.sessionID, fmt.Sprintf("session=%s stopped requests=%d unique_shapes=%d anomalies=%d", sess.sessionID, reqs, shapes, anomCount))
			}
		}
	}()

	sendToBrain := func(msg map[string]any) {
		b, err := json.Marshal(msg)
		if err != nil {
			return
		}
		b = append(b, '\n')
		sess.writeMu.Lock()
		_ = sess.stream.StdinWrite(b)
		sess.writeMu.Unlock()
	}

	// Token-bucket style ticker shared across workers
	interval := time.Duration(float64(time.Second) / rps)
	if interval < 5*time.Millisecond {
		interval = 5 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				probe, ok := sess.dequeueProbe(ctx)
				if !ok {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				if dMs := sess.adaptiveDelayMs.Load(); dMs > 0 {
					t := time.NewTimer(time.Duration(dMs) * time.Millisecond)
					select {
					case <-ctx.Done():
						t.Stop()
						return
					case <-t.C:
					}
				}
				resMsg := m.executeProbe(ctx, sess, probe)
				sendToBrain(resMsg)
			}
		}()
	}

	stdout := sess.stream.StdoutReader()
	if stdout != nil {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 512*1024), 4*1024*1024)
		for scanner.Scan() {
			var evt map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &evt); err != nil {
				continue
			}
			evType, _ := evt["event"].(string)
			switch evType {
			case "PROBES":
				rawBatch, _ := json.Marshal(evt["batch"])
				var batch []apiBrainProbe
				if json.Unmarshal(rawBatch, &batch) == nil {
					for _, p := range batch {
						if ctx.Err() != nil {
							break
						}
						sess.enqueueProbe(p)
					}
				}
			case "STAGNATION_EVENT":
				stag := APIFuzzStagnation{
					Event:             "STAGNATION_EVENT",
					StagnationSeconds: floatVal(evt, "stagnation_seconds"),
					Timestamp:         time.Now().UTC().Format(time.RFC3339),
				}
				if lc, ok := evt["last_coverage"].(map[string]any); ok {
					stag.LastCoverage = lc
				}
				sess.mu.Lock()
				sess.stagnations = append(sess.stagnations, stag)
				sess.telemetry.IsStagnated = true
				shapes := sess.telemetry.UniqueResponseShapes
				epTested := sess.telemetry.EndpointsTested
				suppressed := m.suppressEvents.Load() || sess.suppressEvents.Load()
				sess.mu.Unlock()
				if !suppressed {
					m.mu.RLock()
					cb := m.eventCb
					m.mu.RUnlock()
					if cb != nil {
						cb("crs_api_stagnation", sess.sessionID, fmt.Sprintf("session=%s stagnation_sec=%.1f unique_shapes=%d endpoints_tested=%d", sess.sessionID, stag.StagnationSeconds, shapes, epTested))
					}
				}
			case "TELEMETRY", "BRAIN_DONE":
				sess.mu.Lock()
				if v, ok := evt["unique_shapes"].(float64); ok {
					sess.telemetry.UniqueResponseShapes = int(v)
				}
				if v, ok := evt["endpoints_tested"].(float64); ok {
					sess.telemetry.EndpointsTested = int(v)
				}
				if v, ok := evt["is_stagnated"].(bool); ok {
					sess.telemetry.IsStagnated = v
				}
				sess.telemetry.RuntimeSeconds = time.Since(sess.started).Seconds()
				if evType == "BRAIN_DONE" {
					sess.telemetry.Status = "completed"
				}
				sess.mu.Unlock()
				if evType == "BRAIN_DONE" {
					sess.closeProbeQueue()
					wg.Wait()
					return
				}
			}
		}
	}
	sess.closeProbeQueue()
	wg.Wait()
}

func (m *APIFuzzManager) executeProbe(ctx context.Context, sess *managedAPIFuzzSession, probe apiBrainProbe) map[string]any {
	method := strings.ToUpper(strings.TrimSpace(probe.Method))
	if method == "" {
		method = http.MethodGet
	}
	pathStr := probe.Path
	if !strings.HasPrefix(pathStr, "/") {
		pathStr = "/" + pathStr
	}
	fullURL := sess.baseURL + pathStr
	if len(probe.Query) > 0 {
		if u, err := url.Parse(fullURL); err == nil {
			qv := u.Query()
			for k, v := range probe.Query {
				qv.Set(k, fmt.Sprintf("%v", v))
			}
			u.RawQuery = qv.Encode()
			fullURL = u.String()
		}
	}

	failRes := func(reason string) map[string]any {
		return map[string]any{
			"event":        "RESULT",
			"probe_id":     probe.ProbeID,
			"endpoint_id":  probe.EndpointID,
			"method":       method,
			"path":         pathStr,
			"status":       0,
			"body_excerpt": reason,
		}
	}

	// RoE & Safety Gate on EVERY dynamically synthesized URL/method
	if !sess.allowDestructive && reDestructivePath.MatchString(pathStr) {
		return failRes("blocked sensitive/destructive endpoint")
	}
	if sess.dryRun && !isSafeHTTPMethod(method) {
		return failRes("dry-run blocks state-changing method")
	}
	if sess.authFn != nil {
		allowed, release, reason := sess.authFn(ctx, method, fullURL)
		if !allowed {
			return failRes(reason)
		}
		if release != nil {
			defer release()
		}
		ctx = WithProgramSlotHeld(ctx)
	}

	// Per-identity anti-lockout circuit check (only tracks primary/secondary authenticated roles on non-intentional-BOLA requests)
	sess.mu.Lock()
	if !probe.IsBolaReplay && probe.SessionRole != "" && probe.SessionRole != "anon" {
		if sess.authFailsByRole[probe.SessionRole] >= 8 && strings.Contains(strings.ToLower(pathStr), "login") {
			sess.mu.Unlock()
			return failRes("per-identity anti-lockout triggered")
		}
	}
	sess.mu.Unlock()

	// Optional OAST URL substitution for SSRF/XXE probes
	var oastToken string
	var oastPoll func(time.Duration) bool
	bodyVal := probe.Body
	if sess.oastFn != nil {
		rawB, _ := json.Marshal(probe)
		if bytes.Contains(rawB, []byte("__OAST_URL__")) {
			cbURL, pollFn := sess.oastFn(ctx, "apifuzz-"+probe.ProbeID)
			if cbURL != "" {
				oastToken = cbURL
				oastPoll = pollFn
				replaced := bytes.ReplaceAll(rawB, []byte("__OAST_URL__"), []byte(cbURL))
				var updated apiBrainProbe
				if json.Unmarshal(replaced, &updated) == nil {
					fullURL = strings.ReplaceAll(fullURL, "__OAST_URL__", url.QueryEscape(cbURL))
					probe.Headers = updated.Headers
					bodyVal = updated.Body
				}
			}
		}
	}

	reqCT := headerCI(probe.Headers, "Content-Type")
	if sess.taskID > 0 {
		tb := GetTaskBlackboard(sess.taskID)
		targetHost := extractHostFromRawURL(fullURL)
		if bp := tb.ActiveBypassPolicyForEndpoint(targetHost, pathStr); bp != nil {
			if bp.ContentType != "" && reqCT == "" {
				if probe.Headers == nil {
					probe.Headers = map[string]string{}
				}
				probe.Headers["Content-Type"] = bp.ContentType
				reqCT = bp.ContentType
			}
			if bp.HeaderTrick != "" {
				if hk, hv, ok := strings.Cut(bp.HeaderTrick, ":"); ok {
					if probe.Headers == nil {
						probe.Headers = map[string]string{}
					}
					hk = strings.TrimSpace(hk)
					if _, exists := probe.Headers[hk]; !exists {
						probe.Headers[hk] = strings.TrimSpace(hv)
					}
				}
			}
		}
		hostIntel := tb.QueryHostIntelligence(targetHost, pathStr)
		for _, wb := range hostIntel.WinningBypasses {
			if wb.ContentType != "" && reqCT == "" {
				if probe.Headers == nil {
					probe.Headers = map[string]string{}
				}
				probe.Headers["Content-Type"] = wb.ContentType
				reqCT = wb.ContentType
			}
			if wb.HeaderTrick != "" {
				if hk, hv, ok := strings.Cut(wb.HeaderTrick, ":"); ok {
					if probe.Headers == nil {
						probe.Headers = map[string]string{}
					}
					hk = strings.TrimSpace(hk)
					if _, exists := probe.Headers[hk]; !exists {
						probe.Headers[hk] = strings.TrimSpace(hv)
					}
				}
			}
			break
		}
	}
	// Route WebSocket (ws/wss) or CSWSH handshake probes through stdlib RFC 6455 transport
	lowProto := strings.ToLower(strings.TrimSpace(probe.Protocol))
	if lowProto == "ws" || lowProto == "wss" ||
		strings.HasPrefix(strings.ToLower(fullURL), "ws://") ||
		strings.HasPrefix(strings.ToLower(fullURL), "wss://") ||
		probe.OracleHint == "ws_cswsh_handshake" {
		return m.executeWebSocketProbe(ctx, sess, probe, fullURL, bodyVal, failRes)
	}

	bodyBytes, resolvedCT := serializeAPIFuzzBodyWithSpec(bodyVal, reqCT, method, probe.RawBodyTemplate, probe.ProtoFields)

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return failRes(err.Error())
	}

	var reqClient *http.Client
	if strings.EqualFold(probe.SessionRole, "anon") {
		for hk, hv := range probe.Headers {
			if strings.EqualFold(hk, "Authorization") || strings.EqualFold(hk, "Cookie") {
				continue
			}
			req.Header.Set(hk, hv)
		}
		if sess.anonClient != nil {
			c := *sess.anonClient
			c.Jar = nil
			reqClient = &c
		} else {
			reqClient = &http.Client{
				Transport: buildTaskSessionTransport(sess.taskID, sess.proxyURL),
				Jar:       nil,
				Timeout:   15 * time.Second,
			}
		}
	} else {
		state := getTaskSessionClientForRun(sess.taskID, sess.runDir, probe.SessionRole, 15*time.Second, sess.proxyURL)
		prepareSessionHTTPRequest(req, state, probe.Headers, false)
		// Hydrate matching CRSAuthArtifact header for 5-tier principals if session has no explicit auth header yet.
		if rt := GetTaskCRSRuntime(sess.taskID, nil); rt != nil {
			for _, art := range rt.PeekAuthArtifacts() {
				if art.Header != "" && art.Value != "" && strings.EqualFold(art.PrincipalTier, probe.SessionRole) {
					if req.Header.Get(art.Header) == "" {
						req.Header.Set(art.Header, art.Value)
					}
				}
			}
		}
		state.mu.Lock()
		c := *state.client
		state.mu.Unlock()
		origCheck := c.CheckRedirect
		c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if r != nil && r.URL != nil {
				lowLoc := strings.ToLower(r.URL.String())
				if strings.Contains(lowLoc, "artex-redirect.invalid") || strings.Contains(lowLoc, "//evil.artex") {
					return http.ErrUseLastResponse
				}
				if sess.authFn != nil {
					allowed, rel, reason := sess.authFn(r.Context(), r.Method, r.URL.String())
					if rel != nil {
						rel()
					}
					if !allowed {
						return fmt.Errorf("redirect blocked by policy: %s", reason)
					}
				}
			}
			if origCheck != nil {
				return origCheck(r, via)
			}
			return nil
		}
		reqClient = &c
	}
	reqClient.Timeout = 15 * time.Second
	if len(bodyBytes) > 0 && resolvedCT != "" && (strings.HasPrefix(resolvedCT, "multipart/form-data;") || req.Header.Get("Content-Type") == "") {
		req.Header.Set("Content-Type", resolvedCT)
	}
	if strings.EqualFold(lowProto, "grpc") || strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "application/grpc") {
		if req.Header.Get("Content-Type") == "" || (strings.EqualFold(lowProto, "grpc") && !strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "grpc-web")) {
			req.Header.Set("Content-Type", "application/grpc")
		}
		if req.Header.Get("TE") == "" {
			req.Header.Set("TE", "trailers")
		}
	}

	if err := WaitTargetGuard(ctx, sess.taskID, fullURL); err != nil {
		return failRes(err.Error())
	}
	t0 := time.Now()
	resp, err := reqClient.Do(req)
	latencyMs := time.Since(t0).Milliseconds()
	if err != nil {
		return failRes(err.Error())
	}
	rawBody, _, _ := readBoundedHTTPBody(resp, 256*1024, 500*time.Millisecond)
	_ = resp.Body.Close()
	respTrailer := resp.Trailer

	bodyText := string(rawBody)
	extracted := extractResponseResourceVars(bodyText)
	ownerMarkers := extractOwnerMarkers(bodyText)

	// Record telemetry & run deterministic oracles
	sess.mu.Lock()
	sess.telemetry.TotalRequests++
	if probe.OracleHint != "baseline" {
		sess.telemetry.ParamMutations++
	}
	elapsed := time.Since(sess.started).Seconds()
	if elapsed > 0 {
		sess.telemetry.ReqPerSec = float64(sess.telemetry.TotalRequests) / elapsed
		sess.telemetry.RuntimeSeconds = elapsed
	}
	baseStatus, hasBase := sess.baselineByEP[probe.EndpointID]
	baseBody := sess.baselineBodies[probe.EndpointID]
	if probe.OracleHint == "baseline" && !hasBase {
		sess.baselineByEP[probe.EndpointID] = resp.StatusCode
		sess.baselineBodies[probe.EndpointID] = bodyText
	}
	if probe.SessionRole == "anon" && (resp.StatusCode == 401 || resp.StatusCode == 403) {
		sess.anonBlocked[method+":"+pathStr] = true
		if probe.EndpointID != "" {
			sess.anonBlocked[probe.EndpointID] = true
		}
	}
	needAuthRefresh := false
	refreshRole := ""
	if !probe.IsBolaReplay && probe.SessionRole != "" && probe.SessionRole != "anon" {
		if resp.StatusCode == 401 || (resp.StatusCode == 403 && strings.Contains(strings.ToLower(bodyText), "expired")) {
			sess.authFailsByRole[probe.SessionRole]++
			nowU := time.Now().Unix()
			if sess.authFailsByRole[probe.SessionRole] >= 2 && nowU-sess.lastAuthRefreshUnix[probe.SessionRole] >= 10 {
				sess.lastAuthRefreshUnix[probe.SessionRole] = nowU
				needAuthRefresh = true
				refreshRole = probe.SessionRole
			}
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			sess.authFailsByRole[probe.SessionRole] = 0
		}
	}
	if !probe.IsBolaReplay && 200 <= resp.StatusCode && resp.StatusCode < 300 && len(extracted) > 0 {
		sess.ownerByPath[pathStr] = &apiOwnerRecord{
			EndpointID:   probe.EndpointID,
			OwnerRole:    probe.SessionRole,
			OwnerMarkers: ownerMarkers,
			OwnerBody:    bodyText,
		}
	}
	sess.mu.Unlock()

	capProf := EffectiveCapabilityProfile(sess.taskID)
	host := extractHostFromRawURL(fullURL)
	stallCutoff := capProf.Protection.UnlimitedStallCutoff
	if stallCutoff <= 0 {
		stallCutoff = 4
	}
	maxTotalRetries := capProf.APIFuzzMaxTotalRetries
	unlimitedTotalRetries := capProf.IsKnobUnlimited(maxTotalRetries)
	canTotalRetry := func() bool {
		return (unlimitedTotalRetries && probe.RetryCount < max(stallCutoff*6, 24)) ||
			(!unlimitedTotalRetries && probe.RetryCount < maxTotalRetries)
	}
	if needAuthRefresh && !IsHostAuthLocked(sess.taskID, host) {
		checkpointAuthMu.RLock()
		arFn := checkpointAuthRefreshHook
		checkpointAuthMu.RUnlock()
		if arFn != nil {
			_ = arFn(ctx, sess.taskID)
		}
		maxAuthRetries := capProf.APIFuzzAuthRetries
		unlimitedAuthRetries := capProf.IsKnobUnlimited(maxAuthRetries)
		if ((unlimitedAuthRetries && probe.AuthRetryCount < max(stallCutoff*2, 16)) ||
			(!unlimitedAuthRetries && probe.AuthRetryCount < maxAuthRetries)) &&
			canTotalRetry() &&
			!strings.Contains(strings.ToLower(pathStr), "login") {
			retryProbe := probe
			retryProbe.AuthRetryCount++
			retryProbe.RetryCount++
			retryProbe.OracleHint = "post_auth_refresh_" + refreshRole
			sess.enqueueProbe(retryProbe)
		}
	}

	anonHdrs := anonymizeResponseHeaders(resp.Header)
	if len(respTrailer) > 0 {
		if anonHdrs == nil {
			anonHdrs = make(map[string]string)
		}
		for tk, tvals := range respTrailer {
			if len(tvals) == 0 {
				continue
			}
			lkt := strings.ToLower(tk)
			if lkt == "grpc-status" || lkt == "grpc-message" {
				anonHdrs[tk] = tvals[0]
			}
		}
	}
	fc := ClassifyFailure(resp.StatusCode, anonHdrs, bodyText)
	if capProf.StealthJitterPct > 0 && sess.authFn == nil {
		_ = WaitStealthJitter(ctx, sess.taskID, 0)
	}
	var tb *TaskBlackboard
	if sess.taskID > 0 {
		tb = GetTaskBlackboard(sess.taskID)
	}
	hdrTrick := ""
	for hk, hv := range probe.Headers {
		lhk := strings.ToLower(strings.TrimSpace(hk))
		if lhk == "x-original-url" || lhk == "x-rewrite-url" || lhk == "x-forwarded-for" || lhk == "x-http-method-override" || lhk == "x-custom-ip-authorization" {
			hdrTrick = hk + ": " + hv
			break
		}
	}
	authLocked := false
	if fc.Class == FailHumanChallenge {
		if clr := MaybeTriggerHumanClearanceForTask(ctx, sess.taskID, "api_fuzzer", 0, fullURL, resp.StatusCode, fc, true); clr != nil && clr.Resolved {
			if probe.RetryCount < 4 && canTotalRetry() {
				retryProbe := probe
				retryProbe.RetryCount++
				if retryProbe.OracleHint != "" {
					retryProbe.OracleHint += "|human_browser_clearance"
				} else {
					retryProbe.OracleHint = "human_browser_clearance"
				}
				sess.enqueueProbe(retryProbe)
			}
		}
	}
	if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 429 || resp.StatusCode == 423 || resp.StatusCode == 503 || fc.Class == FailWAFBlock || fc.Class == FailRateLimited || fc.Class == FailFingerprintBlock {
		authLocked = RecordTargetGuardSignal(sess.taskID, host, resp.StatusCode, fc.Class, fc.RetryAfterSec, bodyText)
		if tb != nil && fc.Class != FailNone {
			tb.RecordFailure(fc)
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				WAFVendor:       fc.WAFVendor,
				EndpointPattern: pathStr,
				ToolName:        "api_fuzz",
				Class:           fc.Class,
				Success:         false,
				Technique:       method + " " + probe.OracleHint,
				ContentType:     resolvedCT,
				HeaderTrick:     hdrTrick,
				ElapsedMs:       latencyMs,
				Directive:       fc.Directive,
				ErrorSample:     bodyText,
			})
			if !authLocked && (fc.Class == FailFingerprintBlock || strings.Contains(strings.ToLower(fc.WAFVendor), "cloudflare") || strings.Contains(strings.ToLower(fc.WAFVendor), "akamai")) {
				_ = opsec.RotateTargetProfile(sess.taskID, host)
			}
		}
		if !authLocked && sess.consecWAFBlocks.Add(1) >= 3 {
			sess.consecWAFBlocks.Store(0)
			if sess.taskID > 0 {
				_ = triggerEgressRotate(sess.taskID, host, string(fc.Class))
			}
		}
		maxWAFRetries := capProf.APIFuzzWAFRetries
		unlimitedWAFRetries := capProf.IsKnobUnlimited(maxWAFRetries)
		if !authLocked && (resp.StatusCode == 403 || resp.StatusCode == 406 || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock) &&
			((unlimitedWAFRetries && probe.WAFRetryCount < 8) || (!unlimitedWAFRetries && probe.WAFRetryCount < maxWAFRetries)) &&
			canTotalRetry() {
			retryProbe := probe
			wafStage := retryProbe.WAFRetryCount
			retryProbe.WAFRetryCount++
			retryProbe.RetryCount++
			stageTag := fmt.Sprintf("waf_bypass_wave_%d", wafStage+1)
			if retryProbe.OracleHint != "" && !strings.Contains(retryProbe.OracleHint, stageTag) {
				retryProbe.OracleHint += "|" + stageTag
			} else if retryProbe.OracleHint == "" {
				retryProbe.OracleHint = stageTag
			}
			hdrCopy := make(map[string]string, len(probe.Headers)+4)
			for k, v := range probe.Headers {
				hdrCopy[k] = v
			}
			switch wafStage % 4 {
			case 0:
				if _, ok := hdrCopy["X-Original-URL"]; !ok && pathStr != "" {
					hdrCopy["X-Original-URL"] = pathStr
				}
				if _, ok := hdrCopy["X-Forwarded-For"]; !ok {
					hdrCopy["X-Forwarded-For"] = "127.0.0.1"
				}
			case 1:
				if _, ok := hdrCopy["X-Rewrite-URL"]; !ok && pathStr != "" {
					hdrCopy["X-Rewrite-URL"] = pathStr
				}
				hdrCopy["X-Custom-IP-Authorization"] = "127.0.0.1"
				if method != http.MethodGet {
					hdrCopy["X-HTTP-Method-Override"] = method
				}
			case 2:
				_ = opsec.RotateTargetProfile(sess.taskID, host)
				if strings.EqualFold(resolvedCT, "application/json") {
					hdrCopy["Content-Type"] = "application/x-www-form-urlencoded"
				} else if resolvedCT != "" {
					hdrCopy["Content-Type"] = "application/json; charset=utf-8"
				}
			default:
				if sess.taskID > 0 {
					_ = triggerEgressRotate(sess.taskID, host, string(fc.Class))
				}
				if strings.HasPrefix(retryProbe.Path, "/") && !strings.Contains(retryProbe.Path, "..;/") {
					retryProbe.Path = "/..;" + retryProbe.Path
				}
			}
			retryProbe.Headers = hdrCopy
			sess.enqueueProbe(retryProbe)
		}
	} else if (resp.StatusCode == 400 || resp.StatusCode == 415 || resp.StatusCode == 422 || fc.Class == FailSchemaReject || fc.Class == FailContentTypeReject) &&
		fc.Class != FailWAFBlock && fc.Class != FailRateLimited && fc.Class != FailFingerprintBlock {
		cls := fc.Class
		if cls == FailNone {
			if resp.StatusCode == 415 {
				cls = FailContentTypeReject
			} else {
				cls = FailSchemaReject
			}
			fc.Class = cls
		}
		if tb != nil {
			tb.RecordFailure(fc)
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				WAFVendor:       fc.WAFVendor,
				EndpointPattern: pathStr,
				ToolName:        "api_fuzz",
				Class:           cls,
				Success:         false,
				Technique:       method + " " + probe.OracleHint,
				ContentType:     resolvedCT,
				HeaderTrick:     hdrTrick,
				IdentityProfile: opsec.ActiveProfileForTarget(sess.taskID, host).ID,
				ElapsedMs:       latencyMs,
				Directive:       fc.Directive,
				ErrorSample:     bodyText,
			})
		}
		maxSchemaRetries := capProf.APIFuzzSchemaRetries
		unlimitedSchemaRetries := capProf.IsKnobUnlimited(maxSchemaRetries)
		if ((unlimitedSchemaRetries && probe.SchemaRetryCount < max(stallCutoff, 6)) || (!unlimitedSchemaRetries && probe.SchemaRetryCount < maxSchemaRetries)) &&
			canTotalRetry() &&
			probe.Method != http.MethodGet && probe.Method != http.MethodHead {
			retryProbe := probe
			schemaStage := retryProbe.SchemaRetryCount
			retryProbe.SchemaRetryCount++
			retryProbe.RetryCount++
			stageTag := fmt.Sprintf("adaptive_schema_repair_wave_%d", schemaStage+1)
			if retryProbe.OracleHint != "" && !strings.Contains(retryProbe.OracleHint, stageTag) {
				retryProbe.OracleHint += "|" + stageTag
			} else if retryProbe.OracleHint == "" {
				retryProbe.OracleHint = stageTag
			}
			hdrCopy := make(map[string]string, len(probe.Headers)+2)
			for k, v := range probe.Headers {
				hdrCopy[k] = v
			}
			lowCT := strings.ToLower(resolvedCT)
			switch schemaStage % 3 {
			case 0:
				if strings.Contains(lowCT, "json") {
					hdrCopy["Content-Type"] = "application/x-www-form-urlencoded"
				} else {
					hdrCopy["Content-Type"] = "application/json; charset=utf-8"
				}
				if retryProbe.Body == nil {
					retryProbe.Body = map[string]any{}
				}
			case 1:
				if strings.EqualFold(method, http.MethodPatch) {
					hdrCopy["Content-Type"] = "application/merge-patch+json"
				} else {
					hdrCopy["Content-Type"] = "application/json; charset=utf-8"
				}
				if mBody, ok := retryProbe.Body.(map[string]any); ok {
					cloned := make(map[string]any, len(mBody)+1)
					for k, v := range mBody {
						cloned[k] = v
					}
					if _, exists := cloned["id"]; !exists {
						cloned["id"] = 1
					}
					retryProbe.Body = cloned
				} else if retryProbe.Body == nil {
					retryProbe.Body = map[string]any{"id": 1}
				}
			default:
				if strings.Contains(lowCT, "xml") || strings.Contains(lowCT, "soap") {
					hdrCopy["Content-Type"] = "application/json; charset=utf-8"
				} else {
					hdrCopy["Content-Type"] = "multipart/form-data"
				}
			}
			retryProbe.Headers = hdrCopy
			sess.enqueueProbe(retryProbe)
		}
	} else if 200 <= resp.StatusCode && resp.StatusCode < 300 {
		RecordTargetGuardSuccess(sess.taskID, host)
		hadBlocks := sess.consecWAFBlocks.Swap(0) > 0
		if tb != nil {
			intel := tb.QueryHostIntelligence(host, pathStr)
			if hadBlocks || probe.RetryCount > 0 || (intel.ConsecutiveBlocks > 0 && (hdrTrick != "" || strings.Contains(probe.OracleHint, "adaptive_schema_repair") || strings.Contains(probe.OracleHint, "waf_bypass") || strings.Contains(probe.OracleHint, "waf_header"))) {
				idProf := opsec.ActiveProfileForTarget(sess.taskID, host).ID
				tb.RecordBreakthrough(host, intel.KnownWAF, pathStr, "api_fuzz", method+" "+probe.OracleHint, "", resolvedCT, hdrTrick, "", idProf)
			}
		}
	}
	if resp.StatusCode == 429 || fc.Class == FailRateLimited {
		maxBackoffMs := int64(capProf.ValidatorBackoffMaxMs)
		if maxBackoffMs < 4000 {
			maxBackoffMs = 4000
		}
		if int64(capProf.StealthBackoffMaxMs) > maxBackoffMs {
			maxBackoffMs = int64(capProf.StealthBackoffMaxMs)
		}
		floorMs := int64(250)
		if int64(capProf.StealthBackoffMinMs) > floorMs {
			floorMs = int64(capProf.StealthBackoffMinMs)
		}
		cur := sess.adaptiveDelayMs.Load()
		next := cur * 2
		if next < floorMs {
			next = floorMs
		}
		if fc.RetryAfterSec > 0 && int64(fc.RetryAfterSec)*1000 > next {
			next = int64(fc.RetryAfterSec) * 1000
		}
		if next > maxBackoffMs {
			next = maxBackoffMs
		}
		sess.adaptiveDelayMs.Store(next)
		maxRateRetries := capProf.APIFuzzRateRetries
		unlimitedRateRetries := capProf.IsKnobUnlimited(maxRateRetries)
		if !authLocked && !IsHostAuthLocked(sess.taskID, host) &&
			((unlimitedRateRetries && probe.RateRetryCount < max(stallCutoff*4, 16)) || (!unlimitedRateRetries && probe.RateRetryCount < maxRateRetries)) &&
			canTotalRetry() {
			retryProbe := probe
			retryProbe.RateRetryCount++
			retryProbe.RetryCount++
			sess.enqueueProbe(retryProbe)
		}
	} else if 200 <= resp.StatusCode && resp.StatusCode < 300 {
		if cur := sess.adaptiveDelayMs.Load(); cur > 0 {
			sess.adaptiveDelayMs.Store(cur / 2)
		}
	}

	m.evaluateOracles(ctx, sess, probe, fullURL, pathStr, method, resp.StatusCode, resp.Header, respTrailer, latencyMs, baseStatus, hasBase, baseBody, bodyText, reqClient, oastPoll)

	excerpt := config.RedactSecrets(bodyText)
	if len(excerpt) > 8192 {
		excerpt = excerpt[:8192]
	}
	res := map[string]any{
		"event":          "RESULT",
		"probe_id":       probe.ProbeID,
		"endpoint_id":    probe.EndpointID,
		"method":         method,
		"path":           pathStr,
		"status":         resp.StatusCode,
		"latency_ms":     latencyMs,
		"headers":        anonHdrs,
		"body_excerpt":   excerpt,
		"extracted_vars": extracted,
		"owner_markers":  ownerMarkers,
		"oast_token":     oastToken,
	}
	if fc.Class != FailNone {
		res["failure_class"] = string(fc.Class)
	}
	if fc.WAFVendor != "" {
		res["waf_vendor"] = fc.WAFVendor
	}
	return res
}

func (m *APIFuzzManager) evaluateOracles(
	ctx context.Context,
	sess *managedAPIFuzzSession,
	probe apiBrainProbe,
	fullURL, pathStr, method string,
	status int,
	respHdr http.Header,
	respTrailer http.Header,
	latencyMs int64,
	baseStatus int,
	hasBase bool,
	baseBody, bodyText string,
	client *http.Client,
	oastPoll func(time.Duration) bool,
) {
	hintLow := strings.ToLower(probe.OracleHint)

	// Oracle 1: Unhandled 5xx transition (excluding transient 502/503/504 gateway errors) or database/SSTI/stacktrace leak
	if dbLoc := reAPI5xxLeak.FindString(bodyText); dbLoc != "" && !reAPI5xxLeak.MatchString(baseBody) {
		m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "sqli_5xx_leak", "high", strings.ToLower(dbLoc), bodyText)
	} else if status == 500 && (!hasBase || baseStatus < 500) {
		m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "unhandled_500_crash", "medium", "500", bodyText)
	}

	// Oracle 2: Ownership-gated Cross-Tenant BOLA / IDOR Replay (reject soft-200 auth failures & short markers)
	if probe.IsBolaReplay && 200 <= status && status < 300 && !isSoftRejectAPIBody(bodyText) {
		sess.mu.Lock()
		ownerRec := sess.ownerByPath[pathStr]
		anonBlocked := sess.anonBlocked[method+":"+pathStr] || (probe.EndpointID != "" && sess.anonBlocked[probe.EndpointID])
		sess.mu.Unlock()
		markersMatch := false
		for _, mk := range probe.OwnerMarkers {
			if len(mk) >= 5 && strings.Contains(bodyText, mk) {
				markersMatch = true
				break
			}
		}
		if ownerRec != nil && !markersMatch {
			for _, mk := range ownerRec.OwnerMarkers {
				if len(mk) >= 5 && strings.Contains(bodyText, mk) {
					markersMatch = true
					break
				}
			}
		}
		if (anonBlocked || markersMatch) && len(strings.TrimSpace(bodyText)) > 2 {
			sig := "cross_tenant_read"
			if probe.SessionRole == "anon" {
				sig = "unauth_object_read"
			}
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "bola_idor", "high", sig, bodyText)
		}
	}

	// Oracle 3: BFLA / Header-Override Auth Bypass (filter soft-200 rejections & require auth boundary for bfla_unauth)
	if (probe.OracleHint == "bfla_unauth" || probe.OracleHint == "bfla_header_bypass") && 200 <= status && status < 300 && len(strings.TrimSpace(bodyText)) > 2 && !isSoftRejectAPIBody(bodyText) {
		sess.mu.Lock()
		anonBlocked := sess.anonBlocked[method+":"+pathStr] || (probe.EndpointID != "" && sess.anonBlocked[probe.EndpointID])
		sess.mu.Unlock()
		switch probe.OracleHint {
		case "bfla_unauth":
			if anonBlocked || (hasBase && (baseStatus == 401 || baseStatus == 403)) {
				m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "bfla_auth_bypass", "high", probe.OracleHint, bodyText)
			}
		case "bfla_header_bypass":
			authGateBypassed := anonBlocked || (hasBase && (baseStatus == 401 || baseStatus == 403))
			routeSwitchBypass := hasBase && 200 <= baseStatus && baseStatus < 300 &&
				(strings.EqualFold(probe.MutatedParam, "X-Original-URL") || strings.EqualFold(probe.MutatedParam, "X-HTTP-Method-Override") || strings.EqualFold(probe.MutatedParam, "X-Rewrite-URL")) &&
				normalizeAPIFuzzBodyDiff(bodyText) != normalizeAPIFuzzBodyDiff(baseBody)
			if authGateBypassed || routeSwitchBypass {
				m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "bfla_auth_bypass", "high", probe.OracleHint, bodyText)
			}
		}
	}

	// Oracle 4: Mass Assignment & Follow-Up GET Persistence Check
	if probe.OracleHint == "mass_assignment" && 200 <= status && status < 300 && probe.MutatedParam != "" {
		persisted := hasPersistedJSONField(bodyText, probe.MutatedParam, probe.MutatedToken)
		if !persisted && client != nil {
			if extracted := extractResponseResourceVars(bodyText); len(extracted) > 0 {
				if idVal := extracted["id"]; idVal != "" {
					checkURL := strings.TrimRight(sess.baseURL+pathStr, "/") + "/" + url.PathEscape(idVal)
					if sess.authFn == nil {
						persisted = checkFollowupGET(ctx, client, checkURL, probe.MutatedParam, probe.MutatedToken)
					} else if ok, rel, _ := sess.authFn(ctx, http.MethodGet, checkURL); ok {
						if rel != nil {
							defer rel()
						}
						persisted = checkFollowupGET(ctx, client, checkURL, probe.MutatedParam, probe.MutatedToken)
					}
				}
			}
		}
		if persisted {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "mass_assignment", "high", "persisted_"+probe.MutatedParam, bodyText)
		}
	}

	// Oracle 5: Out-of-Band SSRF / Blind XXE Callback Verification
	if oastPoll != nil && oastPoll(1200*time.Millisecond) {
		if strings.Contains(hintLow, "xxe") {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "xxe_oob", "critical", "oob_xxe_dtd_callback", bodyText)
		} else {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "oast_ssrf", "critical", "oob_http_callback", bodyText)
		}
	}

	// Oracle 6: Time-Based Blind Injection Spike with confirmation re-probe to reject transient network jitter
	if strings.Contains(hintLow, "sleep") && latencyMs >= 4000 {
		confirmedDelay := true
		if client != nil {
			tConfirm0 := time.Now()
			cBodyBytes, cCT := serializeAPIFuzzBodyWithSpec(probe.Body, headerCI(probe.Headers, "Content-Type"), method, probe.RawBodyTemplate, probe.ProtoFields)
			if cReq, cErr := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(cBodyBytes)); cErr == nil {
				for hk, hv := range probe.Headers {
					cReq.Header.Set(hk, hv)
				}
				if len(cBodyBytes) > 0 && cCT != "" && cReq.Header.Get("Content-Type") == "" {
					cReq.Header.Set("Content-Type", cCT)
				}
				_ = WaitTargetGuard(ctx, sess.taskID, fullURL)
				if cResp, cDoErr := client.Do(cReq); cDoErr == nil {
					_, _, _ = readBoundedHTTPBody(cResp, 4096, 200*time.Millisecond)
					_ = cResp.Body.Close()
					confirmedDelay = time.Since(tConfirm0).Milliseconds() >= 3500
				} else {
					confirmedDelay = false
				}
			}
		}
		if confirmedDelay {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "timing_blind", "high", fmt.Sprintf("delay_%dms", latencyMs), bodyText)
		}
	}

	// Oracle 7: Sensitive Secret / Credential Exposure
	if match := reAPISecret.FindString(bodyText); match != "" && !reAPISecret.MatchString(baseBody) {
		m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "sensitive_exposure", "high", "secret_token_leak", bodyText)
	}

	// Oracle 8: Unescaped XSS Canary Reflection in executable markup Content-Type
	if strings.Contains(bodyText, "<artex_xss_canary>") && !strings.Contains(baseBody, "<artex_xss_canary>") {
		ctLow := strings.ToLower(respHdr.Get("Content-Type"))
		isHTMLMarkup := ctLow == "" || strings.Contains(ctLow, "html") || strings.Contains(ctLow, "svg") || strings.Contains(ctLow, "xhtml")
		if isHTMLMarkup {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "xss_reflection", "high", "unescaped_canary_reflection", bodyText)
		}
	}

	// Oracle 9: SSTI Computed Expression Evaluation (high-entropy products only; exclude ambiguous small numbers like 49)
	if strings.Contains(hintLow, "ssti") {
		for _, tok := range []string{"9801547", "7777777", "131147"} {
			if strings.Contains(bodyText, tok) && !strings.Contains(baseBody, tok) && !strings.Contains(probe.MutatedToken, tok) {
				m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "ssti_eval", "critical", "computed_"+tok, bodyText)
				break
			}
		}
	}

	// Oracle 10: LFI / Directory Traversal File Disclosure
	if (strings.Contains(hintLow, "trav") || strings.Contains(hintLow, "lfi") || strings.Contains(hintLow, "xxe")) && !reAPIFuzzFileLeak.MatchString(baseBody) {
		if loc := reAPIFuzzFileLeak.FindString(bodyText); loc != "" {
			otype := "lfi_traversal"
			if strings.Contains(hintLow, "xxe") {
				otype = "xxe_disclosure"
			}
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, otype, "critical", strings.ToLower(strings.TrimSpace(loc)), bodyText)
		}
	}

	// Oracle 11: Command Injection Output Signature
	if (strings.Contains(hintLow, "cmdi") || strings.Contains(hintLow, "rce")) && !reAPIFuzzCmdi.MatchString(baseBody) {
		if loc := reAPIFuzzCmdi.FindString(bodyText); loc != "" {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "cmdi_output", "critical", "cmdi_exec_output", bodyText)
		}
	}

	// Oracle 12: NoSQL Type-Confusion / Auth Bypass (exclude soft-200 errors & empty baselines)
	if strings.Contains(hintLow, "nosql") && 200 <= status && status < 300 && !isSoftRejectAPIBody(bodyText) {
		if ((hasBase && (baseStatus == 401 || baseStatus == 403 || baseStatus == 404)) || len(bodyText) > len(baseBody)+64) &&
			(strings.Contains(bodyText, `"token"`) || strings.Contains(bodyText, `"session"`) || strings.Contains(bodyText, `"access_token"`) || strings.Contains(bodyText, `"email"`)) {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "nosql_auth_bypass", "high", hintLow, bodyText)
		}
	}

	// Oracle 13: CRLF Header Injection
	if respHdr != nil {
		if respHdr.Get("X-Artex-CRLF") != "" || (strings.Contains(hintLow, "crlf") && strings.Contains(strings.ToLower(strings.Join(respHdr.Values("Set-Cookie"), ";")), "artex_crlf")) {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "crlf_header_injection", "high", "injected_response_header", bodyText)
		}
	}

	// Oracle 14: CORS Arbitrary Origin Reflection + Credentials (require ACAC=true for high)
	if respHdr != nil {
		probeOrigin := headerCI(probe.Headers, "Origin")
		acao := strings.TrimSpace(respHdr.Get("Access-Control-Allow-Origin"))
		acc := strings.TrimSpace(respHdr.Get("Access-Control-Allow-Credentials"))
		if probeOrigin != "" && acao != "" && strings.EqualFold(acc, "true") && (strings.EqualFold(acao, probeOrigin) || acao == "*") {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "cors_misconfig", "high", "acao_"+acao, bodyText)
		}
	}

	// Oracle 15: Open Redirect
	if 200 <= status && status < 400 && respHdr != nil {
		loc := strings.ToLower(strings.TrimSpace(respHdr.Get("Location")))
		ref := strings.ToLower(strings.TrimSpace(respHdr.Get("Refresh")))
		locHit := 300 <= status && (strings.Contains(loc, "artex-redirect.invalid") || strings.Contains(loc, "//evil.artex"))
		refHit := strings.Contains(ref, "artex-redirect.invalid") || strings.Contains(ref, "//evil.artex")
		if locHit || refHit {
			detail := loc
			if detail == "" {
				detail = ref
			}
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "open_redirect", "medium", detail, bodyText)
		}
	}

	// Oracle 16: GraphQL Introspection Exposure / Batching DoS
	if strings.Contains(hintLow, "graphql") && 200 <= status && status < 300 {
		if strings.Contains(bodyText, `"__schema"`) || strings.Contains(bodyText, `"queryType"`) {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "graphql_exposure_dos", "medium", "introspection_enabled", bodyText)
		} else if strings.HasPrefix(strings.TrimSpace(bodyText), "[") && strings.Count(bodyText, `"data"`) >= 3 {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "graphql_exposure_dos", "high", "batch_query_amplification", bodyText)
		}
	}

	// Oracle 17: Race / Idempotency Conflict on non-idempotent routes (when AllowRace permits)
	if sess.allowRace && !sess.dryRun && strings.Contains(hintLow, "race") && method == http.MethodPost && 200 <= status && status < 300 && !isSoftRejectAPIBody(bodyText) && client != nil {
		if checkParallelRaceDup(ctx, sess, client, method, fullURL, probe.Headers, probe.Body, probe.RawBodyTemplate, probe.ProtoFields) {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "race_idempotency_conflict", "high", "parallel_duplicate_2xx", bodyText)
		}
	}

	// Oracle 18: GraphQL Field Suggestion/Alias, gRPC Reflection Exposure & WebSocket CSWSH
	if strings.Contains(hintLow, "graphql_field_suggestion") && (strings.Contains(strings.ToLower(bodyText), "did you mean") || strings.Contains(strings.ToLower(bodyText), "suggestions")) {
		m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "graphql_field_suggestion", "low", "schema_hint_disclosure", bodyText)
	}
	if strings.Contains(hintLow, "grpc") && (respHdr != nil || respTrailer != nil) {
		grpcStatus := ""
		if respHdr != nil {
			grpcStatus = strings.TrimSpace(respHdr.Get("Grpc-Status"))
		}
		if grpcStatus == "" && respTrailer != nil {
			grpcStatus = strings.TrimSpace(respTrailer.Get("Grpc-Status"))
		}
		ctLow := ""
		if respHdr != nil {
			ctLow = strings.ToLower(respHdr.Get("Content-Type"))
		}
		grpcErr := grpcStatus != "" && grpcStatus != "0"
		if 200 <= status && status < 300 && !grpcErr && (grpcStatus == "0" || (strings.Contains(ctLow, "application/grpc") && len(strings.TrimSpace(bodyText)) > 5 && !isSoftRejectAPIBody(bodyText))) {
			m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "grpc_reflection_or_unauth", "medium", "grpc_status_"+grpcStatus, bodyText)
		}
	}
	if strings.Contains(hintLow, "ws_cswsh") && status == http.StatusSwitchingProtocols {
		m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "websocket_cswsh", "high", "cross_origin_ws_upgrade_101", bodyText)
	}

	// Oracle 19: OpenAPI Response Schema Violation / Undocumented Sensitive Data Exposure
	if len(probe.ExpectedResponseKeys) > 0 && 200 <= status && status < 300 && strings.HasPrefix(strings.TrimSpace(bodyText), "{") {
		var respObj map[string]any
		if json.Unmarshal([]byte(bodyText), &respObj) == nil && len(respObj) > 0 {
			expSet := make(map[string]bool, len(probe.ExpectedResponseKeys))
			for _, k := range probe.ExpectedResponseKeys {
				leaf := k
				if idx := strings.LastIndex(k, "."); idx >= 0 {
					leaf = k[idx+1:]
				}
				expSet[strings.ToLower(leaf)] = true
			}
			var undocSensitive []string
			for k := range respObj {
				lk := strings.ToLower(k)
				if !expSet[lk] && !isBenignAPIMetadataKey(lk) && (strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "hash") || lk == "role" || lk == "is_admin" || strings.Contains(lk, "ssn") || strings.Contains(lk, "private_key")) {
					undocSensitive = append(undocSensitive, k)
				}
			}
			if len(undocSensitive) > 0 {
				m.recordAnomaly(sess, probe, method, fullURL, pathStr, status, baseStatus, latencyMs, "openapi_excessive_data_exposure", "high", strings.Join(undocSensitive, ","), bodyText)
			}
		}
	}
}

func isSoftRejectAPIBody(body string) bool {
	low := strings.ToLower(body)
	if strings.Contains(low, `"ok":false`) || strings.Contains(low, `"ok": false`) ||
		strings.Contains(low, `"success":false`) || strings.Contains(low, `"success": false`) {
		return true
	}
	if strings.Contains(low, "<input") && strings.Contains(low, "password") {
		return true
	}
	if (strings.Contains(low, `"error"`) || strings.Contains(low, `"message"`)) &&
		(strings.Contains(low, "unauthorized") || strings.Contains(low, "forbidden") ||
			strings.Contains(low, "access denied") || strings.Contains(low, "invalid user") ||
			strings.Contains(low, "already ") || strings.Contains(low, "duplicate")) {
		return true
	}
	return false
}

func isBenignAPIMetadataKey(lk string) bool {
	switch lk {
	case "next_page_token", "page_token", "prev_page_token", "csrf_token", "xsrf_token", "etag_hash", "role_label", "content_hash":
		return true
	}
	return strings.HasSuffix(lk, "_page_token") || strings.HasPrefix(lk, "csrf_")
}

func checkFollowupGET(ctx context.Context, client *http.Client, targetURL, field, val string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, _, _ := readBoundedHTTPBody(resp, 256*1024, 500*time.Millisecond)
	return hasPersistedJSONField(string(b), field, val)
}

func hasPersistedJSONField(bodyText, field, expectedToken string) bool {
	if field == "" {
		return false
	}
	var parsed any
	if err := json.Unmarshal([]byte(bodyText), &parsed); err == nil && parsed != nil {
		if jsonNodeHasFieldValue(parsed, field, expectedToken) {
			return true
		}
	}
	if !strings.Contains(bodyText, `"`+field+`"`) {
		return false
	}
	lowerTok := strings.ToLower(expectedToken)
	if lowerTok == "true" || lowerTok == "false" {
		return strings.Contains(strings.ToLower(bodyText), lowerTok)
	}
	return strings.Contains(bodyText, expectedToken)
}

func jsonNodeHasFieldValue(node any, field, expectedToken string) bool {
	switch v := node.(type) {
	case map[string]any:
		if rawVal, ok := v[field]; ok && rawVal != nil {
			b, err := json.Marshal(rawVal)
			if err == nil {
				s := strings.Trim(string(b), `"`)
				if strings.EqualFold(s, expectedToken) {
					return true
				}
			}
		}
		for _, child := range v {
			if jsonNodeHasFieldValue(child, field, expectedToken) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if jsonNodeHasFieldValue(child, field, expectedToken) {
				return true
			}
		}
	}
	return false
}

func (m *APIFuzzManager) recordAnomaly(
	sess *managedAPIFuzzSession,
	probe apiBrainProbe,
	method, fullURL, pathStr string,
	status, baseStatus int,
	latencyMs int64,
	oracleType, severity, sig, bodyText string,
) {
	dedupRaw := fmt.Sprintf("%s|%s|%s|%s", method, probe.EndpointID, oracleType, sig)
	sum := sha256.Sum256([]byte(dedupRaw))
	dedupKey := hex.EncodeToString(sum[:8])

	excerpt := config.RedactSecrets(bodyText)
	if len(excerpt) > 4096 {
		excerpt = excerpt[:4096]
	}

	sess.mu.Lock()
	if idx, exists := sess.anomalyByDedup[dedupKey]; exists {
		sess.anomalies[idx].Occurrences++
		sess.mu.Unlock()
		return
	}
	var mergedMarkers []string
	seenMarkers := make(map[string]bool)
	addMarker := func(mk string) {
		if mk != "" && !seenMarkers[mk] {
			seenMarkers[mk] = true
			mergedMarkers = append(mergedMarkers, mk)
		}
	}
	for _, mk := range probe.OwnerMarkers {
		addMarker(mk)
	}
	if probe.IsBolaReplay {
		if oRec := sess.ownerByPath[pathStr]; oRec != nil {
			for _, mk := range oRec.OwnerMarkers {
				addMarker(mk)
			}
		}
	}
	anom := APIFuzzAnomaly{
		ID:              "anom_" + dedupKey,
		DedupKey:        dedupKey,
		OracleType:      oracleType,
		Severity:        severity,
		EndpointID:      probe.EndpointID,
		Method:          method,
		URL:             fullURL,
		Path:            pathStr,
		Protocol:        probe.Protocol,
		SessionRole:     probe.SessionRole,
		MutatedParam:    probe.MutatedParam,
		MutatedValue:    probe.MutatedToken,
		RequestHeaders:  probe.Headers,
		RequestBody:     probe.Body,
		RawBodyTemplate: probe.RawBodyTemplate,
		ProtoFields:     probe.ProtoFields,
		Status:          status,
		BaselineStatus:  baseStatus,
		LatencyMs:       latencyMs,
		Evidence:        fmt.Sprintf("oracle=%s sig=%s status=%d (baseline=%d) latency=%dms", oracleType, sig, status, baseStatus, latencyMs),
		BodyExcerpt:     excerpt,
		Occurrences:     1,
		OwnerMarkers:    mergedMarkers,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
	}
	sess.anomalyByDedup[dedupKey] = len(sess.anomalies)
	sess.anomalies = append(sess.anomalies, anom)
	sess.telemetry.AnomaliesFound = len(sess.anomalies)
	suppressed := m.suppressEvents.Load() || sess.suppressEvents.Load()
	sid := sess.sessionID
	sess.mu.Unlock()

	if !suppressed {
		m.mu.RLock()
		cb := m.eventCb
		pcb := m.primitiveCb
		m.mu.RUnlock()
		if cb != nil {
			cb("crs_api_anomaly", sid, fmt.Sprintf("session=%s oracle=%s %s %s status=%d (baseline=%d)", sid, oracleType, method, pathStr, status, baseStatus))
		}
		if pcb != nil && (severity == "critical" || severity == "high" || strings.Contains(oracleType, "oast") || strings.Contains(oracleType, "cmdi") || strings.Contains(oracleType, "xxe")) {
			pcb(Primitive{
				Class:      mapOracleToPrimitiveClass(oracleType),
				Name:       fmt.Sprintf("API %s on %s %s", oracleType, method, pathStr),
				Confidence: "observed",
				Yields: []Capability{
					{Type: "API_CAPABILITY", Key: oracleType, Value: probe.EndpointID},
				},
				Context: map[string]any{
					"target":      fullURL,
					"source_tool": "api_fuzz_manager",
					"evidence":    anom.Evidence,
					"method":      method,
					"path":        pathStr,
					"status":      status,
				},
			}, false)
		}
	}
}

// InjectSeed pushes a dynamic seed payload/endpoint directly into the live brain stream.
func (m *APIFuzzManager) InjectSeed(sessionID string, seed map[string]any) error {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("session %q not found", sessionID)
	}
	if !sess.isRunning() {
		return fmt.Errorf("session %q is not running", sessionID)
	}
	b, err := json.Marshal(map[string]any{"event": "INJECT_SEED", "seed": seed})
	if err != nil {
		return err
	}
	sess.writeMu.Lock()
	err = sess.stream.StdinWrite(append(b, '\n'))
	sess.writeMu.Unlock()
	if err != nil {
		return err
	}
	sess.mu.Lock()
	sess.telemetry.SeedsInjected++
	sess.mu.Unlock()
	return nil
}

// GetStatus returns the latest telemetry for an active or archived API fuzzing session.
func (m *APIFuzzManager) GetStatus(sessionID string) (*APIFuzzTelemetry, error) {
	sess, ok := m.lookupSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	tel := sess.telemetry
	if sess.isRunning() {
		tel.RuntimeSeconds = time.Since(sess.started).Seconds()
	}
	return &tel, nil
}

// GetAnomalies returns all deduplicated anomalies collected in an active or archived session.
func (m *APIFuzzManager) GetAnomalies(sessionID string) ([]APIFuzzAnomaly, error) {
	sess, ok := m.lookupSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out := make([]APIFuzzAnomaly, len(sess.anomalies))
	copy(out, sess.anomalies)
	return out, nil
}

// MarkAnomalyVerified updates verification status on an active or archived anomaly.
func (m *APIFuzzManager) MarkAnomalyVerified(sessionID, anomalyID string, verified bool, extraNote string) (APIFuzzAnomaly, bool) {
	sess, ok := m.lookupSession(sessionID)
	if !ok {
		return APIFuzzAnomaly{}, false
	}
	var updated APIFuzzAnomaly
	found := false
	sess.mu.Lock()
	for i := range sess.anomalies {
		if sess.anomalies[i].ID == anomalyID {
			sess.anomalies[i].Verified = verified
			if extraNote != "" {
				sess.anomalies[i].Evidence += " | " + extraNote
				if mk := ValidateMarkerFromEvidence(extraNote); mk != "" {
					sess.anomalies[i].ValidationMarker = mk
				}
			}
			updated = sess.anomalies[i]
			found = true
			break
		}
	}
	sess.mu.Unlock()
	if found && verified {
		m.mu.RLock()
		pcb := m.primitiveCb
		m.mu.RUnlock()
		if pcb != nil {
			pcb(Primitive{
				Class:      mapOracleToPrimitiveClass(updated.OracleType),
				Name:       fmt.Sprintf("Verified API %s on %s %s", updated.OracleType, updated.Method, updated.Path),
				Confidence: "verified",
				Yields: []Capability{
					{Type: "API_CAPABILITY", Key: updated.OracleType, Value: updated.EndpointID},
				},
				Context: map[string]any{
					"target":            updated.URL,
					"source_tool":       "api_fuzz_manager",
					"evidence":          updated.Evidence,
					"validation_marker": updated.ValidationMarker,
					"method":            updated.Method,
					"path":              updated.Path,
				},
			}, true)
		}
	}
	return updated, found
}

// StopSession terminates an active campaign, archives it for post-stop triage, and returns a full summary.
func (m *APIFuzzManager) StopSession(sessionID string) (*APIFuzzSummary, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		if archived, aok := m.stopped[sessionID]; aok {
			sess = archived
		} else {
			return nil, fmt.Errorf("session %q not found", sessionID)
		}
	}

	if sess.stream != nil {
		sess.writeMu.Lock()
		_ = sess.stream.StdinWrite([]byte("{\"event\":\"STOP\"}\n"))
		sess.writeMu.Unlock()
	}
	if sess.cancel != nil {
		sess.cancel()
	}
	if sess.stream != nil {
		_ = sess.stream.Close()
		if sess.done != nil {
			select {
			case <-sess.done:
			case <-time.After(10 * time.Second):
			}
		}
	}

	sess.mu.Lock()
	sess.telemetry.IsRunning = false
	sess.telemetry.Status = "stopped"
	sess.telemetry.RuntimeSeconds = time.Since(sess.started).Seconds()
	anoms := make([]APIFuzzAnomaly, len(sess.anomalies))
	copy(anoms, sess.anomalies)
	stags := make([]APIFuzzStagnation, len(sess.stagnations))
	copy(stags, sess.stagnations)
	sum := &APIFuzzSummary{
		APIFuzzTelemetry: sess.telemetry,
		Anomalies:        anoms,
		StagnationEvents: stags,
	}
	sess.mu.Unlock()

	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.stopped[sessionID] = sess
	m.mu.Unlock()
	return sum, nil
}

// StopAll terminates all active API fuzzing campaigns during CRSRuntime shutdown.
func (m *APIFuzzManager) StopAll() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sessions))
	for id, s := range m.sessions {
		if s.isRunning() {
			ids = append(ids, id)
		}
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

// ListSessions returns snapshots across all active and archived API fuzzing sessions for the task.
func (m *APIFuzzManager) ListSessions() []APIFuzzTelemetry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]APIFuzzTelemetry, 0, len(m.sessions)+len(m.stopped))
	seen := make(map[string]bool, len(m.sessions)+len(m.stopped))
	appendSess := func(sess *managedAPIFuzzSession) {
		sess.mu.Lock()
		tel := sess.telemetry
		if sess.isRunning() {
			tel.RuntimeSeconds = time.Since(sess.started).Seconds()
		}
		out = append(out, tel)
		sess.mu.Unlock()
	}
	for id, sess := range m.sessions {
		seen[id] = true
		appendSess(sess)
	}
	for id, sess := range m.stopped {
		if !seen[id] {
			appendSess(sess)
		}
	}
	return out
}

func extractResponseResourceVars(body string) map[string]string {
	out := map[string]string{}
	var parsed any
	if json.Unmarshal([]byte(body), &parsed) != nil || parsed == nil {
		return out
	}
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > 4 || len(out) >= 24 {
			return
		}
		switch tv := node.(type) {
		case map[string]any:
			for k, v := range tv {
				if v == nil {
					continue
				}
				kl := strings.ToLower(k)
				isResKey := kl == "id" || kl == "uuid" || kl == "token" || kl == "access_token" || kl == "jwt" ||
					kl == "slug" || kl == "etag" || strings.HasSuffix(kl, "_id") || strings.HasSuffix(kl, "_uuid") || strings.HasSuffix(kl, "_token")
				if isResKey {
					switch vv := v.(type) {
					case string, float64, int64, int, json.Number:
						sv := strings.TrimSpace(fmt.Sprintf("%v", vv))
						if sv != "" && sv != "<nil>" && len(sv) <= 256 {
							if _, exists := out[k]; !exists {
								out[k] = sv
							}
						}
					}
				}
				walk(v, depth+1)
			}
		case []any:
			for i := 0; i < len(tv) && i < 3; i++ {
				walk(tv[i], depth+1)
			}
		}
	}
	walk(parsed, 0)
	return out
}

func extractOwnerMarkers(body string) []string {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil || m == nil {
		return nil
	}
	var markers []string
	for _, k := range []string{"id", "owner", "owner_id", "user", "username", "email", "secret", "title", "note", "private_note"} {
		if v, ok := m[k]; ok && v != nil {
			sv := fmt.Sprintf("%v", v)
			if len(sv) >= 2 && sv != "true" && sv != "false" {
				markers = append(markers, sv)
			}
		}
	}
	return markers
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func normalizeAPIFuzzBodyDiff(body string) string {
	s := strings.TrimSpace(body)
	if s == "" {
		return ""
	}
	var parsed any
	if json.Unmarshal([]byte(s), &parsed) == nil && parsed != nil {
		if b, err := json.Marshal(canonicalizeJSONForDiff(parsed)); err == nil {
			return string(b)
		}
	}
	return reAPIHexNorm.ReplaceAllString(s, "<id>")
}

func canonicalizeJSONForDiff(node any) any {
	switch v := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			kl := strings.ToLower(k)
			if kl == "timestamp" || kl == "ts" || kl == "time" || kl == "date" || kl == "request_id" || kl == "trace_id" || kl == "nonce" {
				out[k] = "<volatile>"
			} else {
				out[k] = canonicalizeJSONForDiff(val)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, canonicalizeJSONForDiff(item))
		}
		return out
	default:
		return v
	}
}

var (
	reAPIFuzzFileLeak = regexp.MustCompile(`(root:[x*]:0:0:|\[extensions\]|\[fonts\]|cm9vdDp)`)
	reAPIFuzzCmdi     = regexp.MustCompile(`(uid=\d+\([a-zA-Z0-9_-]+\)|Volume Serial Number|Windows IP Configuration)`)
)

func headerCI(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func encodeProtobufVarint(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			break
		}
	}
	return out
}

func encodeProtobufStruct(mObj map[string]any, fields []apiProtoFieldSpec) []byte {
	specByName := make(map[string]apiProtoFieldSpec, len(fields))
	usedNums := make(map[int]bool, len(fields))
	for _, f := range fields {
		specByName[strings.ToLower(f.Name)] = f
		if f.FieldNum > 0 {
			usedNums[f.FieldNum] = true
		}
	}
	var payloadBuf bytes.Buffer
	nextNum := 1
	keys := make([]string, 0, len(mObj))
	for k := range mObj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	asInt64 := func(v any) int64 {
		switch tv := v.(type) {
		case float64:
			return int64(tv)
		case int64:
			return tv
		case int:
			return int64(tv)
		case bool:
			if tv {
				return 1
			}
			return 0
		case string:
			if parsed, err := strconv.ParseInt(tv, 10, 64); err == nil {
				return parsed
			}
		}
		return 1
	}
	asFloat64 := func(v any) float64 {
		switch tv := v.(type) {
		case float64:
			return tv
		case int:
			return float64(tv)
		case string:
			if parsed, err := strconv.ParseFloat(tv, 64); err == nil {
				return parsed
			}
		}
		return 1.0
	}
	for _, k := range keys {
		val := mObj[k]
		var fnum uint64
		wireType := ""
		if spec, ok := specByName[strings.ToLower(k)]; ok && spec.FieldNum > 0 {
			fnum = uint64(spec.FieldNum)
			wireType = strings.ToLower(strings.TrimSpace(spec.WireType))
		} else {
			for usedNums[nextNum] {
				nextNum++
			}
			fnum = uint64(nextNum)
			usedNums[nextNum] = true
			nextNum++
		}
		if nested, isMap := val.(map[string]any); isMap && (wireType == "" || wireType == "message" || wireType == "bytes") {
			sub := encodeProtobufStruct(nested, fields)
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 2))
			payloadBuf.Write(encodeProtobufVarint(uint64(len(sub))))
			payloadBuf.Write(sub)
			continue
		}
		switch wireType {
		case "varint", "int32", "int64", "uint32", "uint64", "bool":
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 0))
			payloadBuf.Write(encodeProtobufVarint(uint64(asInt64(val))))
		case "sint32", "sint64":
			n := asInt64(val)
			zz := uint64((n << 1) ^ (n >> 63))
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 0))
			payloadBuf.Write(encodeProtobufVarint(zz))
		case "fixed64", "sfixed64", "double":
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 1))
			var b [8]byte
			if wireType == "double" {
				binary.LittleEndian.PutUint64(b[:], math.Float64bits(asFloat64(val)))
			} else {
				binary.LittleEndian.PutUint64(b[:], uint64(asInt64(val)))
			}
			payloadBuf.Write(b[:])
		case "fixed32", "sfixed32", "float":
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 5))
			var b [4]byte
			if wireType == "float" {
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(asFloat64(val))))
			} else {
				binary.LittleEndian.PutUint32(b[:], uint32(asInt64(val)))
			}
			payloadBuf.Write(b[:])
		default:
			s := fmt.Sprintf("%v", val)
			payloadBuf.Write(encodeProtobufVarint((fnum << 3) | 2))
			payloadBuf.Write(encodeProtobufVarint(uint64(len(s))))
			payloadBuf.WriteString(s)
		}
	}
	return payloadBuf.Bytes()
}

func serializeProtobufWireFrame(bodyVal any, fields []apiProtoFieldSpec) []byte {
	mObj, _ := bodyVal.(map[string]any)
	rawMsg := encodeProtobufStruct(mObj, fields)
	var frame bytes.Buffer
	frame.WriteByte(0x00) // uncompressed flag
	l := uint32(len(rawMsg))
	frame.Write([]byte{byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l)})
	frame.Write(rawMsg)
	return frame.Bytes()
}

func serializeAPIFuzzBodyWithSpec(bodyVal any, contentType, method, rawXMLTemplate string, protoFields []apiProtoFieldSpec) ([]byte, string) {
	if bodyVal == nil || method == http.MethodGet || method == http.MethodHead {
		return nil, contentType
	}
	ctLow := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ctLow, "application/grpc") || strings.Contains(ctLow, "protobuf") || len(protoFields) > 0 {
		framed := serializeProtobufWireFrame(bodyVal, protoFields)
		ct := contentType
		if ct == "" {
			ct = "application/grpc-web+proto"
		}
		if strings.Contains(strings.ToLower(ct), "grpc-web-text") {
			return []byte(base64.StdEncoding.EncodeToString(framed)), ct
		}
		return framed, ct
	}
	if strings.Contains(ctLow, "xml") && strings.Contains(rawXMLTemplate, "<soap") {
		if mObj, ok := bodyVal.(map[string]any); ok {
			tpl := rawXMLTemplate
			var doctypeProlog []string
			for k, v := range mObj {
				rawV := fmt.Sprintf("%v", v)
				trimmedV := strings.TrimSpace(rawV)
				isXXE := false
				if idx := strings.Index(strings.ToUpper(trimmedV), "<!DOCTYPE"); idx >= 0 {
					endIdx := strings.Index(trimmedV[idx:], "]>")
					endLen := 2
					if endIdx < 0 {
						endIdx = strings.Index(trimmedV[idx:], ">")
						endLen = 1
					}
					if endIdx > 0 {
						dt := trimmedV[idx : idx+endIdx+endLen]
						doctypeProlog = append(doctypeProlog, dt)
						rest := strings.TrimSpace(trimmedV[:idx] + trimmedV[idx+endIdx+endLen:])
						if rest == "" {
							rest = "&xxe;"
						}
						rawV = rest
						isXXE = true
					}
				}
				escapedVal := rawV
				if !isXXE && !strings.Contains(strings.ToUpper(trimmedV), "<!ENTITY") {
					var escBuf bytes.Buffer
					if xml.EscapeText(&escBuf, []byte(rawV)) == nil {
						escapedVal = escBuf.String()
					}
				}
				tagRx := regexp.MustCompile(`<((?:[A-Za-z_][A-Za-z0-9_.-]*:)?` + regexp.QuoteMeta(k) + `)(\b[^>]*)>\s*artex_soap\s*</(?:[A-Za-z_][A-Za-z0-9_.-]*:)?` + regexp.QuoteMeta(k) + `>`)
				tpl = tagRx.ReplaceAllStringFunc(tpl, func(match string) string {
					sub := tagRx.FindStringSubmatch(match)
					if len(sub) >= 3 {
						return "<" + sub[1] + sub[2] + ">" + escapedVal + "</" + sub[1] + ">"
					}
					return match
				})
			}
			if len(doctypeProlog) > 0 {
				prolog := strings.Join(doctypeProlog, "\n") + "\n"
				if xmlDeclEnd := strings.Index(tpl, "?>"); xmlDeclEnd >= 0 {
					tpl = tpl[:xmlDeclEnd+2] + "\n" + prolog + tpl[xmlDeclEnd+2:]
				} else {
					tpl = prolog + tpl
				}
			}
			return []byte(tpl), contentType
		}
	}
	return serializeAPIFuzzBody(bodyVal, contentType, method)
}

func serializeAPIFuzzBody(bodyVal any, contentType, method string) ([]byte, string) {
	if bodyVal == nil || method == http.MethodGet || method == http.MethodHead {
		return nil, contentType
	}
	ctLow := strings.ToLower(strings.TrimSpace(contentType))
	if sv, ok := bodyVal.(string); ok {
		if ctLow == "" {
			st := strings.TrimSpace(sv)
			switch {
			case strings.HasPrefix(st, "<"):
				ctLow = "application/xml"
			default:
				ctLow = "application/json"
			}
		}
		return []byte(sv), ctLow
	}
	if mObj, ok := bodyVal.(map[string]any); ok && len(mObj) == 0 {
		return nil, contentType
	}
	switch {
	case strings.Contains(ctLow, "application/x-www-form-urlencoded"):
		vals := url.Values{}
		flattenFormFields("", bodyVal, vals)
		return []byte(vals.Encode()), "application/x-www-form-urlencoded"
	case strings.Contains(ctLow, "multipart/form-data"):
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		vals := url.Values{}
		flattenFormFields("", bodyVal, vals)
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, fv := range vals[k] {
				_ = w.WriteField(k, fv)
			}
		}
		_ = w.Close()
		return buf.Bytes(), w.FormDataContentType()
	case strings.Contains(ctLow, "application/xml") || strings.Contains(ctLow, "text/xml"):
		var buf bytes.Buffer
		buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
		appendXMLNode(&buf, "root", bodyVal)
		return buf.Bytes(), contentType
	case strings.Contains(ctLow, "application/graphql"):
		b, _ := json.Marshal(bodyVal)
		return b, "application/json"
	default:
		b, _ := json.Marshal(bodyVal)
		ct := contentType
		if ct == "" {
			ct = "application/json"
		}
		return b, ct
	}
}

func flattenFormFields(prefix string, v any, out url.Values) {
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := k
			if prefix != "" {
				name = prefix + "[" + k + "]"
			}
			flattenFormFields(name, tv[k], out)
		}
	case []any:
		for _, item := range tv {
			flattenFormFields(prefix, item, out)
		}
	case nil:
		if prefix != "" {
			out.Add(prefix, "")
		}
	default:
		if prefix != "" {
			out.Add(prefix, fmt.Sprintf("%v", tv))
		}
	}
}

func appendXMLNode(buf *bytes.Buffer, tag string, val any) {
	safeTag := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, tag)
	if safeTag == "" {
		safeTag = "item"
	}
	buf.WriteByte('<')
	buf.WriteString(safeTag)
	buf.WriteByte('>')
	switch tv := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			appendXMLNode(buf, k, tv[k])
		}
	case []any:
		for _, item := range tv {
			appendXMLNode(buf, "item", item)
		}
	default:
		_ = xml.EscapeText(buf, []byte(fmt.Sprintf("%v", tv)))
	}
	buf.WriteString("</")
	buf.WriteString(safeTag)
	buf.WriteByte('>')
}

func anonymizeResponseHeaders(hdr http.Header) map[string]string {
	if len(hdr) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, vals := range hdr {
		if len(vals) == 0 {
			continue
		}
		kl := strings.ToLower(k)
		switch {
		case kl == "content-type" || kl == "location" || kl == "refresh" || kl == "allow" ||
			kl == "www-authenticate" || kl == "content-security-policy" || kl == "x-content-type-options" ||
			kl == "retry-after" || strings.HasPrefix(kl, "access-control-"):
			out[k] = vals[0]
		case strings.HasPrefix(kl, "x-") && !strings.Contains(kl, "token") && !strings.Contains(kl, "secret") && !strings.Contains(kl, "auth") && !strings.Contains(kl, "key") && !strings.Contains(kl, "cookie"):
			out[k] = vals[0]
		case kl == "set-cookie":
			// Preserve cookie security attributes only, stripping cookie value/secret.
			var attrs []string
			for _, raw := range vals {
				parts := strings.Split(raw, ";")
				if len(parts) > 1 {
					attrs = append(attrs, strings.TrimSpace(strings.Join(parts[1:], "; ")))
				}
			}
			if len(attrs) > 0 {
				out["Set-Cookie-Attrs"] = strings.Join(attrs, "; ")
			}
		}
	}
	return out
}

func (m *APIFuzzManager) executeWebSocketProbe(ctx context.Context, sess *managedAPIFuzzSession, probe apiBrainProbe, fullURL string, bodyVal any, failRes func(string) map[string]any) map[string]any {
	u, err := url.Parse(fullURL)
	if err != nil || u.Host == "" {
		return failRes("invalid websocket URL")
	}
	var taskID int64
	var proxyURL string
	if sess != nil {
		taskID = sess.taskID
		proxyURL = strings.TrimSpace(sess.proxyURL)
		if sess.authFn != nil && !isProgramSlotHeld(ctx) {
			allowed, rel, reason := sess.authFn(ctx, "GET", fullURL)
			if !allowed {
				return failRes("ws scope blocked: " + reason)
			}
			if rel != nil {
				defer rel()
			}
		}
	}
	if err := verifyProxiedTargetIPs(ctx, taskID, fullURL); err != nil {
		return failRes("ws SSRF/scope blocked: " + err.Error())
	}
	useTLS := strings.EqualFold(u.Scheme, "wss") || strings.EqualFold(u.Scheme, "https")
	hostPort := u.Host
	if port := u.Port(); port != "" {
		hostPort = net.JoinHostPort(u.Hostname(), port)
	} else {
		if useTLS {
			hostPort = net.JoinHostPort(u.Hostname(), "443")
		} else {
			hostPort = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	dialer, parsedProxy, proxyHostPort, dErr := newScopeControlledDialer(taskID, 8*time.Second, proxyURL)
	if dErr != nil {
		return failRes("ws proxy config error: " + dErr.Error())
	}
	var conn net.Conn
	if proxyHostPort != "" {
		conn, err = dialer.DialContext(ctx, "tcp", proxyHostPort)
		if err != nil {
			return failRes("ws proxy dial error: " + err.Error())
		}
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		isSocks := parsedProxy != nil && strings.HasPrefix(strings.ToLower(parsedProxy.Scheme), "socks")
		if isSocks {
			if serr := dialSOCKS5Tunnel(conn, u.Hostname(), portOfHostPort(hostPort, useTLS), parsedProxy.User); serr != nil {
				_ = conn.Close()
				return failRes("ws socks5 tunnel failed: " + serr.Error())
			}
		} else {
			var connectBuf bytes.Buffer
			connectBuf.WriteString(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", hostPort, hostPort))
			if parsedProxy != nil && parsedProxy.User != nil {
				pw, _ := parsedProxy.User.Password()
				cred := base64.StdEncoding.EncodeToString([]byte(parsedProxy.User.Username() + ":" + pw))
				connectBuf.WriteString("Proxy-Authorization: Basic " + cred + "\r\n")
			}
			connectBuf.WriteString("\r\n")
			if _, werr := conn.Write(connectBuf.Bytes()); werr != nil {
				_ = conn.Close()
				return failRes("ws proxy CONNECT write error: " + werr.Error())
			}
			statusLine, rerr := bufio.NewReader(conn).ReadString('\n')
			if rerr != nil || !strings.Contains(statusLine, " 200 ") {
				_ = conn.Close()
				return failRes("ws proxy CONNECT failed: " + strings.TrimSpace(statusLine))
			}
		}
		if useTLS {
			tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: proxyURL != "" || (sess != nil && sess.insecureTLS)}
			tlsConn := tls.Client(conn, tlsCfg)
			if herr := tlsConn.HandshakeContext(ctx); herr != nil {
				_ = conn.Close()
				return failRes("ws proxy TLS handshake error: " + herr.Error())
			}
			conn = tlsConn
		}
	} else if useTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: sess != nil && sess.insecureTLS})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		return failRes("ws dial error: " + err.Error())
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}

	var hs bytes.Buffer
	hs.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n", reqPath, u.Host, wsKey))
	hasOrigin := false
	isCSWSH := strings.Contains(strings.ToLower(probe.OracleHint), "ws_cswsh")
	seenWSHeaders := map[string]bool{}
	for hk, hv := range probe.Headers {
		if strings.ContainsAny(hk, "\r\n\x00") || strings.ContainsAny(hv, "\r\n\x00") {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(hk))
		if kl == "" || seenWSHeaders[kl] || kl == "host" || kl == "upgrade" || kl == "connection" || kl == "sec-websocket-version" || kl == "sec-websocket-key" {
			continue
		}
		if kl == "origin" {
			if isCSWSH {
				// Force cross-origin Origin for CSWSH checks: drop any same-origin Origin header.
				if ou, oerr := url.Parse(strings.TrimSpace(hv)); oerr != nil || strings.EqualFold(ou.Hostname(), u.Hostname()) || ou.Hostname() == "" {
					continue
				}
			}
			hasOrigin = true
		}
		seenWSHeaders[kl] = true
		hs.WriteString(fmt.Sprintf("%s: %s\r\n", hk, hv))
	}
	if !hasOrigin {
		if isCSWSH {
			hs.WriteString("Origin: https://cross-origin-audit.invalid\r\n")
		} else {
			scheme := "http"
			if useTLS {
				scheme = "https"
			}
			hs.WriteString(fmt.Sprintf("Origin: %s://%s\r\n", scheme, u.Host))
		}
	}
	hs.WriteString("\r\n")

	t0 := time.Now()
	if _, wErr := conn.Write(hs.Bytes()); wErr != nil {
		return failRes("ws handshake write failed: " + wErr.Error())
	}
	br := bufio.NewReader(conn)
	resp, rErr := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if rErr != nil {
		return failRes("ws handshake read failed: " + rErr.Error())
	}
	_ = resp.Body.Close()

	status := resp.StatusCode
	wsAccepted := false
	if status == http.StatusSwitchingProtocols {
		sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		expectedAccept := base64.StdEncoding.EncodeToString(sum[:])
		if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) == expectedAccept {
			wsAccepted = true
		}
	}

	var bodyOut string
	var respOpcode byte
	var wsClosed bool
	if wsAccepted && bodyVal != nil {
		payloadStr := fmt.Sprintf("%v", bodyVal)
		if b, mErr := json.Marshal(bodyVal); mErr == nil && (strings.HasPrefix(string(b), "{") || strings.HasPrefix(string(b), "[")) {
			payloadStr = string(b)
		}
		payloadBytes := []byte(payloadStr)
		opcode := byte(0x81) // FIN + text frame
		hintL := strings.ToLower(probe.OracleHint)
		if strings.Contains(hintL, "binary") {
			opcode = 0x82
		} else if strings.Contains(hintL, "ping") {
			opcode = 0x89
		} else if strings.Contains(hintL, "fragment") {
			opcode = 0x01 // non-FIN text start
		}
		writeWSFrame := func(op byte, data []byte) {
			var maskKey [4]byte
			_, _ = rand.Read(maskKey[:])
			var frame bytes.Buffer
			frame.WriteByte(op)
			plen := len(data)
			switch {
			case plen <= 125:
				frame.WriteByte(0x80 | byte(plen))
			case plen <= 65535:
				frame.WriteByte(0x80 | 126)
				_ = binary.Write(&frame, binary.BigEndian, uint16(plen))
			default:
				frame.WriteByte(0x80 | 127)
				_ = binary.Write(&frame, binary.BigEndian, uint64(plen))
			}
			frame.Write(maskKey[:])
			for i, ch := range data {
				frame.WriteByte(ch ^ maskKey[i%4])
			}
			_, _ = conn.Write(frame.Bytes())
		}
		if opcode == 0x01 && len(payloadBytes) > 1 {
			mid := len(payloadBytes) / 2
			writeWSFrame(0x01, payloadBytes[:mid])
			writeWSFrame(0x80, payloadBytes[mid:]) // FIN continuation frame
		} else {
			writeWSFrame(opcode, payloadBytes)
		}

		hdrBuf := make([]byte, 2)
		if _, err := io.ReadFull(br, hdrBuf); err == nil {
			respOpcode = hdrBuf[0] & 0x0F
			rlen := int(hdrBuf[1] & 0x7F)
			if rlen == 126 {
				var ext uint16
				if binary.Read(br, binary.BigEndian, &ext) == nil {
					rlen = int(ext)
				}
			} else if rlen == 127 {
				var ext uint64
				if binary.Read(br, binary.BigEndian, &ext) == nil && ext <= 65536 {
					rlen = int(ext)
				} else {
					rlen = 0
				}
			}
			if rlen > 0 && rlen <= 65536 {
				rbuf := make([]byte, rlen)
				_, _ = io.ReadFull(br, rbuf)
				if respOpcode == 0x08 {
					wsClosed = true
					if len(rbuf) >= 2 {
						closeCode := binary.BigEndian.Uint16(rbuf[:2])
						bodyOut = fmt.Sprintf("ws_close(%d): %s", closeCode, string(rbuf[2:]))
					}
				} else {
					bodyOut = string(rbuf)
				}
			} else if respOpcode == 0x08 {
				wsClosed = true
			}
		}
	}
	latencyMs := time.Since(t0).Milliseconds()

	sess.mu.Lock()
	sess.telemetry.TotalRequests++
	sess.telemetry.ParamMutations++
	sess.mu.Unlock()
	if wsAccepted && !wsClosed && isCSWSH {
		m.recordAnomaly(sess, probe, "WS", fullURL, u.Path, status, 403, latencyMs, "ws_cswsh_handshake", "medium",
			"cross_origin_ws_101", bodyOut)
	}

	return map[string]any{
		"event":        "RESULT",
		"probe_id":     probe.ProbeID,
		"endpoint_id":  probe.EndpointID,
		"method":       "WS",
		"path":         u.Path,
		"status":       status,
		"latency_ms":   latencyMs,
		"body_excerpt": bodyOut,
		"ws_accepted":  wsAccepted && !wsClosed,
		"ws_opcode":    respOpcode,
		"ws_closed":    wsClosed,
	}
}

func checkParallelRaceDup(ctx context.Context, sess *managedAPIFuzzSession, client *http.Client, method, fullURL string, hdrs map[string]string, bodyVal any, rawBodyTemplate string, protoFields []apiProtoFieldSpec) bool {
	if client == nil {
		return false
	}
	if sess != nil {
		if !sess.allowRace || sess.dryRun {
			return false
		}
		if sess.authFn != nil && !isProgramSlotHeld(ctx) {
			ok, rel, _ := sess.authFn(ctx, method, fullURL)
			if !ok {
				if rel != nil {
					rel()
				}
				return false
			}
			if rel != nil {
				defer rel()
			}
		}
	}
	bodyBytes, ct := serializeAPIFuzzBodyWithSpec(bodyVal, headerCI(hdrs, "Content-Type"), method, rawBodyTemplate, protoFields)
	var wg sync.WaitGroup
	var ok2xx atomic.Int32
	startCh := make(chan struct{})
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(bodyBytes))
			if err != nil {
				return
			}
			for hk, hv := range hdrs {
				req.Header.Set(hk, hv)
			}
			if len(bodyBytes) > 0 && ct != "" && req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", ct)
			}
			_ = WaitTargetGuard(ctx, sess.taskID, fullURL)
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_, _, _ = readBoundedHTTPBody(resp, 4096, 150*time.Millisecond)
			_ = resp.Body.Close()
			if 200 <= resp.StatusCode && resp.StatusCode < 300 {
				ok2xx.Add(1)
			}
		}()
	}
	close(startCh)
	wg.Wait()
	return ok2xx.Load() >= 2
}

func portOfHostPort(hostPort string, useTLS bool) uint16 {
	_, pStr, err := net.SplitHostPort(hostPort)
	if err == nil {
		if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
			return uint16(p)
		}
	}
	if useTLS {
		return 443
	}
	return 80
}

func dialSOCKS5Tunnel(conn net.Conn, targetHost string, port uint16, user *url.Userinfo) error {
	methods := []byte{0x00}
	var userBytes, passBytes []byte
	if user != nil {
		userBytes = []byte(user.Username())
		pw, _ := user.Password()
		passBytes = []byte(pw)
		if len(userBytes) > 0 && len(userBytes) <= 255 && len(passBytes) <= 255 {
			methods = []byte{0x00, 0x02}
		}
	}
	hello := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(hello); err != nil {
		return err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		return err
	}
	if greet[0] != 0x05 {
		return fmt.Errorf("unexpected socks version %d", greet[0])
	}
	if greet[1] == 0x02 {
		auth := make([]byte, 0, 3+len(userBytes)+len(passBytes))
		auth = append(auth, 0x01, byte(len(userBytes)))
		auth = append(auth, userBytes...)
		auth = append(auth, byte(len(passBytes)))
		auth = append(auth, passBytes...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("socks5 auth rejected (status=%d)", authResp[1])
		}
	} else if greet[1] != 0x00 {
		return fmt.Errorf("socks5 no acceptable auth method (%d)", greet[1])
	}
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00})
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req.WriteByte(0x01)
			req.Write(ip4)
		} else {
			req.WriteByte(0x04)
			req.Write(ip.To16())
		}
	} else {
		hb := []byte(targetHost)
		if len(hb) > 255 {
			hb = hb[:255]
		}
		req.WriteByte(0x03)
		req.WriteByte(byte(len(hb)))
		req.Write(hb)
	}
	_ = binary.Write(&req, binary.BigEndian, port)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect rejected (rep=%d)", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return err
		}
		skipLen = int(lb[0]) + 2
	default:
		return fmt.Errorf("unknown socks5 atyp %d", hdr[3])
	}
	discard := make([]byte, skipLen)
	_, err := io.ReadFull(conn, discard)
	return err
}
