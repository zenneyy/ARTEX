package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
)

// CRSSeedEndpoint represents a scope-validated HTTP/API endpoint queued from recon tools.
type CRSSeedEndpoint struct {
	Method       string   `json:"method"`
	URL          string   `json:"url"`
	Params       []string `json:"params,omitempty"`
	ContentTypes []string `json:"content_types,omitempty"`
	AuthSchemes  []string `json:"auth_schemes,omitempty"`
	Headers      []string `json:"headers,omitempty"`
	Cookies      []string `json:"cookies,omitempty"`
	BodyFields   []string `json:"body_fields,omitempty"`
	AuthRequired bool     `json:"auth_required,omitempty"`
	Source       string   `json:"source,omitempty"`
}

// CRSSeedPayload represents a strictly plane-separated seed queued for FuzzMgr (binary)
// or APIFuzzMgr (http). Mixing planes is structurally disallowed.
type CRSSeedPayload struct {
	Kind      string `json:"kind"`       // "binary" | "http"
	SinkClass string `json:"sink_class"` // SQLI, CMDI, SSRF, XXE, TRAVERSAL, MASS_ASSIGNMENT, MEMORY, PARSE_DIFF
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Param     string `json:"param,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
	RawBytes  []byte `json:"raw_bytes,omitempty"`
	Source    string `json:"source,omitempty"`
}

// CRSAuthArtifact stores a discovered session/credential artifact mapped to a principal tier.
type CRSAuthArtifact struct {
	Kind          string `json:"kind"`           // jwt, cookie, bearer, header, api_key
	PrincipalTier string `json:"principal_tier"` // anon, user_a, user_b, admin, service
	Header        string `json:"header,omitempty"`
	Value         string `json:"value"`
	OriginURL     string `json:"origin_url,omitempty"`
}

// CRSTechFingerprint tracks service/framework fingerprints for CVE/nuclei correlation.
type CRSTechFingerprint struct {
	Target  string `json:"target"`
	Tech    string `json:"tech"`
	Version string `json:"version,omitempty"`
	Port    int    `json:"port,omitempty"`
	Proto   string `json:"proto,omitempty"`
}

// CRSMobileTarget tracks discovered/uploaded Android APK/AAB targets pending mobile analysis.
type CRSMobileTarget struct {
	Path    string `json:"path,omitempty"`
	URL     string `json:"url,omitempty"`
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source,omitempty"`
}

// CRSExtensionTarget tracks discovered/uploaded browser extensions (.crx/.xpi/.zip/unpacked dir)
// pending multi-browser security auditing and optional Computer Use auto-loading.
type CRSExtensionTarget struct {
	Path           string   `json:"path,omitempty"`
	URL            string   `json:"url,omitempty"`
	Name           string   `json:"name,omitempty"`
	Version        string   `json:"version,omitempty"`
	ManifestVer    int      `json:"manifest_ver,omitempty"`
	ExtensionID    string   `json:"extension_id,omitempty"`
	BrowserEngines []string `json:"browser_engines,omitempty"`
	Source         string   `json:"source,omitempty"`
	Audited        bool     `json:"audited,omitempty"`
}

// CRSCloudSurface tracks discovered/uploaded Cloud/Kubernetes/IaC targets pending security auditing.
type CRSCloudSurface struct {
	Kind     string `json:"kind"` // cloud_iac | k8s | storage | iam
	Target   string `json:"target"`
	Provider string `json:"provider,omitempty"` // aws | gcp | azure | k8s
	Detail   string `json:"detail,omitempty"`
	Source   string `json:"source,omitempty"`
}

type harvestFileMeta struct {
	ModTime int64
	Size    int64
}

// CRSEventNotifyFunc delivers throttled high-signal CRS background events (e.g.
// novel fuzzer crashes, API anomalies, stagnation plateaus) into the task planner.
type CRSEventNotifyFunc func(kind, detail string)

// CRSRuntime holds all long-lived Cyber Reasoning System (CRS) coordinators
// shared across every Planner round, Worker execution, and MainAgent turn of a single task.
type CRSRuntime struct {
	TaskID     int64
	PG         *PrimitiveGraph
	PS         *db.PrimitiveStore
	FuzzMgr    *FuzzManager
	APIFuzzMgr *APIFuzzManager
	SandboxMgr *sandbox.SandboxManager
	RemEng     *remediation.RemediationEngine

	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	hydrated   bool
	paused     atomic.Bool
	notifyMu   sync.RWMutex
	onEvent    CRSEventNotifyFunc
	lastNotify map[string]time.Time

	reconMu                 sync.Mutex
	endpointSeen            map[string]bool
	pendingEndpoints        []CRSSeedEndpoint
	binarySeedSeen          map[string]bool
	pendingBinarySeeds      []CRSSeedPayload
	binaryTargetSeen        map[string]bool
	pendingBinaryTargets    []CRSBinaryTarget
	httpSeedSeen            map[string]bool
	pendingHTTPSeeds        []CRSSeedPayload
	authSeen                map[string]bool
	pendingAuthArtifacts    []CRSAuthArtifact
	techSeen                map[string]bool
	discoveredTechs         []CRSTechFingerprint
	mobileTargetSeen        map[string]bool
	pendingMobileTargets    []CRSMobileTarget
	extensionTargetSeen     map[string]bool
	pendingExtensionTargets []CRSExtensionTarget
	cloudSurfaceSeen        map[string]bool
	pendingCloudSurfaces    []CRSCloudSurface
	harvestCache            map[string]harvestFileMeta
	pendingJSAuditDirs      []string
	jsAuditDirSeen          map[string]bool
	targetSinksJSON         string
	workRoot                string
	fuzzCheckpoints         map[string]FuzzCheckpointSpec
	apiCheckpoints          map[string]APIFuzzCheckpointSpec
	lastPausedAtUnix        int64

	crashPoolOnce    sync.Once
	crashWg          sync.WaitGroup
	crashQueue       chan fuzzCrashJob
	crashSeenMu      sync.Mutex
	crashQueued      map[string]bool
	crashQueuedOrder []string

	recordedC2Mu       sync.Mutex
	recordedC2Sessions map[int64]bool

	burpMu            sync.Mutex
	burpScanIDs       []string
	burpCollabIDs     []string
	burpSeenIssues    map[string]bool
	burpHistoryOffset int
	burpPollerOnce    sync.Once
}

type fuzzCrashJob struct {
	sessionID string
	crash     FuzzCrash
}

// NewCRSRuntime constructs a standalone per-task CRSRuntime container.
func NewCRSRuntime(taskID int64, ps *db.PrimitiveStore) *CRSRuntime {
	pg := NewPrimitiveGraph()
	if ps != nil && taskID > 0 {
		pg.AttachStore(taskID, ps)
		GetTaskBlackboard(taskID).AttachFailureStore(ps.FailureIntelligence())
	}
	sm := sandbox.NewSandboxManager()
	ctx, cancel := context.WithCancel(context.Background())
	rt := &CRSRuntime{
		TaskID:           taskID,
		PG:               pg,
		PS:               ps,
		FuzzMgr:          NewFuzzManager(),
		APIFuzzMgr:       NewAPIFuzzManager(),
		SandboxMgr:       sm,
		RemEng:           remediation.NewRemediationEngine(sm),
		ctx:              ctx,
		cancel:           cancel,
		lastNotify:       make(map[string]time.Time),
		endpointSeen:     make(map[string]bool),
		binarySeedSeen:   make(map[string]bool),
		httpSeedSeen:     make(map[string]bool),
		authSeen:         make(map[string]bool),
		techSeen:         make(map[string]bool),
		mobileTargetSeen: make(map[string]bool),
		cloudSurfaceSeen: make(map[string]bool),
		harvestCache:     make(map[string]harvestFileMeta),
	}
	rt.FuzzMgr.SetTaskID(taskID)
	rt.FuzzMgr.SetEventCallback(rt.handleFuzzManagerEvent)
	rt.APIFuzzMgr.SetEventCallback(rt.handleAPIFuzzManagerEvent)
	rt.APIFuzzMgr.SetPrimitiveCallback(func(p Primitive, promote bool) {
		if rt.paused.Load() || rt.PG == nil {
			return
		}
		if !rt.PG.HasStore() && rt.PS != nil && rt.TaskID > 0 {
			rt.PG.AttachStore(rt.TaskID, rt.PS)
		}
		registered := rt.PG.Register(p)
		if registered.ID != "" && (promote || strings.EqualFold(registered.Confidence, "verified") || strings.EqualFold(registered.Confidence, "observed")) {
			rt.EmitEvent("crs_primitive_verified", registered.ID, fmt.Sprintf("%s (%s)", registered.Name, registered.Class))
		}
	})
	if hook := getGlobalLLMRepairHook(); hook != nil {
		rt.RemEng.SetLLMRepairHook(hook)
	}
	if ps != nil && taskID > 0 {
		_ = rt.Hydrate(context.Background())
	}
	return rt
}

var (
	globalLLMRepairMu   sync.RWMutex
	globalLLMRepairHook remediation.LLMRepairFunc
)

func getGlobalLLMRepairHook() remediation.LLMRepairFunc {
	globalLLMRepairMu.RLock()
	defer globalLLMRepairMu.RUnlock()
	return globalLLMRepairHook
}

// SetGlobalLLMRepairHook wires an LLM-backed patch synthesizer across all active and future CRSRuntime engines.
func SetGlobalLLMRepairHook(fn remediation.LLMRepairFunc) {
	globalLLMRepairMu.Lock()
	globalLLMRepairHook = fn
	globalLLMRepairMu.Unlock()

	globalCRSMu.RLock()
	rts := make([]*CRSRuntime, 0, len(globalCRSRuntimes))
	for _, rt := range globalCRSRuntimes {
		if rt != nil {
			rts = append(rts, rt)
		}
	}
	globalCRSMu.RUnlock()
	for _, rt := range rts {
		if rt.RemEng != nil {
			rt.RemEng.SetLLMRepairHook(fn)
		}
	}
}

// QueueEndpoint stores a unique in-scope HTTP endpoint for continuous API fuzzing and coverage.
func (r *CRSRuntime) QueueEndpoint(ep CRSSeedEndpoint) bool {
	if r == nil {
		return false
	}
	u := strings.TrimSpace(ep.URL)
	if u == "" {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	if m == "" {
		m = "GET"
	}
	ep.Method = m
	ep.URL = u
	key := m + " " + u

	r.reconMu.Lock()
	if r.endpointSeen == nil {
		r.endpointSeen = make(map[string]bool)
	}
	if r.endpointSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.endpointSeen[key] = true
	r.pendingEndpoints = append(r.pendingEndpoints, ep)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// DrainEndpoints removes and returns up to limit queued endpoints (all if limit <= 0).
func (r *CRSRuntime) DrainEndpoints(limit int) []CRSSeedEndpoint {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingEndpoints) == 0 {
		return nil
	}
	n := len(r.pendingEndpoints)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSSeedEndpoint(nil), r.pendingEndpoints[:n]...)
	r.pendingEndpoints = r.pendingEndpoints[n:]
	return out
}

// SnapshotEndpoints returns a non-destructive copy of currently queued endpoints.
func (r *CRSRuntime) SnapshotEndpoints() []CRSSeedEndpoint {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSSeedEndpoint(nil), r.pendingEndpoints...)
}

// QueueBinarySeed queues a raw binary fuzzing payload into the binary-only seed plane.
func (r *CRSRuntime) QueueBinarySeed(seed CRSSeedPayload) bool {
	if r == nil || len(seed.RawBytes) == 0 {
		return false
	}
	seed.Kind = "binary"
	key := fmt.Sprintf("bin:%s:%x", strings.ToUpper(strings.TrimSpace(seed.SinkClass)), seed.RawBytes)
	r.reconMu.Lock()
	if r.binarySeedSeen == nil {
		r.binarySeedSeen = make(map[string]bool)
	}
	if r.binarySeedSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.binarySeedSeen[key] = true
	r.pendingBinarySeeds = append(r.pendingBinarySeeds, seed)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// CRSBinaryTarget identifies an extracted ELF/PE/JNI library path queued for native fuzzing or Driller analysis.
type CRSBinaryTarget struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"` // elf | jni_so | pe
	ArchHint string `json:"arch_hint,omitempty"`
	HarnessC string `json:"harness_c,omitempty"`
	Source   string `json:"source"`
	QueuedAt int64  `json:"queued_at"`
}

// SetTargetSinksJSON records the latest CPG-derived target_sinks.json path on CRSRuntime.
func (r *CRSRuntime) SetTargetSinksJSON(path string) {
	if r == nil {
		return
	}
	clean := strings.TrimSpace(path)
	if clean == "" {
		return
	}
	r.reconMu.Lock()
	r.targetSinksJSON = filepath.Clean(clean)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
}

// TargetSinksJSON returns the latest CPG-derived target_sinks.json path if set.
func (r *CRSRuntime) TargetSinksJSON() string {
	if r == nil {
		return ""
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return r.targetSinksJSON
}

// TrackJSAuditOutDir registers a js_audit output directory for post-Bash artifact harvesting.
func (r *CRSRuntime) TrackJSAuditOutDir(outDir string) {
	if r == nil {
		return
	}
	clean := strings.TrimSpace(outDir)
	if clean == "" {
		return
	}
	clean = filepath.Clean(clean)
	r.reconMu.Lock()
	if r.jsAuditDirSeen == nil {
		r.jsAuditDirSeen = make(map[string]bool)
	}
	if !r.jsAuditDirSeen[clean] {
		r.jsAuditDirSeen[clean] = true
		r.pendingJSAuditDirs = append(r.pendingJSAuditDirs, clean)
	}
	r.reconMu.Unlock()
}

// QueueBinaryTarget registers a native binary path (not seed input bytes) for Driller/FuzzManager analysis.
func (r *CRSRuntime) QueueBinaryTarget(tgt CRSBinaryTarget) bool {
	if r == nil || strings.TrimSpace(tgt.Path) == "" {
		return false
	}
	tgt.Path = strings.TrimSpace(tgt.Path)
	tgt.QueuedAt = time.Now().Unix()
	r.reconMu.Lock()
	if r.binaryTargetSeen == nil {
		r.binaryTargetSeen = make(map[string]bool)
	}
	if r.binaryTargetSeen[tgt.Path] {
		r.reconMu.Unlock()
		return false
	}
	r.binaryTargetSeen[tgt.Path] = true
	r.pendingBinaryTargets = append(r.pendingBinaryTargets, tgt)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// DrainBinaryTargets pops queued native binary targets waiting for binary analysis/fuzzing.
func (r *CRSRuntime) DrainBinaryTargets(limit int) []CRSBinaryTarget {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingBinaryTargets) == 0 {
		return nil
	}
	n := len(r.pendingBinaryTargets)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSBinaryTarget(nil), r.pendingBinaryTargets[:n]...)
	r.pendingBinaryTargets = r.pendingBinaryTargets[n:]
	return out
}

// DrainBinarySeeds pops queued binary seeds upon FuzzManager daemon startup/injection.
func (r *CRSRuntime) DrainBinarySeeds(limit int) []CRSSeedPayload {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingBinarySeeds) == 0 {
		return nil
	}
	n := len(r.pendingBinarySeeds)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSSeedPayload(nil), r.pendingBinarySeeds[:n]...)
	r.pendingBinarySeeds = r.pendingBinarySeeds[n:]
	return out
}

// QueueHTTPSeed queues a structured HTTP/JSON/XML template seed strictly for APIFuzzMgr.
func (r *CRSRuntime) QueueHTTPSeed(seed CRSSeedPayload) bool {
	if r == nil {
		return false
	}
	pat := strings.TrimSpace(seed.Pattern)
	if pat == "" && len(seed.RawBytes) == 0 {
		return false
	}
	seed.Kind = "http"
	if pat == "" {
		pat = string(seed.RawBytes)
	}
	seed.Pattern = pat
	seed.RawBytes = nil
	key := fmt.Sprintf("http:%s:%s:%s:%s:%s",
		strings.ToUpper(strings.TrimSpace(seed.SinkClass)),
		strings.ToUpper(strings.TrimSpace(seed.Method)),
		strings.TrimSpace(seed.Path),
		strings.TrimSpace(seed.Param),
		pat,
	)
	r.reconMu.Lock()
	if r.httpSeedSeen == nil {
		r.httpSeedSeen = make(map[string]bool)
	}
	if r.httpSeedSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.httpSeedSeen[key] = true
	r.pendingHTTPSeeds = append(r.pendingHTTPSeeds, seed)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// DrainHTTPSeeds pops queued HTTP template seeds upon APIFuzzManager daemon startup/injection.
func (r *CRSRuntime) DrainHTTPSeeds(limit int) []CRSSeedPayload {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingHTTPSeeds) == 0 {
		return nil
	}
	n := len(r.pendingHTTPSeeds)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSSeedPayload(nil), r.pendingHTTPSeeds[:n]...)
	r.pendingHTTPSeeds = r.pendingHTTPSeeds[n:]
	return out
}

// RecordAuthArtifact registers an extracted cookie/JWT/API-key tagged with principal tier.
func (r *CRSRuntime) RecordAuthArtifact(a CRSAuthArtifact) bool {
	if r == nil || strings.TrimSpace(a.Value) == "" {
		return false
	}
	a.Kind = strings.ToLower(strings.TrimSpace(a.Kind))
	a.PrincipalTier = strings.ToLower(strings.TrimSpace(a.PrincipalTier))
	if a.PrincipalTier == "" {
		low := strings.ToLower(a.Header + " " + a.OriginURL)
		switch {
		case strings.Contains(low, "admin"):
			a.PrincipalTier = "admin"
		case strings.Contains(low, "service") || strings.Contains(low, "internal") || a.Kind == "api_key":
			a.PrincipalTier = "service"
		default:
			a.PrincipalTier = "user_a"
		}
	}
	key := a.Kind + "|" + a.PrincipalTier + "|" + a.Value
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if r.authSeen == nil {
		r.authSeen = make(map[string]bool)
	}
	if r.authSeen[key] {
		return false
	}
	r.authSeen[key] = true
	r.pendingAuthArtifacts = append(r.pendingAuthArtifacts, a)
	return true
}

// PeekAuthArtifacts snapshots extracted auth artifacts.
func (r *CRSRuntime) PeekAuthArtifacts() []CRSAuthArtifact {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSAuthArtifact(nil), r.pendingAuthArtifacts...)
}

// RecordTechFingerprint stores discovered technology/service fingerprints for CVE/protocol correlation.
func (r *CRSRuntime) RecordTechFingerprint(fp CRSTechFingerprint) bool {
	if r == nil || strings.TrimSpace(fp.Tech) == "" {
		return false
	}
	key := fmt.Sprintf("%s|%s|%s|%d", strings.ToLower(fp.Target), strings.ToLower(fp.Tech), strings.ToLower(fp.Version), fp.Port)
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if r.techSeen == nil {
		r.techSeen = make(map[string]bool)
	}
	if r.techSeen[key] {
		return false
	}
	r.techSeen[key] = true
	r.discoveredTechs = append(r.discoveredTechs, fp)
	return true
}

// PeekTechFingerprints snapshots discovered tech stacks.
func (r *CRSRuntime) PeekTechFingerprints() []CRSTechFingerprint {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSTechFingerprint(nil), r.discoveredTechs...)
}

// QueueMobileTarget records an uploaded or discovered Android APK/AAB target for mobile_apk_audit/Frida testing.
func (r *CRSRuntime) QueueMobileTarget(m CRSMobileTarget) bool {
	if r == nil {
		return false
	}
	m.Path = strings.TrimSpace(m.Path)
	m.URL = strings.TrimSpace(m.URL)
	m.Package = strings.TrimSpace(m.Package)
	if m.Path == "" && m.URL == "" && m.Package == "" {
		return false
	}
	key := strings.ToLower(m.Path + "|" + m.URL + "|" + m.Package)
	r.reconMu.Lock()
	if r.mobileTargetSeen == nil {
		r.mobileTargetSeen = make(map[string]bool)
	}
	if r.mobileTargetSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.mobileTargetSeen[key] = true
	r.pendingMobileTargets = append(r.pendingMobileTargets, m)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// DrainMobileTargets dequeues up to limit queued mobile targets.
func (r *CRSRuntime) DrainMobileTargets(limit int) []CRSMobileTarget {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingMobileTargets) == 0 {
		return nil
	}
	n := len(r.pendingMobileTargets)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSMobileTarget(nil), r.pendingMobileTargets[:n]...)
	r.pendingMobileTargets = r.pendingMobileTargets[n:]
	return out
}

// PeekMobileTargets returns a non-destructive copy of pending mobile targets.
func (r *CRSRuntime) PeekMobileTargets() []CRSMobileTarget {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSMobileTarget(nil), r.pendingMobileTargets...)
}

// ConsumeMobileTarget marks matching queued mobile targets as audited so OODA
// discovery queues clear when mobile_apk_audit processes an APK/package.
func (r *CRSRuntime) ConsumeMobileTarget(apkPath, pkgName string) int {
	if r == nil {
		return 0
	}
	pathLow := strings.ToLower(strings.TrimSpace(apkPath))
	baseLow := strings.ToLower(filepath.Base(strings.TrimSpace(apkPath)))
	if baseLow == "." || baseLow == string(filepath.Separator) {
		baseLow = ""
	}
	pkgLow := strings.ToLower(strings.TrimSpace(pkgName))

	r.reconMu.Lock()
	if len(r.pendingMobileTargets) == 0 {
		r.reconMu.Unlock()
		return 0
	}
	kept := r.pendingMobileTargets[:0]
	removed := 0
	for _, m := range r.pendingMobileTargets {
		uLow := strings.ToLower(strings.TrimSpace(m.URL))
		mPkgLow := strings.ToLower(strings.TrimSpace(m.Package))
		matched := false
		if pathLow != "" && (uLow == pathLow || (baseLow != "" && strings.HasSuffix(uLow, "/"+baseLow))) {
			matched = true
		}
		if !matched && pkgLow != "" && mPkgLow != "" && mPkgLow == pkgLow {
			matched = true
		}
		if !matched && mPkgLow != "" && pathLow != "" && strings.Contains(pathLow, mPkgLow) {
			matched = true
		}
		if matched {
			removed++
			continue
		}
		kept = append(kept, m)
	}
	r.pendingMobileTargets = kept
	r.reconMu.Unlock()
	if removed > 0 {
		_ = r.writeCheckpointLockedSafe()
	}
	return removed
}

// QueueExtensionTarget records an uploaded or discovered browser extension target
// for worker_extension auditing and Computer Use extension loading.
// If an earlier pre-unpack stub matches by URL, Path, or ExtensionID, it enriches in-place.
func (r *CRSRuntime) QueueExtensionTarget(e CRSExtensionTarget) bool {
	if r == nil {
		return false
	}
	e.Path = strings.TrimSpace(e.Path)
	e.URL = strings.TrimSpace(e.URL)
	e.Name = strings.TrimSpace(e.Name)
	e.ExtensionID = strings.TrimSpace(e.ExtensionID)
	if e.Path == "" && e.URL == "" && e.ExtensionID == "" {
		return false
	}
	key := strings.ToLower(e.Path + "|" + e.URL + "|" + e.ExtensionID)
	r.reconMu.Lock()
	if r.extensionTargetSeen == nil {
		r.extensionTargetSeen = make(map[string]bool)
	}
	for i := range r.pendingExtensionTargets {
		cur := &r.pendingExtensionTargets[i]
		sameURL := e.URL != "" && strings.EqualFold(cur.URL, e.URL)
		samePath := e.Path != "" && strings.EqualFold(cur.Path, e.Path)
		sameID := e.ExtensionID != "" && strings.EqualFold(cur.ExtensionID, e.ExtensionID)
		if sameURL || samePath || sameID {
			changed := false
			if e.Path != "" && (cur.Path == "" || !strings.EqualFold(cur.Path, e.Path)) {
				cur.Path = e.Path
				changed = true
			}
			if e.URL != "" && cur.URL == "" {
				cur.URL = e.URL
				changed = true
			}
			if e.Name != "" && cur.Name == "" {
				cur.Name = e.Name
				changed = true
			}
			if e.Version != "" && cur.Version == "" {
				cur.Version = e.Version
				changed = true
			}
			if e.ManifestVer > 0 && cur.ManifestVer == 0 {
				cur.ManifestVer = e.ManifestVer
				changed = true
			}
			if e.ExtensionID != "" && cur.ExtensionID == "" {
				cur.ExtensionID = e.ExtensionID
				changed = true
			}
			if len(e.BrowserEngines) > 0 && len(cur.BrowserEngines) == 0 {
				cur.BrowserEngines = append([]string(nil), e.BrowserEngines...)
				changed = true
			}
			if e.Audited && !cur.Audited {
				cur.Audited = true
				changed = true
			}
			r.extensionTargetSeen[key] = true
			r.reconMu.Unlock()
			if changed {
				_ = r.writeCheckpointLockedSafe()
			}
			return changed
		}
	}
	if r.extensionTargetSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.extensionTargetSeen[key] = true
	r.pendingExtensionTargets = append(r.pendingExtensionTargets, e)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// MarkExtensionTargetAudited marks matching extension targets as dynamically audited so
// pending_extension_targets drains for OODA while preserving unpacked paths for Computer Use.
func (r *CRSRuntime) MarkExtensionTargetAudited(refs ...string) int {
	if r == nil || len(refs) == 0 {
		return 0
	}
	need := map[string]bool{}
	for _, ref := range refs {
		if s := strings.ToLower(strings.TrimSpace(ref)); s != "" {
			need[s] = true
		}
	}
	if len(need) == 0 {
		return 0
	}
	r.reconMu.Lock()
	marked := 0
	for i := range r.pendingExtensionTargets {
		et := &r.pendingExtensionTargets[i]
		if et.Audited {
			continue
		}
		if (et.Path != "" && need[strings.ToLower(et.Path)]) ||
			(et.URL != "" && need[strings.ToLower(et.URL)]) ||
			(et.ExtensionID != "" && need[strings.ToLower(et.ExtensionID)]) ||
			(et.Name != "" && need[strings.ToLower(et.Name)]) {
			et.Audited = true
			marked++
		}
	}
	r.reconMu.Unlock()
	if marked > 0 {
		_ = r.writeCheckpointLockedSafe()
	}
	return marked
}

// PeekExtensionTargets returns a non-destructive copy of queued browser extension targets.
func (r *CRSRuntime) PeekExtensionTargets() []CRSExtensionTarget {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSExtensionTarget(nil), r.pendingExtensionTargets...)
}

// QueueCloudSurface records a cloud IAM/storage/K8s/IaC target for cloud_audit_surface or k8s_surface_audit.
func (r *CRSRuntime) QueueCloudSurface(cs CRSCloudSurface) bool {
	if r == nil {
		return false
	}
	cs.Target = strings.TrimSpace(cs.Target)
	if cs.Target == "" {
		return false
	}
	cs.Kind = strings.ToLower(strings.TrimSpace(cs.Kind))
	cs.Provider = strings.ToLower(strings.TrimSpace(cs.Provider))
	key := cs.Kind + "|" + cs.Provider + "|" + strings.ToLower(cs.Target)
	r.reconMu.Lock()
	if r.cloudSurfaceSeen == nil {
		r.cloudSurfaceSeen = make(map[string]bool)
	}
	if r.cloudSurfaceSeen[key] {
		r.reconMu.Unlock()
		return false
	}
	r.cloudSurfaceSeen[key] = true
	r.pendingCloudSurfaces = append(r.pendingCloudSurfaces, cs)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
	return true
}

// DrainCloudSurfaces dequeues up to limit queued cloud/K8s targets.
func (r *CRSRuntime) DrainCloudSurfaces(limit int) []CRSCloudSurface {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	if len(r.pendingCloudSurfaces) == 0 {
		return nil
	}
	n := len(r.pendingCloudSurfaces)
	if limit > 0 && limit < n {
		n = limit
	}
	out := append([]CRSCloudSurface(nil), r.pendingCloudSurfaces[:n]...)
	r.pendingCloudSurfaces = r.pendingCloudSurfaces[n:]
	return out
}

// PeekCloudSurfaces returns a non-destructive copy of queued cloud/K8s targets.
func (r *CRSRuntime) PeekCloudSurfaces() []CRSCloudSurface {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return append([]CRSCloudSurface(nil), r.pendingCloudSurfaces...)
}

// ConsumeCloudSurface removes matching queued cloud/K8s surfaces after audit completion.
func (r *CRSRuntime) ConsumeCloudSurface(targets ...string) int {
	if r == nil || len(targets) == 0 {
		return 0
	}
	want := make(map[string]bool, len(targets)*2)
	for _, t := range targets {
		norm := strings.ToLower(strings.TrimRight(strings.TrimSpace(t), "/"))
		if norm == "" {
			continue
		}
		want[norm] = true
		if h := strings.ToLower(extractHostFromRawURL(norm)); h != "" {
			want[h] = true
		}
	}
	if len(want) == 0 {
		return 0
	}
	r.reconMu.Lock()
	if len(r.pendingCloudSurfaces) == 0 {
		r.reconMu.Unlock()
		return 0
	}
	kept := r.pendingCloudSurfaces[:0]
	removed := 0
	for _, cs := range r.pendingCloudSurfaces {
		tNorm := strings.ToLower(strings.TrimRight(strings.TrimSpace(cs.Target), "/"))
		tHost := strings.ToLower(extractHostFromRawURL(tNorm))
		if want[tNorm] || (tHost != "" && want[tHost]) {
			removed++
			continue
		}
		kept = append(kept, cs)
	}
	r.pendingCloudSurfaces = kept
	r.reconMu.Unlock()
	if removed > 0 {
		_ = r.writeCheckpointLockedSafe()
	}
	return removed
}

// ReconQueuesSummary returns lightweight counters for graph_overview and lifecycle guards.
func (r *CRSRuntime) ReconQueuesSummary() map[string]int {
	if r == nil {
		return nil
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	pendingExt := 0
	for _, et := range r.pendingExtensionTargets {
		if !et.Audited {
			pendingExt++
		}
	}
	return map[string]int{
		"pending_endpoints":         len(r.pendingEndpoints),
		"pending_binary_seeds":      len(r.pendingBinarySeeds),
		"pending_binary_targets":    len(r.pendingBinaryTargets),
		"pending_http_seeds":        len(r.pendingHTTPSeeds),
		"pending_mobile_targets":    len(r.pendingMobileTargets),
		"pending_extension_targets": pendingExt,
		"pending_cloud_surfaces":    len(r.pendingCloudSurfaces),
		"auth_artifacts":            len(r.pendingAuthArtifacts),
		"tech_fingerprints":         len(r.discoveredTechs),
	}
}

// HasRunningDaemons reports separately whether native FuzzMgr or APIFuzzMgr sessions are live.
func (r *CRSRuntime) HasRunningDaemons() (binaryRunning bool, apiRunning bool) {
	if r == nil || r.paused.Load() {
		return false, false
	}
	if r.FuzzMgr != nil {
		for _, s := range r.FuzzMgr.ListSessions() {
			if s.IsRunning {
				binaryRunning = true
				break
			}
		}
	}
	if r.APIFuzzMgr != nil {
		for _, s := range r.APIFuzzMgr.ListSessions() {
			if s.IsRunning {
				apiRunning = true
				break
			}
		}
	}
	return binaryRunning, apiRunning
}

// HasQueuedWork reports unconsumed items currently sitting in the recon/seed queues.
func (r *CRSRuntime) HasQueuedWork() (endpoints, httpSeeds, binarySeeds int) {
	if r == nil || r.paused.Load() {
		return 0, 0, 0
	}
	r.reconMu.Lock()
	defer r.reconMu.Unlock()
	return len(r.pendingEndpoints), len(r.pendingHTTPSeeds), len(r.pendingBinarySeeds)
}

// ConsumeQueuedBinaryTargets drains queued ELF/PE/JNI targets and prepares actionable
// corpora/fuzzing specs (compiling standalone/libFuzzer JNI harnesses when toolchains exist
// or feeding seeds into active FuzzManager sessions).
func (r *CRSRuntime) ConsumeQueuedBinaryTargets(ctx context.Context, limit int) (started []string, consumed []CRSBinaryTarget) {
	if r == nil || r.paused.Load() || r.FuzzMgr == nil {
		return nil, nil
	}
	targets := r.DrainBinaryTargets(limit)
	if len(targets) == 0 {
		return nil, nil
	}
	defer func() { _ = r.writeCheckpointLockedSafe() }()
	workBase := r.WorkRoot()
	for _, tgt := range targets {
		consumed = append(consumed, tgt)
		if strings.TrimSpace(tgt.Path) == "" {
			continue
		}
		if ctx == nil {
			ctx = r.Context()
		}
		// Ensure an initial corpus exists alongside the binary harness so libFuzzer/QEMU can start cleanly.
		sessBase := strings.TrimSuffix(filepath.Base(tgt.Path), filepath.Ext(tgt.Path))
		if sessBase == "" {
			sessBase = "bin_target"
		}
		parentDir := workBase
		if parentDir == "" {
			parentDir = filepath.Dir(tgt.Path)
		}
		corpusDir := filepath.Join(parentDir, "jni_corpora", sessBase)
		_ = os.MkdirAll(corpusDir, 0o755)
		seedPath := filepath.Join(corpusDir, "seed_init")
		if _, err := os.Stat(seedPath); err != nil {
			_ = os.WriteFile(seedPath, []byte("ARTEX_JNI_INIT\x00"), 0o644)
		}
		fuzzBin := tgt.HarnessC + ".fuzzer"
		chosenEngine := "libfuzzer"
		var extraFuzzArgs []string
		archLow := strings.ToLower(strings.TrimSpace(tgt.ArchHint))
		isCrossARM := strings.Contains(archLow, "aarch64") || strings.Contains(archLow, "arm")
		if tgt.Kind == "jni_so" && strings.TrimSpace(tgt.HarnessC) != "" {
			if _, stErr := os.Stat(fuzzBin); stErr != nil {
				cc := "clang"
				args := []string{"-DARTEX_LIBFUZZER", "-fsanitize=fuzzer,address", tgt.HarnessC, "-ldl", "-o", fuzzBin}
				if isCrossARM && runtime.GOARCH == "amd64" {
					clangTarget := "aarch64-linux-gnu"
					gccBin := "aarch64-linux-gnu-gcc"
					qemuBin := "qemu-aarch64-static"
					if !strings.Contains(archLow, "aarch64") {
						clangTarget = "arm-linux-gnueabihf"
						gccBin = "arm-linux-gnueabihf-gcc"
						qemuBin = "qemu-arm-static"
					}
					// First attempt cross-compiled LibFuzzer only when clang + sysroot + qemu-user exist.
					if _, qErr := exec.LookPath(qemuBin); qErr == nil {
						if _, aflErr := exec.LookPath("afl-fuzz"); aflErr == nil {
							// Cross-compile standalone target for AFL++ QEMU mode (-Q) without broken x86 libfuzzer archive linkage.
							cc = gccBin
							args = []string{"-DARTEX_STANDALONE_RUNNER", tgt.HarnessC, "-ldl", "-o", fuzzBin}
							chosenEngine = "aflpp"
							extraFuzzArgs = []string{"-Q"}
						} else if _, cErr := exec.LookPath("clang"); cErr == nil {
							cc = "clang"
							args = []string{"--target=" + clangTarget, "-DARTEX_LIBFUZZER", "-fsanitize=fuzzer,address", tgt.HarnessC, "-ldl", "-o", fuzzBin}
						} else {
							cc = gccBin
							args = []string{"-DARTEX_STANDALONE_RUNNER", tgt.HarnessC, "-ldl", "-o", fuzzBin}
						}
					} else {
						// No cross-arch emulator on host: record unavailable tool & skip malformed libfuzzer launch
						// so planner pivots to forge_concolic_solve_path / cpg_scan_taint_paths cleanly.
						if r.TaskID > 0 {
							GetTaskBlackboard(r.TaskID).RecordFailure(FailureClassification{
								Class:     FailToolUnavailable,
								Pivots:    []string{"forge_concolic_solve_path", "cpg_scan_taint_paths"},
								Directive: fmt.Sprintf("Cross-arch runtime %s absent for JNI target %s (%s); pivot to angr concolic / CPG taint analysis.", qemuBin, tgt.Path, tgt.ArchHint),
							})
						}
						fuzzBin = ""
					}
				}
				if fuzzBin != "" {
					cctx, ccancel := context.WithTimeout(ctx, 12*time.Second)
					_, cerr := sandbox.RunToolExec(cctx, sandbox.ExecRequest{Program: cc, Args: args, WorkingDir: filepath.Dir(tgt.HarnessC)})
					ccancel()
					if cerr != nil {
						if r.TaskID > 0 {
							GetTaskBlackboard(r.TaskID).RecordFailure(FailureClassification{
								Class:     FailBuildError,
								Pivots:    []string{"forge_concolic_solve_path", "cpg_scan_taint_paths"},
								Directive: fmt.Sprintf("JNI harness compile failed (%s): %v", cc, cerr),
							})
						}
						fuzzBin = ""
					}
				}
			}
		}
		if fuzzBin == "" && tgt.Kind != "jni_so" {
			if _, stErr := os.Stat(tgt.Path); stErr == nil {
				fuzzBin = tgt.Path
			}
		}
		if fuzzBin != "" {
			if _, err := os.Stat(fuzzBin); err == nil {
				sid := "bin_" + sessBase + "_" + fmt.Sprintf("%d", time.Now().Unix()%100000)
				maxTime, plateauSec := resolveBinaryFuzzBudgets(r.TaskID)
				if tel, serr := r.FuzzMgr.StartSession(ctx, sid, fuzzBin, corpusDir, chosenEngine, "", maxTime, plateauSec, filepath.Join(parentDir, "jni_artifacts", sessBase), extraFuzzArgs); serr == nil && tel != nil {
					started = append(started, tel.SessionID)
				}
			}
		}
	}
	return started, consumed
}

// FlushQueuedToRunningDaemons pushes queued HTTP/binary seeds directly into matching active daemons.
func (r *CRSRuntime) FlushQueuedToRunningDaemons() (flushedHTTP, flushedBinary int) {
	if r == nil || r.paused.Load() {
		return 0, 0
	}
	startedBins, _ := r.ConsumeQueuedBinaryTargets(r.Context(), 4)
	flushedBinary += len(startedBins)
	binRun, apiRun := r.HasRunningDaemons()
	drainLimit := 32
	if EffectiveCapabilityProfile(r.TaskID).IsUnlimited {
		drainLimit = 0
	}
	if apiRun && r.APIFuzzMgr != nil {
		var liveAPI []string
		for _, s := range r.APIFuzzMgr.ListSessions() {
			if s.IsRunning {
				liveAPI = append(liveAPI, s.SessionID)
			}
		}
		if len(liveAPI) > 0 {
			for _, hs := range r.DrainHTTPSeeds(drainLimit) {
				seed := map[string]any{
					"method":  hs.Method,
					"path":    hs.Path,
					"param":   hs.Param,
					"pattern": hs.Pattern,
					"class":   hs.SinkClass,
					"source":  hs.Source,
				}
				for _, sid := range liveAPI {
					if r.APIFuzzMgr.InjectSeed(sid, seed) == nil {
						flushedHTTP++
					}
				}
			}
			for _, ep := range r.DrainEndpoints(drainLimit) {
				seed := map[string]any{
					"method": ep.Method,
					"url":    ep.URL,
					"source": ep.Source,
				}
				if len(ep.Params) > 0 {
					seed["params"] = ep.Params
				}
				for _, sid := range liveAPI {
					if r.APIFuzzMgr.InjectSeed(sid, seed) == nil {
						flushedHTTP++
					}
				}
			}
		}
	}
	if binRun && r.FuzzMgr != nil {
		var liveBin []string
		for _, s := range r.FuzzMgr.ListSessions() {
			if s.IsRunning {
				liveBin = append(liveBin, s.SessionID)
			}
		}
		if len(liveBin) > 0 {
			for _, bs := range r.DrainBinarySeeds(drainLimit) {
				for _, sid := range liveBin {
					if _, err := r.FuzzMgr.InjectSeed(sid, bs.RawBytes, bs.Source); err == nil {
						flushedBinary++
					}
				}
			}
		}
	}
	return flushedHTTP, flushedBinary
}

// HasPendingWork reports whether background fuzz/API daemons are live OR unconsumed recon/seed work exists.
func (r *CRSRuntime) HasPendingWork() bool {
	if r == nil || r.paused.Load() {
		return false
	}
	binRun, apiRun := r.HasRunningDaemons()
	if binRun || apiRun {
		return true
	}
	ep, hs, bs := r.HasQueuedWork()
	if ep > 0 || hs > 0 || bs > 0 {
		return true
	}
	r.reconMu.Lock()
	bt := len(r.pendingBinaryTargets)
	r.reconMu.Unlock()
	return bt > 0
}

// HarvestReconArtifacts scans taskDir for jsmap/miniapp-audit/crawler/probe JSON artifacts using
// an mtime+size cache and strict scopeCheck filtering before queueing endpoints or auth tokens.
func (r *CRSRuntime) HarvestReconArtifacts(taskDir string, scopeCheck func(string) bool) (addedEndpoints, addedAuth, addedTech int) {
	if r == nil || strings.TrimSpace(taskDir) == "" {
		return 0, 0, 0
	}
	info, err := os.Stat(taskDir)
	if err != nil || !info.IsDir() {
		return 0, 0, 0
	}
	var seedOrigins []string
	seenOrigins := map[string]bool{}
	addOrigin := func(raw string) {
		u, perr := url.Parse(strings.TrimSpace(raw))
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		orig := u.Scheme + "://" + u.Host
		if !seenOrigins[orig] {
			seenOrigins[orig] = true
			seedOrigins = append(seedOrigins, orig)
		}
	}
	r.reconMu.Lock()
	for _, ep := range r.pendingEndpoints {
		addOrigin(ep.URL)
	}
	r.reconMu.Unlock()

	allowURL := func(u string) bool {
		u = strings.TrimSpace(u)
		if u == "" || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
			return false
		}
		addOrigin(u)
		if scopeCheck != nil {
			return scopeCheck(u)
		}
		return true
	}
	queueRelOrAbs := func(rawURL, method, source string) bool {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			return false
		}
		if allowURL(u) {
			return r.QueueEndpoint(CRSSeedEndpoint{Method: method, URL: u, Source: source})
		}
		if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") && len(seedOrigins) > 0 {
			full := strings.TrimRight(seedOrigins[0], "/") + u
			if allowURL(full) {
				return r.QueueEndpoint(CRSSeedEndpoint{Method: method, URL: full, Source: source})
			}
		}
		return false
	}

	processArtifactFile := func(path string, fi fs.FileInfo) {
		lower := strings.ToLower(path)
		baseName := strings.ToLower(fi.Name())
		inReconDir := strings.Contains(lower, "jsmap") || strings.Contains(lower, "miniapp-audit") || strings.Contains(lower, "api_recon") || strings.Contains(lower, "recon") || strings.Contains(lower, "runs")
		directReconFile := baseName == "api_static.txt" || baseName == "routes.txt" || baseName == "api_inline.txt" || baseName == "forms.txt" || baseName == "links.txt" ||
			baseName == "runtime_api.json" || baseName == "site_map.json" || baseName == "route_map.json" || baseName == "permissions_tree.json"
		isArtifact := directReconFile || (inReconDir && (strings.HasSuffix(lower, "report.json") || strings.HasSuffix(lower, "endpoints.txt") || strings.HasSuffix(lower, "urls.txt") || strings.HasSuffix(lower, "_manifest.json") || strings.HasSuffix(lower, "_graph.json")))
		if !isArtifact || fi.Size() > 8*1024*1024 {
			return
		}
		meta := harvestFileMeta{ModTime: fi.ModTime().UnixNano(), Size: fi.Size()}
		r.reconMu.Lock()
		prev, seen := r.harvestCache[path]
		if seen && prev == meta {
			r.reconMu.Unlock()
			return
		}
		if r.harvestCache == nil {
			r.harvestCache = make(map[string]harvestFileMeta)
		}
		r.harvestCache[path] = meta
		r.reconMu.Unlock()

		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return
		}
		if strings.HasSuffix(lower, ".txt") {
			srcTag := "recon_txt:" + baseName
			for _, line := range strings.Split(string(data), "\n") {
				ln := strings.TrimSpace(line)
				if ln == "" {
					continue
				}
				method := "GET"
				targetStr := ln
				if sp := strings.Fields(ln); len(sp) >= 2 {
					candMethod := strings.ToUpper(sp[0])
					switch candMethod {
					case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
						method = candMethod
						targetStr = sp[1]
					}
				}
				if queueRelOrAbs(targetStr, method, srcTag) {
					addedEndpoints++
				}
			}
			return
		}
		if baseName == "permissions_tree.json" {
			var arr []any
			if json.Unmarshal(data, &arr) == nil && len(arr) > 0 {
				var walkTree func([]any)
				walkTree = func(nodes []any) {
					for _, rawNode := range nodes {
						mNode, _ := rawNode.(map[string]any)
						if mNode == nil {
							continue
						}
						for _, fk := range []string{"url", "path", "link", "route"} {
							if u, _ := mNode[fk].(string); u != "" && queueRelOrAbs(u, "GET", "api_recon_perm_tree") {
								addedEndpoints++
							}
						}
						if children, ok := mNode["children"].([]any); ok {
							walkTree(children)
						}
					}
				}
				walkTree(arr)
				return
			}
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil || doc == nil {
			return
		}
		if targetStr, _ := doc["target"].(string); targetStr != "" {
			addOrigin(targetStr)
		}
		if baseStr, _ := doc["base"].(string); baseStr != "" {
			addOrigin(baseStr)
		}
		for _, field := range []string{"endpoints", "discovered_endpoints", "api_endpoints", "urls", "pages", "routes"} {
			if arr, ok := doc[field].([]any); ok {
				for _, item := range arr {
					switch tv := item.(type) {
					case string:
						if queueRelOrAbs(tv, "GET", filepath.Base(filepath.Dir(path))) {
							addedEndpoints++
						}
					case map[string]any:
						u, _ := tv["url"].(string)
						if u == "" {
							u, _ = tv["path"].(string)
						}
						m, _ := tv["method"].(string)
						if queueRelOrAbs(u, m, filepath.Base(filepath.Dir(path))) {
							addedEndpoints++
						}
					}
				}
			}
		}
		if baseName == "route_map.json" {
			for _, val := range doc {
				if entry, ok := val.(map[string]any); ok {
					u, _ := entry["link"].(string)
					if u == "" {
						u, _ = entry["url"].(string)
					}
					if queueRelOrAbs(u, "GET", "api_recon_route_map") {
						addedEndpoints++
					}
				}
			}
		}
		if baseName == "permissions_tree.json" {
			if entries, ok := doc["entries"].(map[string]any); ok {
				for _, val := range entries {
					if entry, ok := val.(map[string]any); ok {
						if u, _ := entry["url"].(string); queueRelOrAbs(u, "GET", "api_recon_perm_tree") {
							addedEndpoints++
						}
					}
				}
			}
		}
		if authObj, ok := doc["auth_artifacts"].(map[string]any); ok {
			if jwts, ok := authObj["jwt_tokens"].([]any); ok {
				for _, jt := range jwts {
					if tok, ok := jt.(string); ok && tok != "" {
						targetURL, _ := doc["target"].(string)
						if targetURL == "" || allowURL(targetURL) {
							if r.RecordAuthArtifact(CRSAuthArtifact{Kind: "jwt", Header: "Authorization", Value: "Bearer " + tok, OriginURL: targetURL}) {
								addedAuth++
							}
						}
					}
				}
			}
		}
		if techs, ok := doc["technologies"].([]any); ok {
			targetURL, _ := doc["target"].(string)
			for _, tItem := range techs {
				if ts, ok := tItem.(string); ok && ts != "" {
					if r.RecordTechFingerprint(CRSTechFingerprint{Target: targetURL, Tech: ts}) {
						addedTech++
					}
				}
			}
		}
		if baseName == "report.json" {
			r.ingestJSAuditCandidatesFromReport(data, allowURL)
		}
	}

	_ = filepath.WalkDir(taskDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "cmd-output", "fuzz_workspace", ".artex_cpg", ".artex_build":
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		processArtifactFile(path, fi)
		return nil
	})

	r.reconMu.Lock()
	jsDirs := append([]string(nil), r.pendingJSAuditDirs...)
	r.reconMu.Unlock()
	for _, dir := range jsDirs {
		repPath := filepath.Join(dir, "report.json")
		if fi, sErr := os.Stat(repPath); sErr == nil && fi.Mode().IsRegular() {
			processArtifactFile(repPath, fi)
		}
	}
	return addedEndpoints, addedAuth, addedTech
}

func (r *CRSRuntime) ingestJSAuditCandidatesFromReport(raw []byte, scopeAllow func(string) bool) (domCount, signCount int) {
	if r == nil || len(raw) == 0 {
		return 0, 0
	}
	var doc struct {
		Target           string `json:"target"`
		DomXSSCandidates []struct {
			Source     string `json:"source"`
			Sink       string `json:"sink"`
			Flow       string `json:"flow"`
			File       string `json:"file"`
			Line       int    `json:"line"`
			Confidence string `json:"confidence"`
			Excerpt    string `json:"excerpt"`
		} `json:"dom_xss_candidates"`
		SignCandidates []struct {
			Keyword string `json:"keyword"`
			File    string `json:"file"`
			Line    int    `json:"line"`
			Context string `json:"context"`
		} `json:"sign_candidates"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0, 0
	}
	if doc.Target != "" && scopeAllow != nil && !scopeAllow(doc.Target) {
		return 0, 0
	}
	if r.PG != nil && !r.PG.HasStore() && r.PS != nil && r.TaskID > 0 {
		r.PG.AttachStore(r.TaskID, r.PS)
	}
	for _, dx := range doc.DomXSSCandidates {
		if r.QueueHTTPSeed(CRSSeedPayload{
			Kind:      "http",
			SinkClass: "XSS",
			Method:    "GET",
			Path:      doc.Target,
			Param:     dx.Source,
			Pattern:   "<svg/onload=alert(1)>",
			Source:    "js_audit_dom_xss",
		}) {
			domCount++
		}
		if r.PG != nil {
			r.PG.Register(Primitive{
				Class:      ClassXSS,
				Name:       fmt.Sprintf("JS DOM-XSS Candidate (%s -> %s)", dx.Source, dx.Sink),
				Confidence: "inferred",
				Context: map[string]any{
					"source_tool": "js_audit",
					"file":        dx.File,
					"line":        dx.Line,
					"flow":        dx.Flow,
					"excerpt":     truncateUTF8Bytes(dx.Excerpt, 256),
				},
			})
		}
	}
	for _, sc := range doc.SignCandidates {
		if r.QueueHTTPSeed(CRSSeedPayload{
			Kind:      "http",
			SinkClass: "CRYPTO_WEAKNESS",
			Method:    "POST",
			Path:      doc.Target,
			Param:     sc.Keyword,
			Pattern:   truncateUTF8Bytes(sc.Context, 160),
			Source:    "js_audit_sign_candidate",
		}) {
			signCount++
		}
		if r.PG != nil && (strings.Contains(strings.ToLower(sc.Keyword), "hmac") || strings.Contains(strings.ToLower(sc.Keyword), "sign")) {
			r.PG.Register(Primitive{
				Class:      ClassCryptoWeakness,
				Name:       fmt.Sprintf("Client-Side Signing/HMAC Candidate (%s)", sc.Keyword),
				Confidence: "inferred",
				Context: map[string]any{
					"source_tool": "js_audit",
					"keyword":     sc.Keyword,
					"file":        sc.File,
					"line":        sc.Line,
					"context":     truncateUTF8Bytes(sc.Context, 256),
				},
			})
		}
	}
	return domCount, signCount
}

// SetEventNotifier registers the planner wakeup callback for real-time CRS events.
func (r *CRSRuntime) SetEventNotifier(fn CRSEventNotifyFunc) {
	if r == nil {
		return
	}
	r.notifyMu.Lock()
	r.onEvent = fn
	r.notifyMu.Unlock()
}

// EmitEvent records and forwards a coalesced CRS event to the planner unless paused.
func (r *CRSRuntime) EmitEvent(kind, sessionKey, detail string) {
	if r == nil || r.paused.Load() {
		return
	}
	throttleKey := kind + "|" + sessionKey
	now := time.Now()

	r.notifyMu.RLock()
	cb := r.onEvent
	r.notifyMu.RUnlock()

	r.mu.Lock()
	if prev, ok := r.lastNotify[throttleKey]; ok && now.Sub(prev) < 2*time.Second {
		r.mu.Unlock()
		return
	}
	r.lastNotify[throttleKey] = now
	r.mu.Unlock()

	if cb != nil && !r.paused.Load() {
		cb(kind, detail)
	}
}

func (r *CRSRuntime) ensureCrashWorkers() {
	if r == nil {
		return
	}
	r.crashPoolOnce.Do(func() {
		r.crashQueue = make(chan fuzzCrashJob, 64)
		r.crashQueued = make(map[string]bool)
		r.crashQueuedOrder = make([]string, 0, 128)
		const workers = 4
		for i := 0; i < workers; i++ {
			r.crashWg.Add(1)
			go func() {
				defer r.crashWg.Done()
				for {
					select {
					case <-r.ctx.Done():
						return
					case job, ok := <-r.crashQueue:
						if !ok {
							return
						}
						r.ingestCrashAsync(job.sessionID, job.crash)
					}
				}
			}()
		}
	})
}

func (r *CRSRuntime) drainCrashQueue() {
	if r == nil {
		return
	}
	if r.crashQueue != nil {
		for {
			select {
			case <-r.crashQueue:
			default:
				goto drained
			}
		}
	}
drained:
	r.crashSeenMu.Lock()
	if r.crashQueued != nil {
		clear(r.crashQueued)
	}
	r.crashQueuedOrder = nil
	r.crashSeenMu.Unlock()
}

func (r *CRSRuntime) handleFuzzManagerEvent(kind, sessionID, summary string, payload any) {
	if r == nil || r.paused.Load() {
		return
	}
	if kind == "crs_fuzz_crash" {
		if crash, ok := payload.(FuzzCrash); ok && r.TaskID > 0 {
			dedupKey := sessionID + "|" + crash.CrashType + "|" + crash.FaultAddress + "|" + crash.CrashInputPath
			r.ensureCrashWorkers()
			const maxCrashQueued = 1024
			r.crashSeenMu.Lock()
			if r.crashQueued == nil {
				r.crashQueued = make(map[string]bool)
			}
			already := r.crashQueued[dedupKey]
			if !already {
				for len(r.crashQueuedOrder) >= maxCrashQueued {
					oldest := r.crashQueuedOrder[0]
					r.crashQueuedOrder = r.crashQueuedOrder[1:]
					delete(r.crashQueued, oldest)
				}
				if cap(r.crashQueuedOrder) > maxCrashQueued*2 && len(r.crashQueuedOrder) <= maxCrashQueued {
					compact := make([]string, len(r.crashQueuedOrder), maxCrashQueued)
					copy(compact, r.crashQueuedOrder)
					r.crashQueuedOrder = compact
				}
				r.crashQueued[dedupKey] = true
				r.crashQueuedOrder = append(r.crashQueuedOrder, dedupKey)
			} else {
				for i, k := range r.crashQueuedOrder {
					if k == dedupKey {
						copy(r.crashQueuedOrder[i:], r.crashQueuedOrder[i+1:])
						r.crashQueuedOrder[len(r.crashQueuedOrder)-1] = dedupKey
						break
					}
				}
			}
			r.crashSeenMu.Unlock()
			if !already {
				select {
				case r.crashQueue <- fuzzCrashJob{sessionID: sessionID, crash: crash}:
				case <-r.ctx.Done():
				default:
					// Bounded queue saturated under crash storm; crash remains in FuzzManager ring buffer for triage.
				}
			}
		}
	} else if kind == "crs_fuzz_stagnation" {
		// FuzzManager.emitEvent already records FailStalledRepeat + AttemptOutcome cleanly.
	}
	r.EmitEvent(kind, sessionID, summary)
}

func (r *CRSRuntime) ingestCrashAsync(sessionID string, crash FuzzCrash) {
	if r == nil || r.paused.Load() || r.TaskID <= 0 {
		return
	}
	if r.PG != nil && r.PS != nil && !r.PG.HasStore() {
		r.PG.AttachStore(r.TaskID, r.PS)
	}
	reg := TaskCrashRegistry(r.TaskID)
	traceText := strings.TrimSpace(crash.TraceExcerpt)
	if traceText == "" {
		traceText = fmt.Sprintf("%s at %s", crash.CrashType, crash.FaultAddress)
	}
	if r.paused.Load() {
		return
	}
	cctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if cluster, isNew, err := reg.RegisterCrash(cctx, traceText, crash.CrashInputPath); err == nil && cluster != nil {
		if isNew && !r.paused.Load() {
			var (
				faultPC         string
				controllability string
				rcReport        *FaultLocalizationReport
			)
			tier := normalizeExploitabilityTier(cluster.Exploitability)
			isHighExploit := tier == "CRITICAL" || tier == "EXPLOITABLE" || tier == "HIGH"
			binPath := r.FuzzMgr.SessionBinary(sessionID)
			seedPath := strings.TrimSpace(cluster.PrimarySeedPath)
			if seedPath == "" {
				seedPath = strings.TrimSpace(crash.CrashInputPath)
			}

			// Bounded triage & root-cause linkage runs on the fixed crash-worker pool so fuzzer loops never block
			// and no unbounded goroutines are spawned.
			triageCtx, triageCancel := context.WithTimeout(r.Context(), 6*time.Second)
			if isHighExploit && binPath != "" && seedPath != "" {
				if bfi, bErr := os.Stat(binPath); bErr == nil && bfi.Mode().IsRegular() {
					if sfi, sErr := os.Stat(seedPath); sErr == nil && sfi.Mode().IsRegular() {
						dbgTS := NewToolSet(nil, "crs-crash-triage")
						dbgTS.SetTaskID(r.TaskID)
						if root := r.WorkRoot(); root != "" {
							dbgTS.SetRunDir(root)
						}
						if dbgRes, _, dbgErr := dbgTS.runHeadlessDebuggerTriage(triageCtx, binPath, seedPath, "", ""); dbgErr == nil && dbgRes != nil && dbgRes.Triage.Crashed {
							faultPC = strings.TrimSpace(dbgRes.Triage.FaultPC)
							controllability = strings.TrimSpace(dbgRes.Triage.Controllability)
						}
					}
				}
			}
			if cluster.Trace != nil {
				resolveFrameSource := func(fr NormalizedFrame) string {
					var cands []string
					if rawLoc := strings.TrimSpace(fr.RawLocation); rawLoc != "" {
						// Strip trailing :line or :line:col while preserving Windows drive colon.
						trimmed := rawLoc
						for i := 0; i < 2; i++ {
							if idx := strings.LastIndexByte(trimmed, ':'); idx > 1 {
								tail := trimmed[idx+1:]
								allDigits := len(tail) > 0
								for j := 0; j < len(tail); j++ {
									if tail[j] < '0' || tail[j] > '9' {
										allDigits = false
										break
									}
								}
								if allDigits {
									trimmed = trimmed[:idx]
									continue
								}
							}
							break
						}
						if trimmed != "" {
							cands = append(cands, trimmed)
						}
					}
					if sf := strings.TrimSpace(fr.File); sf != "" {
						cands = append(cands, sf)
						if root := r.WorkRoot(); root != "" {
							cands = append(cands, filepath.Join(root, sf))
						}
						if binPath != "" {
							cands = append(cands, filepath.Join(filepath.Dir(binPath), sf))
						}
					}
					for _, cand := range cands {
						lowSF := strings.ToLower(filepath.ToSlash(cand))
						if strings.HasPrefix(lowSF, "/usr/") || strings.Contains(lowSF, "sanitizer_common") || strings.Contains(lowSF, "/lib/") {
							continue
						}
						if fi, fErr := os.Stat(cand); fErr == nil && fi.Mode().IsRegular() {
							return cand
						}
					}
					return ""
				}
				for _, fr := range cluster.Trace.PrimaryStack {
					if fr.Line <= 0 {
						continue
					}
					sf := resolveFrameSource(fr)
					if sf == "" {
						continue
					}
					if rc, rcErr := reg.AnalyzeRootCause(triageCtx, sf, fr.Line, cluster.CrashType, ""); rcErr == nil && rc != nil && rc.Status == "success" {
						rcReport = rc
					}
					break
				}
			}
			triageCancel()

			if faultPC != "" || controllability != "" || rcReport != nil {
				reg.AttachTriageAndRootCause(cluster.Signature, faultPC, controllability, nil, rcReport)
			}

			if r.PG != nil && !r.paused.Load() {
				pClass := ClassMemoryCorruption
				if strings.TrimSpace(cluster.PrimitiveClass) != "" {
					pClass = normalizePrimitiveClass(cluster.PrimitiveClass)
				}
				pCtx := map[string]any{
					"session_id":       sessionID,
					"cluster_id":       cluster.ClusterID,
					"crash_type":       cluster.CrashType,
					"fault_address":    crash.FaultAddress,
					"crash_input_path": cluster.PrimarySeedPath,
					"exploitability":   cluster.Exploitability,
					"source_tool":      "fuzz_start_daemon",
				}
				if faultPC != "" {
					pCtx["fault_pc"] = faultPC
				}
				if controllability != "" {
					pCtx["controllability"] = controllability
				}
				if rcReport != nil {
					pCtx["root_cause_file"] = rcReport.RootCauseLocation.File
					pCtx["root_cause_line"] = rcReport.RootCauseLocation.Line
					pCtx["root_cause_slice"] = rcReport.SliceLines
					pCtx["tainted_variables"] = rcReport.TaintedVariables
					pCtx["remediation_recipe"] = rcReport.RemediationRecipe
				}
				r.PG.Register(Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Fuzz %s (%s)", cluster.CrashType, cluster.FaultSite),
					Confidence: "observed",
					Yields: []Capability{
						{Type: "CRASH_CLUSTER", Key: cluster.ClusterID, Value: cluster.PrimarySeedPath},
					},
					Context: pCtx,
				})
			}
		}
		return
	}
	// Fallback when trace_normalizer script/python is unavailable in minimal unit env:
	// record a fallback cluster in CrashRegistry as well as PrimitiveGraph.
	if r.paused.Load() || crash.CrashType == "" {
		return
	}
	cluster, isNewFallback := registerFallbackCrashCluster(reg, crash)
	if r.PG != nil && !r.paused.Load() && isNewFallback {
		clusterID := crash.CrashType
		seedPath := crash.CrashInputPath
		if cluster != nil {
			clusterID = cluster.ClusterID
			if cluster.PrimarySeedPath != "" {
				seedPath = cluster.PrimarySeedPath
			}
		}
		r.PG.Register(Primitive{
			Class:      ClassMemoryCorruption,
			Name:       fmt.Sprintf("Fuzz %s (%s)", crash.CrashType, crash.FaultAddress),
			Confidence: "observed",
			Yields: []Capability{
				{Type: "CRASH_CLUSTER", Key: clusterID, Value: seedPath},
			},
			Context: map[string]any{
				"session_id":       sessionID,
				"crash_type":       crash.CrashType,
				"fault_address":    crash.FaultAddress,
				"crash_input_path": seedPath,
				"source_tool":      "fuzz_start_daemon",
			},
		})
	}
}

func registerFallbackCrashCluster(reg *CrashBucketRegistry, crash FuzzCrash) (*CrashCluster, bool) {
	if reg == nil {
		return nil, true
	}
	sig := fmt.Sprintf("fallback|%s|%s", strings.TrimSpace(crash.CrashType), strings.TrimSpace(crash.FaultAddress))
	var seedSize int64
	if crash.CrashInputPath != "" {
		if fi, err := os.Stat(crash.CrashInputPath); err == nil {
			seedSize = fi.Size()
		}
	}
	now := time.Now().UTC()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.clusters == nil {
		reg.clusters = make(map[string]*CrashCluster)
	}
	if existing, ok := reg.clusters[sig]; ok {
		existing.HitCount++
		existing.LastSeen = now
		if crash.CrashInputPath != "" && existing.PrimarySeedPath != crash.CrashInputPath {
			existing.DuplicateSeeds = append(existing.DuplicateSeeds, crash.CrashInputPath)
		}
		return existing, false
	}
	cl := &CrashCluster{
		ClusterID:       sig,
		Signature:       sig,
		CrashType:       crash.CrashType,
		PrimitiveClass:  string(ClassMemoryCorruption),
		Exploitability:  "UNKNOWN",
		FaultSite:       crash.FaultAddress,
		PrimarySeedPath: crash.CrashInputPath,
		PrimarySeedSize: seedSize,
		DuplicateSeeds:  make([]string, 0),
		HitCount:        1,
		FirstSeen:       now,
		LastSeen:        now,
	}
	reg.clusters[sig] = cl
	return cl, true
}

func resolveBinaryFuzzBudgets(taskID int64) (maxTime, plateauSec int) {
	capProf := EffectiveCapabilityProfile(taskID)
	snap := config.Snapshot()
	rc := RuntimeConfigSnapshot()

	if capProf.IsUnlimited {
		maxTime = 0
		plateauSec = capProf.Protection.UnlimitedStallCutoff
		if plateauSec < 0 {
			plateauSec = 0
		}
	} else {
		if snap != nil && snap.Config.Sandbox.RunTimeoutSec > 0 {
			maxTime = snap.Config.Sandbox.RunTimeoutSec
		} else {
			baseSec := int(rc.EffectivePythonExecTimeout().Seconds())
			if baseSec < 180 {
				baseSec = 180
			}
			maxTime = baseSec
		}
		if capProf.FuzzPlateauStages > 0 {
			plateauSec = capProf.FuzzPlateauStages * 15
			if plateauSec < 30 {
				plateauSec = 30
			}
		} else {
			plateauSec = 30
		}
		if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
			maxTime = max(30, int(float64(maxTime)*rc.TimeoutScale))
			plateauSec = max(15, int(float64(plateauSec)*rc.TimeoutScale))
		}
	}

	if raw := strings.TrimSpace(os.Getenv("ARTEX_BINARY_FUZZ_MAX_TIME_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			maxTime = n
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_BINARY_FUZZ_PLATEAU_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			plateauSec = n
		}
	}
	return maxTime, plateauSec
}

func (r *CRSRuntime) handleAPIFuzzManagerEvent(kind, sessionID, summary string) {
	if r == nil || r.paused.Load() {
		return
	}
	if kind == "crs_api_stagnation" && r.TaskID > 0 {
		tb := GetTaskBlackboard(r.TaskID)
		pivots := []string{"pivot_to_api_fuzzbrain", "pivot_to_burp_manual_repeater_and_oob", "pivot_to_parser_differential"}
		tb.RecordFailure(FailureClassification{
			Class:     FailStalledRepeat,
			Pivots:    pivots,
			Directive: summary,
		})
		tb.RecordAttemptOutcome(AttemptOutcome{
			Host:            "api-fuzz:" + sessionID,
			EndpointPattern: sessionID,
			ToolName:        "api_fuzz_start_daemon",
			Class:           FailStalledRepeat,
			Success:         false,
			Technique:       "api_fuzzer_plateau",
			Directive:       strings.Join(pivots, ","),
			ErrorSample:     summary,
		})
	}
	r.EmitEvent(kind, sessionID, summary)
}

// Context returns the task-lifetime context for background CRS daemons.
func (r *CRSRuntime) Context() context.Context {
	if r == nil || r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

// AttachPrimitiveStore binds PostgreSQL persistence if it was not yet set.
func (r *CRSRuntime) AttachPrimitiveStore(ps *db.PrimitiveStore) {
	if r == nil || ps == nil {
		return
	}
	r.mu.Lock()
	if r.PG == nil {
		r.PG = NewPrimitiveGraph()
	}
	if r.PS == nil {
		r.PS = ps
	}
	if r.TaskID > 0 && r.PS != nil && !r.PG.HasStore() {
		r.PG.AttachStore(r.TaskID, r.PS)
	}
	r.mu.Unlock()
	if r.TaskID > 0 {
		tb := GetTaskBlackboard(r.TaskID)
		tb.AttachFailureStore(ps.FailureIntelligence())
	}
}

// Hydrate loads persisted primitives and failure intelligence from PostgreSQL once.
func (r *CRSRuntime) Hydrate(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	alreadyHydrated := r.hydrated
	ps := r.PS
	taskID := r.TaskID
	if !alreadyHydrated && ps != nil && taskID > 0 {
		r.hydrated = true
	}
	r.mu.Unlock()

	if ps == nil || taskID <= 0 {
		return nil
	}
	if !alreadyHydrated {
		if err := r.PG.HydrateFromStore(ctx); err != nil {
			r.mu.Lock()
			r.hydrated = false
			r.mu.Unlock()
			return err
		}
	}
	tb := GetTaskBlackboard(taskID)
	tb.AttachFailureStore(ps.FailureIntelligence())
	_ = tb.HydrateFailureIntelligence(ctx)
	return nil
}

// PauseDaemons cleanly suspends running background fuzzers and jobs when a task is paused,
// suppressing teardown events so plannerLoop stays asleep while keeping PrimitiveGraph and artifacts intact.
func (r *CRSRuntime) PauseDaemons() {
	if r == nil {
		return
	}
	r.paused.Store(true)
	now := time.Now().Unix()
	r.reconMu.Lock()
	if r.lastPausedAtUnix == 0 {
		r.lastPausedAtUnix = now
	}
	r.reconMu.Unlock()
	if r.FuzzMgr != nil {
		r.FuzzMgr.SuppressEvents(true)
		r.FuzzMgr.StopAll()
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.SuppressEvents(true)
		r.APIFuzzMgr.StopAll()
	}
	StopTaskBackgroundJobs(r.TaskID)
	_ = r.writeCheckpointLockedSafe()
}

// ResumeDaemons clears pause event suppression and accounts for paused wall-clock sleep in checkpoint budgets.
func (r *CRSRuntime) ResumeDaemons() {
	if r == nil {
		return
	}
	now := time.Now().Unix()
	var pausedDelta int64
	r.reconMu.Lock()
	if r.lastPausedAtUnix > 0 && now > r.lastPausedAtUnix {
		pausedDelta = now - r.lastPausedAtUnix
	}
	r.lastPausedAtUnix = 0
	if pausedDelta > 0 {
		for k, sp := range r.fuzzCheckpoints {
			sp.PausedDurationSec += pausedDelta
			r.fuzzCheckpoints[k] = sp
		}
		for k, sp := range r.apiCheckpoints {
			sp.PausedDurationSec += pausedDelta
			r.apiCheckpoints[k] = sp
		}
	}
	r.reconMu.Unlock()
	if pausedDelta > 0 {
		_ = r.writeCheckpointLockedSafe()
	}
	if r.FuzzMgr != nil {
		r.FuzzMgr.SuppressEvents(false)
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.SuppressEvents(false)
	}
	r.paused.Store(false)
}

// Close tears down live child processes (fuzzing daemons, background jobs),
// task-scoped session jars / bounty RoE governors, and ephemeral sandboxes
// while leaving PostgreSQL task_primitives intact.
func (r *CRSRuntime) Close() {
	if r == nil {
		return
	}
	r.paused.Store(true)
	if r.FuzzMgr != nil {
		r.FuzzMgr.SuppressEvents(true)
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.SuppressEvents(true)
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.drainCrashQueue()
	waitCh := make(chan struct{})
	go func() {
		r.crashWg.Wait()
		close(waitCh)
	}()
	select {
	case <-waitCh:
	case <-time.After(500 * time.Millisecond):
	}
	r.drainCrashQueue()
	if r.FuzzMgr != nil {
		r.FuzzMgr.StopAll()
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.StopAll()
	}
	if r.SandboxMgr != nil {
		r.SandboxMgr.CleanupAll()
	}
	StopTaskBackgroundJobs(r.TaskID)
	CleanupTaskSessions(r.TaskID)
	CleanupTaskBountyGovernor(r.TaskID)
}

var (
	globalCRSMu       sync.RWMutex
	globalCRSRuntimes = map[int64]*CRSRuntime{}

	crsCloseHooksMu sync.RWMutex
	crsCloseHooks   []func(taskID int64)
)

// RegisterCRSCloseHook registers a callback invoked when CloseTaskCRSRuntime(taskID)
// or CloseAllCRSRuntimes() tears down task-scoped runtime state (e.g. target guards, login breakers).
func RegisterCRSCloseHook(fn func(taskID int64)) {
	if fn == nil {
		return
	}
	crsCloseHooksMu.Lock()
	crsCloseHooks = append(crsCloseHooks, fn)
	crsCloseHooksMu.Unlock()
}

func runCRSCloseHooks(taskID int64) {
	if taskID <= 0 {
		return
	}
	crsCloseHooksMu.RLock()
	hooks := make([]func(taskID int64), len(crsCloseHooks))
	copy(hooks, crsCloseHooks)
	crsCloseHooksMu.RUnlock()
	for _, fn := range hooks {
		if fn != nil {
			fn(taskID)
		}
	}
}

// GetTaskCRSRuntime returns the shared CRSRuntime for taskID, creating and
// hydrating it when needed. Returns nil for non-positive task IDs.
func GetTaskCRSRuntime(taskID int64, ps *db.PrimitiveStore) *CRSRuntime {
	if taskID <= 0 {
		return nil
	}
	globalCRSMu.Lock()
	rt, ok := globalCRSRuntimes[taskID]
	if !ok {
		rt = NewCRSRuntime(taskID, ps)
		globalCRSRuntimes[taskID] = rt
	}
	globalCRSMu.Unlock()

	rt.AttachPrimitiveStore(ps)
	_ = rt.Hydrate(context.Background())
	if ResolveBurpConfig().Enabled {
		rt.EnsureBurpPoller()
	}
	return rt
}

// PeekTaskCRSRuntime returns an already-registered CRSRuntime without creating one.
func PeekTaskCRSRuntime(taskID int64) *CRSRuntime {
	if taskID <= 0 {
		return nil
	}
	globalCRSMu.RLock()
	rt := globalCRSRuntimes[taskID]
	globalCRSMu.RUnlock()
	return rt
}

// PauseTaskCRSDaemons suspends active CRS background daemons for taskID when pausing without destroying state.
func PauseTaskCRSDaemons(taskID int64) {
	if rt := PeekTaskCRSRuntime(taskID); rt != nil {
		rt.PauseDaemons()
	}
}

// ResumeTaskCRSDaemons re-arms event notifications for taskID when resuming a paused task.
func ResumeTaskCRSDaemons(taskID int64) {
	if rt := PeekTaskCRSRuntime(taskID); rt != nil {
		rt.ResumeDaemons()
	}
}

// CloseTaskCRSRuntime stops all active fuzzing daemons and ephemeral sandboxes
// for taskID, removes its in-memory runtime from the registry, and runs registered close hooks.
func CloseTaskCRSRuntime(taskID int64) {
	if taskID <= 0 {
		return
	}
	globalCRSMu.Lock()
	rt, ok := globalCRSRuntimes[taskID]
	if ok {
		delete(globalCRSRuntimes, taskID)
	}
	globalCRSMu.Unlock()

	if ok && rt != nil {
		rt.Close()
	}
	runCRSCloseHooks(taskID)
}

// CloseAllCRSRuntimes shuts down all live CRS runtimes on server exit.
func CloseAllCRSRuntimes() {
	globalCRSMu.Lock()
	all := make([]*CRSRuntime, 0, len(globalCRSRuntimes))
	for id, rt := range globalCRSRuntimes {
		all = append(all, rt)
		delete(globalCRSRuntimes, id)
	}
	globalCRSMu.Unlock()

	for _, rt := range all {
		if rt != nil {
			rt.Close()
			runCRSCloseHooks(rt.TaskID)
		}
	}
}

// RecordApprovedC2Session registers a verified ClassCodeExecution primitive into the task's
// PrimitiveGraph when a native C2 session receives explicit approval (preserving approval boundaries).
func (r *CRSRuntime) RecordApprovedC2Session(sessionDBID int64, sessionUUID, host, username, osName string) Primitive {
	if r == nil || r.PG == nil {
		return Primitive{}
	}
	if sessionDBID > 0 {
		r.recordedC2Mu.Lock()
		if r.recordedC2Sessions == nil {
			r.recordedC2Sessions = make(map[int64]bool)
		}
		alreadyRecorded := r.recordedC2Sessions[sessionDBID]
		if !alreadyRecorded {
			r.recordedC2Sessions[sessionDBID] = true
		}
		r.recordedC2Mu.Unlock()
		if alreadyRecorded {
			for _, existing := range r.PG.List() {
				if existing.Context != nil {
					if v, ok := existing.Context["c2_session_id"]; ok && fmt.Sprint(v) == fmt.Sprintf("%d", sessionDBID) {
						return existing
					}
				}
			}
		}
	}

	target := strings.TrimSpace(host)
	if target == "" {
		target = "target-host"
	}
	userLabel := strings.TrimSpace(username)
	if userLabel == "" {
		userLabel = "session"
	}
	identity := userLabel + "@" + target
	p := r.PG.Register(Primitive{
		Class:      ClassCodeExecution,
		Name:       fmt.Sprintf("Approved C2 Session #%d (%s)", sessionDBID, identity),
		Confidence: "verified",
		Yields: []Capability{
			{Type: "EXECUTION", Key: "C2_SHELL", Value: identity},
			{Type: "INTERNAL_ACCESS", Key: "HOST_PIVOT", Value: target},
		},
		Context: map[string]any{
			"c2_session_id":   sessionDBID,
			"c2_session_uuid": sessionUUID,
			"host":            target,
			"username":        username,
			"os":              osName,
			"evidence":        "approved_c2_session",
		},
	})
	if p.ID != "" {
		r.EmitEvent("crs_primitive_verified", p.ID, fmt.Sprintf("Approved C2 session #%d (%s) registered CODE_EXECUTION", sessionDBID, identity))
	}
	return p
}

// RecordApprovedC2SessionAndChain registers a verified CODE_EXECUTION primitive for an approved
// native C2 session and enqueues an authorized read-only next-hop post-session enumeration intent.
func RecordApprovedC2SessionAndChain(taskID, sessionDBID int64, sessionUUID, host, username, osName string, ts *db.ExplorationStore, as *db.AssetStore, ps *db.PrimitiveStore, notify func()) (Primitive, int64) {
	rt := GetTaskCRSRuntime(taskID, ps)
	var prim Primitive
	if rt != nil {
		prim = rt.RecordApprovedC2Session(sessionDBID, sessionUUID, host, username, osName)
	}
	if ts == nil || taskID <= 0 {
		return prim, 0
	}
	nextDim, nextAction := chainNext(dimRCE)
	spec := SpecialistRole(chainSpecialistForDim(nextDim))
	if spec == "" {
		spec = RoleExploitArchitect
	}
	target := strings.TrimSpace(host)
	if target == "" {
		target = fmt.Sprintf("session-%d", sessionDBID)
	}
	tmp := NewToolSet(ts, "c2-chain-hook")
	tmp.SetTaskID(taskID)
	if as != nil {
		tmp.SetAssetStore(as, as.Companies())
	}
	if ps != nil {
		tmp.SetPrimitiveStore(ps)
	}
	tmp.SetNotify(notify)
	summary := fmt.Sprintf("已批准 C2 会话 #%d (%s@%s, OS=%s) 下一跳只读枚举与利用链推进：%s",
		sessionDBID, strings.TrimSpace(username), target, strings.TrimSpace(osName), nextAction)
	var parentID int64
	if origin, err := ts.OriginFactID(); err == nil && origin > 0 {
		parentID = origin
	}
	iid, _, err := tmp.dispatchBlackboardIntentWithItem(intentItem{
		Summary:         summary,
		Dimension:       nextDim,
		Specialist:      string(spec),
		Priority:        9,
		C2SessionID:     sessionDBID,
		Hypothesis:      fmt.Sprintf("Approved C2 beacon session #%d provides host execution context for credential/config/pivot discovery.", sessionDBID),
		SuccessCriteria: "Collect host privilege context, service configs, and internal pivot paths via approved c2_task and record downstream primitives.",
	}, 0, parentID)
	if err != nil {
		return prim, 0
	}
	return prim, iid
}
