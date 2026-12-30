package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/guard"
)

// ─── Crash Data Structures ───────────────────────────────────────────────

// NormalizedFrame represents an individual sanitized stack frame.
type NormalizedFrame struct {
	Index         int    `json:"index"`
	OriginalIndex int    `json:"original_index"`
	Function      string `json:"function"`
	File          string `json:"file"`
	Line          int    `json:"line"`
	RawLocation   string `json:"raw_location"`
}

// NormalizedTrace represents a fully sanitized and categorized crash trace.
type NormalizedTrace struct {
	IsSanitizer        bool              `json:"is_sanitizer"`
	CrashType          string            `json:"crash_type"`
	PrimitiveClass     string            `json:"primitive_class"`
	Description        string            `json:"description"`
	FaultAddress       string            `json:"fault_address"`
	AddressClass       string            `json:"address_class"`
	AccessType         string            `json:"access_type"`
	AccessSize         int               `json:"access_size"`
	Exploitability     string            `json:"exploitability"`
	PrimaryStack       []NormalizedFrame `json:"primary_stack"`
	AllocStack         []NormalizedFrame `json:"alloc_stack,omitempty"`
	FreeStack          []NormalizedFrame `json:"free_stack,omitempty"`
	FaultSite          string            `json:"fault_site"`
	CanonicalSignature string            `json:"canonical_signature"`
}

// CrashCluster groups duplicate crashes sharing an identical canonical signature.
type CrashCluster struct {
	ClusterID       string                   `json:"cluster_id"`
	Signature       string                   `json:"signature"`
	CrashType       string                   `json:"crash_type"`
	PrimitiveClass  string                   `json:"primitive_class"`
	Exploitability  string                   `json:"exploitability"`
	FaultSite       string                   `json:"fault_site"`
	FaultPC         string                   `json:"fault_pc,omitempty"`
	Controllability string                   `json:"controllability,omitempty"`
	CyclicOffset    *int                     `json:"cyclic_offset,omitempty"`
	RootCause       *FaultLocalizationReport `json:"root_cause,omitempty"`
	PrimarySeedPath string                   `json:"primary_seed_path"`
	PrimarySeedSize int64                    `json:"primary_seed_size"`
	DuplicateSeeds  []string                 `json:"duplicate_seeds"`
	HitCount        int                      `json:"hit_count"`
	Trace           *NormalizedTrace         `json:"trace"`
	FirstSeen       time.Time                `json:"first_seen"`
	LastSeen        time.Time                `json:"last_seen"`
}

// FaultLocationSite identifies a specific code location with statement.
type FaultLocationSite struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Statement string `json:"statement"`
}

// FaultLocalizationReport contains backward slicing root cause analysis results.
type FaultLocalizationReport struct {
	Status            string            `json:"status"`
	SourceFile        string            `json:"source_file"`
	FaultLocation     FaultLocationSite `json:"fault_location"`
	RootCauseLocation FaultLocationSite `json:"root_cause_location"`
	TaintedVariables  []string          `json:"tainted_variables"`
	RemediationRecipe string            `json:"remediation_recipe"`
	SliceLineCount    int               `json:"slice_line_count"`
	SliceLines        []int             `json:"slice_lines"`
	IsInterprocedural bool              `json:"is_interprocedural"`
}

// ─── Crash Bucket Registry ───────────────────────────────────────────────

const (
	maxCrashClusters       = 2000
	maxDuplicateSeeds      = 500
	maxTaskCrashRegistries = 256
)

// CrashBucketRegistry provides thread-safe clustering and deduplication of crash dumps.
type CrashBucketRegistry struct {
	taskID   int64
	clusters map[string]*CrashCluster
	mu       sync.RWMutex
}

// NewCrashBucketRegistry initializes a new CrashBucketRegistry instance.
func NewCrashBucketRegistry() *CrashBucketRegistry {
	return &CrashBucketRegistry{
		clusters: make(map[string]*CrashCluster),
	}
}

// DefaultCrashRegistry is kept for legacy callers without task context; prefer TaskCrashRegistry / t.CrashRegistry().
var DefaultCrashRegistry = NewCrashBucketRegistry()

var (
	taskCrashMu         sync.Mutex
	taskCrashRegistries = map[int64]*CrashBucketRegistry{}
	taskCrashOrder      []int64
)

// TaskCrashRegistry returns the isolated CrashBucketRegistry scoped to taskID.
func TaskCrashRegistry(taskID int64) *CrashBucketRegistry {
	if taskID <= 0 {
		return NewCrashBucketRegistry()
	}
	taskCrashMu.Lock()
	defer taskCrashMu.Unlock()
	if r, ok := taskCrashRegistries[taskID]; ok {
		return r
	}
	if len(taskCrashRegistries) >= maxTaskCrashRegistries && len(taskCrashOrder) > 0 {
		oldest := taskCrashOrder[0]
		taskCrashOrder = taskCrashOrder[1:]
		delete(taskCrashRegistries, oldest)
	}
	r := &CrashBucketRegistry{
		taskID:   taskID,
		clusters: make(map[string]*CrashCluster),
	}
	taskCrashRegistries[taskID] = r
	taskCrashOrder = append(taskCrashOrder, taskID)
	return r
}

func cloneCrashCluster(c *CrashCluster) *CrashCluster {
	if c == nil {
		return nil
	}
	cp := *c
	cp.DuplicateSeeds = append([]string(nil), c.DuplicateSeeds...)
	if c.CyclicOffset != nil {
		off := *c.CyclicOffset
		cp.CyclicOffset = &off
	}
	if c.RootCause != nil {
		rc := *c.RootCause
		rc.TaintedVariables = append([]string(nil), c.RootCause.TaintedVariables...)
		rc.SliceLines = append([]int(nil), c.RootCause.SliceLines...)
		cp.RootCause = &rc
	}
	if c.Trace != nil {
		tr := *c.Trace
		if c.Trace.PrimaryStack != nil {
			tr.PrimaryStack = append([]NormalizedFrame(nil), c.Trace.PrimaryStack...)
		}
		if c.Trace.AllocStack != nil {
			tr.AllocStack = append([]NormalizedFrame(nil), c.Trace.AllocStack...)
		}
		if c.Trace.FreeStack != nil {
			tr.FreeStack = append([]NormalizedFrame(nil), c.Trace.FreeStack...)
		}
		cp.Trace = &tr
	}
	return &cp
}

func appendUniqueSeedBounded(dst []string, primary, cand string) []string {
	if cand == "" || cand == primary || len(dst) >= maxDuplicateSeeds {
		return dst
	}
	for _, s := range dst {
		if s == cand {
			return dst
		}
	}
	return append(dst, cand)
}

func evictOldestCrashClusterLocked(clusters map[string]*CrashCluster) {
	if len(clusters) < maxCrashClusters {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, v := range clusters {
		if oldestKey == "" || v.LastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.LastSeen
		}
	}
	if oldestKey != "" {
		delete(clusters, oldestKey)
	}
}

// CrashRegistry returns a task-isolated crash registry for this ToolSet so crash clusters never leak across tasks.
func (t *ToolSet) CrashRegistry() *CrashBucketRegistry {
	if t == nil {
		return NewCrashBucketRegistry()
	}
	if tid := t.currentTaskID(); tid > 0 {
		return TaskCrashRegistry(tid)
	}
	t.crashMu.Lock()
	defer t.crashMu.Unlock()
	if t.crashReg == nil {
		t.crashReg = NewCrashBucketRegistry()
	}
	return t.crashReg
}

// NormalizeTrace invokes the Python trace normalizer on raw ASan/UBSan stderr text.
func (r *CrashBucketRegistry) NormalizeTrace(ctx context.Context, rawTrace string) (*NormalizedTrace, error) {
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "trace_normalizer.py")
	out, err := runPythonTool(ctx, "", []string{scriptPath}, []byte(rawTrace))
	if err != nil {
		return nil, fmt.Errorf("trace normalizer failed: %w, out: %s", err, string(out))
	}

	var trace NormalizedTrace
	if err := json.Unmarshal(out, &trace); err != nil {
		return nil, fmt.Errorf("invalid normalizer json: %w", err)
	}
	return &trace, nil
}

// RegisterCrash ingests a crash trace, normalizes it, and maps it to a unique cluster.
// Returns (cluster, isNewUniqueBug, error).
func (r *CrashBucketRegistry) RegisterCrash(ctx context.Context, rawTrace string, seedPath string) (*CrashCluster, bool, error) {
	trace, err := r.NormalizeTrace(ctx, rawTrace)
	if err != nil {
		return nil, false, err
	}

	sig := trace.CanonicalSignature
	if sig == "" {
		sig = fmt.Sprintf("fallback_%s", trace.FaultSite)
	}

	var seedSize int64
	cleanSeed := strings.TrimSpace(seedPath)
	if cleanSeed != "" {
		cleanSeed = filepath.Clean(cleanSeed)
		if lfi, err := os.Lstat(cleanSeed); err == nil && lfi.Mode()&os.ModeSymlink == 0 && lfi.Mode().IsRegular() {
			seedSize = lfi.Size()
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clusters == nil {
		r.clusters = make(map[string]*CrashCluster)
	}

	now := time.Now().UTC()
	cluster, exists := r.clusters[sig]
	if !exists {
		evictOldestCrashClusterLocked(r.clusters)
		newCluster := &CrashCluster{
			ClusterID:       sig,
			Signature:       sig,
			CrashType:       trace.CrashType,
			PrimitiveClass:  trace.PrimitiveClass,
			Exploitability:  trace.Exploitability,
			FaultSite:       trace.FaultSite,
			PrimarySeedPath: cleanSeed,
			PrimarySeedSize: seedSize,
			DuplicateSeeds:  make([]string, 0),
			HitCount:        1,
			Trace:           trace,
			FirstSeen:       now,
			LastSeen:        now,
		}
		r.clusters[sig] = newCluster
		return cloneCrashCluster(newCluster), true, nil
	}

	// Duplicate occurrence of existing bug
	cluster.HitCount++
	cluster.LastSeen = now
	if cleanSeed != "" && cleanSeed != cluster.PrimarySeedPath {
		if seedSize > 0 && (cluster.PrimarySeedSize == 0 || seedSize < cluster.PrimarySeedSize) {
			if cluster.PrimarySeedPath != "" {
				cluster.DuplicateSeeds = appendUniqueSeedBounded(cluster.DuplicateSeeds, cleanSeed, cluster.PrimarySeedPath)
			}
			cluster.PrimarySeedPath = cleanSeed
			cluster.PrimarySeedSize = seedSize
		} else {
			cluster.DuplicateSeeds = appendUniqueSeedBounded(cluster.DuplicateSeeds, cluster.PrimarySeedPath, cleanSeed)
		}
	}

	return cloneCrashCluster(cluster), false, nil
}

// normalizeExploitabilityTier extracts the canonical severity tier from descriptive
// triage labels (e.g. "CRITICAL (Controlled Write)" -> "CRITICAL").
func normalizeExploitabilityTier(raw string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	if up == "" {
		return "UNKNOWN"
	}
	for _, tier := range []string{"CRITICAL", "EXPLOITABLE", "HIGH", "MEDIUM", "LOW"} {
		if up == tier || strings.HasPrefix(up, tier+" ") || strings.HasPrefix(up, tier+"(") || strings.HasPrefix(up, tier+":") {
			return tier
		}
	}
	return "UNKNOWN"
}

// ClusterBatch executes batch deduplication on a directory of crash files using crash_dedup_engine.py
// and populates the in-memory cluster registry so fuzz_get_unique_crashes reflects deduplicated bugs.
func (r *CrashBucketRegistry) ClusterBatch(ctx context.Context, crashDir string) (map[string]any, error) {
	trimmedDir := strings.TrimSpace(crashDir)
	if trimmedDir == "" {
		return nil, fmt.Errorf("crash_dir is required")
	}
	resolvedDir, err := filepath.EvalSymlinks(filepath.Clean(trimmedDir))
	if err != nil {
		return nil, fmt.Errorf("invalid crash_dir %q: %w", trimmedDir, err)
	}
	fi, serr := os.Stat(resolvedDir)
	if serr != nil || !fi.IsDir() {
		return nil, fmt.Errorf("crash_dir %q is not an accessible directory", trimmedDir)
	}
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "crash_dedup_engine.py")
	out, err := runPythonTool(ctx, resolvedDir, []string{scriptPath, "--crash-dir", resolvedDir}, nil)
	if err != nil {
		return nil, fmt.Errorf("batch dedup failed: %w, out: %s", err, string(out))
	}

	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("invalid dedup json: %w", err)
	}

	var batch struct {
		Clusters []CrashCluster `json:"clusters"`
	}
	if err := json.Unmarshal(out, &batch); err == nil && len(batch.Clusters) > 0 {
		now := time.Now().UTC()
		r.mu.Lock()
		if r.clusters == nil {
			r.clusters = make(map[string]*CrashCluster)
		}
		for _, cl := range batch.Clusters {
			sig := strings.TrimSpace(cl.Signature)
			if sig == "" {
				sig = strings.TrimSpace(cl.ClusterID)
			}
			if sig == "" {
				continue
			}
			cl.Signature = sig
			if cl.ClusterID == "" {
				cl.ClusterID = sig
			}
			if existing, ok := r.clusters[sig]; ok {
				existing.LastSeen = now
				if existing.Exploitability == "" && cl.Exploitability != "" {
					existing.Exploitability = cl.Exploitability
				}
				seenSeed := map[string]bool{}
				if existing.PrimarySeedPath != "" {
					seenSeed[existing.PrimarySeedPath] = true
				}
				for _, ds := range existing.DuplicateSeeds {
					if ds != "" {
						seenSeed[ds] = true
					}
				}
				allNewSeeds := make([]string, 0, 1+len(cl.DuplicateSeeds))
				if cl.PrimarySeedPath != "" {
					allNewSeeds = append(allNewSeeds, cl.PrimarySeedPath)
				}
				allNewSeeds = append(allNewSeeds, cl.DuplicateSeeds...)
				for _, sp := range allNewSeeds {
					if sp == "" || seenSeed[sp] {
						continue
					}
					seenSeed[sp] = true
					var sz int64
					if fi, serr := os.Stat(sp); serr == nil {
						sz = fi.Size()
					} else if sp == cl.PrimarySeedPath {
						sz = cl.PrimarySeedSize
					}
					if sz > 0 && (existing.PrimarySeedSize == 0 || sz < existing.PrimarySeedSize) {
						if existing.PrimarySeedPath != "" && existing.PrimarySeedPath != sp {
							existing.DuplicateSeeds = appendUniqueSeedBounded(existing.DuplicateSeeds, sp, existing.PrimarySeedPath)
						}
						existing.PrimarySeedPath = sp
						existing.PrimarySeedSize = sz
					} else {
						existing.DuplicateSeeds = appendUniqueSeedBounded(existing.DuplicateSeeds, existing.PrimarySeedPath, sp)
					}
				}
				if cl.HitCount > existing.HitCount {
					existing.HitCount = cl.HitCount
				}
				if existing.Trace == nil && cl.Trace != nil {
					existing.Trace = cl.Trace
				}
			} else {
				evictOldestCrashClusterLocked(r.clusters)
				nc := cl
				if nc.DuplicateSeeds == nil {
					nc.DuplicateSeeds = make([]string, 0)
				} else if len(nc.DuplicateSeeds) > maxDuplicateSeeds {
					nc.DuplicateSeeds = append([]string(nil), nc.DuplicateSeeds[:maxDuplicateSeeds]...)
				}
				if nc.HitCount <= 0 {
					nc.HitCount = 1 + len(nc.DuplicateSeeds)
				}
				nc.FirstSeen = now
				nc.LastSeen = now
				r.clusters[sig] = &nc
			}
		}
		r.mu.Unlock()
	}

	return res, nil
}

// GetClusters returns a sorted list of unique bug clusters (ordered by priority: CRITICAL/EXPLOITABLE > HIGH > MEDIUM > LOW > UNKNOWN).
func (r *CrashBucketRegistry) GetClusters() []*CrashCluster {
	r.mu.RLock()
	list := make([]*CrashCluster, 0, len(r.clusters))
	for _, c := range r.clusters {
		list = append(list, cloneCrashCluster(c))
	}
	r.mu.RUnlock()

	priority := map[string]int{
		"CRITICAL":    0,
		"EXPLOITABLE": 0,
		"HIGH":        1,
		"MEDIUM":      2,
		"LOW":         3,
		"UNKNOWN":     4,
	}
	rankOf := func(expl string) int {
		if p, ok := priority[normalizeExploitabilityTier(expl)]; ok {
			return p
		}
		return 4
	}
	sort.Slice(list, func(i, j int) bool {
		pi := rankOf(list[i].Exploitability)
		pj := rankOf(list[j].Exploitability)
		if pi != pj {
			return pi < pj
		}
		return list[i].HitCount > list[j].HitCount
	})

	return list
}

// GetClusterBySignature retrieves a cluster by its canonical signature.
func (r *CrashBucketRegistry) GetClusterBySignature(sig string) (*CrashCluster, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, exists := r.clusters[sig]
	if !exists {
		return nil, false
	}
	return cloneCrashCluster(c), true
}

// Reset clears all in-memory clusters.
func (r *CrashBucketRegistry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clusters = make(map[string]*CrashCluster)
}

// AttachTriageAndRootCause enriches an existing crash cluster with debugger triage and CPG root-cause data.
func (r *CrashBucketRegistry) AttachTriageAndRootCause(sig, faultPC, controllability string, offset *int, rc *FaultLocalizationReport) {
	if r == nil || strings.TrimSpace(sig) == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.clusters[sig]
	if !ok || c == nil {
		return
	}
	if strings.TrimSpace(faultPC) != "" {
		c.FaultPC = strings.TrimSpace(faultPC)
	}
	if strings.TrimSpace(controllability) != "" {
		c.Controllability = strings.TrimSpace(controllability)
	}
	if offset != nil {
		v := *offset
		c.CyclicOffset = &v
	}
	if rc != nil {
		cp := *rc
		cp.TaintedVariables = append([]string(nil), rc.TaintedVariables...)
		cp.SliceLines = append([]int(nil), rc.SliceLines...)
		c.RootCause = &cp
	}
}

// RestoreClusters merges persisted crash clusters from crs_checkpoint.json without overwriting newer entries.
func (r *CrashBucketRegistry) RestoreClusters(clusters []*CrashCluster) int {
	if r == nil || len(clusters) == 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clusters == nil {
		r.clusters = make(map[string]*CrashCluster)
	}
	restored := 0
	for _, cl := range clusters {
		if cl == nil {
			continue
		}
		sig := strings.TrimSpace(cl.Signature)
		if sig == "" {
			sig = strings.TrimSpace(cl.ClusterID)
		}
		if sig == "" {
			continue
		}
		if _, exists := r.clusters[sig]; exists {
			continue
		}
		evictOldestCrashClusterLocked(r.clusters)
		cp := cloneCrashCluster(cl)
		cp.Signature = sig
		if cp.ClusterID == "" {
			cp.ClusterID = sig
		}
		if cp.DuplicateSeeds == nil {
			cp.DuplicateSeeds = make([]string, 0)
		}
		r.clusters[sig] = cp
		restored++
	}
	return restored
}

// AnalyzeRootCause performs AST/CPG backward slicing to pinpoint the introducing root cause site.
func (r *CrashBucketRegistry) AnalyzeRootCause(ctx context.Context, sourceFile string, line int, vulnClass string, faultVar string) (*FaultLocalizationReport, error) {
	return r.analyzeRootCauseWithToolSet(ctx, nil, sourceFile, line, vulnClass, faultVar)
}

func (r *CrashBucketRegistry) analyzeRootCauseWithToolSet(ctx context.Context, t *ToolSet, sourceFile string, line int, vulnClass string, faultVar string) (*FaultLocalizationReport, error) {
	trimmedSrc := strings.TrimSpace(sourceFile)
	if trimmedSrc == "" || line <= 0 {
		return nil, fmt.Errorf("valid source_file and positive line are required")
	}
	if guard.IsUnsafePartialOrRootedPath(trimmedSrc) {
		return nil, fmt.Errorf("unsafe source_file path %q", trimmedSrc)
	}
	baseDir := ""
	if t != nil {
		baseDir = strings.TrimSpace(t.runDir)
	}
	if pp, ok := guard.PathPolicyFromContext(ctx); ok {
		if reason, blocked := pp.ValidatePath(trimmedSrc, baseDir, false); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
	}
	cand := trimmedSrc
	if !filepath.IsAbs(cand) && baseDir != "" {
		cand = filepath.Join(baseDir, cand)
	}
	resolvedSrc, err := filepath.EvalSymlinks(filepath.Clean(cand))
	if err != nil {
		return nil, fmt.Errorf("invalid source_file %q: %w", trimmedSrc, err)
	}
	if pp, ok := guard.PathPolicyFromContext(ctx); ok {
		if reason, blocked := pp.ValidatePath(resolvedSrc, baseDir, false); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
	}
	fi, serr := os.Stat(resolvedSrc)
	if serr != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("source_file %q is not a regular file", trimmedSrc)
	}
	scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "root_cause_analyzer.py")
	args := []string{
		scriptPath,
		"--source-file", resolvedSrc,
		"--line", strconv.Itoa(line),
	}
	if vulnClass != "" {
		args = append(args, "--vuln-class", vulnClass)
	}
	if faultVar != "" {
		args = append(args, "--variable", faultVar)
	}

	runnerTS := t
	if runnerTS == nil {
		var tid int64
		if r != nil {
			tid = r.taskID
		}
		runnerTS = &ToolSet{taskID: tid}
	}
	out, err := runnerTS.runTaskPythonTool(ctx, filepath.Dir(resolvedSrc), args, nil)
	if err != nil {
		return nil, fmt.Errorf("root cause analyzer failed: %w, out: %s", err, string(out))
	}

	var report FaultLocalizationReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("invalid root cause report json: %w, out: %s", err, string(out))
	}
	return &report, nil
}
