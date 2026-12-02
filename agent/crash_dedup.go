package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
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
	ClusterID       string           `json:"cluster_id"`
	Signature       string           `json:"signature"`
	CrashType       string           `json:"crash_type"`
	PrimitiveClass  string           `json:"primitive_class"`
	Exploitability  string           `json:"exploitability"`
	FaultSite       string           `json:"fault_site"`
	PrimarySeedPath string           `json:"primary_seed_path"`
	PrimarySeedSize int64            `json:"primary_seed_size"`
	DuplicateSeeds  []string         `json:"duplicate_seeds"`
	HitCount        int              `json:"hit_count"`
	Trace           *NormalizedTrace `json:"trace"`
	FirstSeen       time.Time        `json:"first_seen"`
	LastSeen        time.Time        `json:"last_seen"`
}

// FaultLocationSite identifies a specific code location with statement.
type FaultLocationSite struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Statement string `json:"statement"`
}

// FaultLocalizationReport contains backward slicing root cause analysis results.
type FaultLocalizationReport struct {
	Status             string            `json:"status"`
	SourceFile         string            `json:"source_file"`
	FaultLocation      FaultLocationSite `json:"fault_location"`
	RootCauseLocation  FaultLocationSite `json:"root_cause_location"`
	TaintedVariables   []string          `json:"tainted_variables"`
	RemediationRecipe  string            `json:"remediation_recipe"`
	SliceLineCount     int               `json:"slice_line_count"`
	SliceLines         []int             `json:"slice_lines"`
	IsInterprocedural  bool              `json:"is_interprocedural"`
}

// ─── Crash Bucket Registry ───────────────────────────────────────────────

// CrashBucketRegistry provides thread-safe clustering and deduplication of crash dumps.
type CrashBucketRegistry struct {
	clusters map[string]*CrashCluster
	mu       sync.RWMutex
}

// NewCrashBucketRegistry initializes a new CrashBucketRegistry instance.
func NewCrashBucketRegistry() *CrashBucketRegistry {
	return &CrashBucketRegistry{
		clusters: make(map[string]*CrashCluster),
	}
}

// DefaultCrashRegistry is the global singleton registry.
var DefaultCrashRegistry = NewCrashBucketRegistry()

// NormalizeTrace invokes the Python trace normalizer on raw ASan/UBSan stderr text.
func (r *CrashBucketRegistry) NormalizeTrace(ctx context.Context, rawTrace string) (*NormalizedTrace, error) {
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "trace_normalizer.py")
	tmpTrace, err := os.CreateTemp("", "asan_raw_*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpTrace.Name())
	_, _ = tmpTrace.WriteString(rawTrace)
	_ = tmpTrace.Close()

	cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--trace-file", tmpTrace.Name())
	out, err := cmd.CombinedOutput()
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
	if seedPath != "" {
		if fi, err := os.Stat(seedPath); err == nil {
			seedSize = fi.Size()
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now().UTC()
	cluster, exists := r.clusters[sig]
	if !exists {
		// New unique bug found!
		newCluster := &CrashCluster{
			ClusterID:       sig,
			Signature:       sig,
			CrashType:       trace.CrashType,
			PrimitiveClass:  trace.PrimitiveClass,
			Exploitability:  trace.Exploitability,
			FaultSite:       trace.FaultSite,
			PrimarySeedPath: seedPath,
			PrimarySeedSize: seedSize,
			DuplicateSeeds:  make([]string, 0),
			HitCount:        1,
			Trace:           trace,
			FirstSeen:       now,
			LastSeen:        now,
		}
		r.clusters[sig] = newCluster
		return newCluster, true, nil
	}

	// Duplicate occurrence of existing bug
	cluster.HitCount++
	cluster.LastSeen = now
	if seedPath != "" {
		cluster.DuplicateSeeds = append(cluster.DuplicateSeeds, seedPath)
		// Elect seed with smaller size as primary
		if seedSize > 0 && (cluster.PrimarySeedSize == 0 || seedSize < cluster.PrimarySeedSize) {
			if cluster.PrimarySeedPath != "" && cluster.PrimarySeedPath != seedPath {
				cluster.DuplicateSeeds = append(cluster.DuplicateSeeds, cluster.PrimarySeedPath)
			}
			cluster.PrimarySeedPath = seedPath
			cluster.PrimarySeedSize = seedSize
		}
	}

	return cluster, false, nil
}

// ClusterBatch executes batch deduplication on a directory of crash files using crash_dedup_engine.py.
func (r *CrashBucketRegistry) ClusterBatch(ctx context.Context, crashDir string) (map[string]any, error) {
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "crash_dedup_engine.py")
	cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--crash-dir", crashDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("batch dedup failed: %w, out: %s", err, string(out))
	}

	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("invalid dedup json: %w", err)
	}
	return res, nil
}

// GetClusters returns a sorted list of unique bug clusters (ordered by priority: CRITICAL > HIGH > MEDIUM > LOW).
func (r *CrashBucketRegistry) GetClusters() []*CrashCluster {
	r.mu.RLock()
	defer r.mu.RUnlock()

	list := make([]*CrashCluster, 0, len(r.clusters))
	for _, c := range r.clusters {
		list = append(list, c)
	}

	priority := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
	sort.Slice(list, func(i, j int) bool {
		pi := priority[list[i].Exploitability]
		pj := priority[list[j].Exploitability]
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
	return c, exists
}

// Reset clears all in-memory clusters.
func (r *CrashBucketRegistry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clusters = make(map[string]*CrashCluster)
}

// AnalyzeRootCause performs AST/CPG backward slicing to pinpoint the introducing root cause site.
func (r *CrashBucketRegistry) AnalyzeRootCause(ctx context.Context, sourceFile string, line int, vulnClass string, faultVar string) (*FaultLocalizationReport, error) {
	scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "root_cause_analyzer.py")
	args := []string{
		scriptPath,
		"--source-file", sourceFile,
		"--line", strconv.Itoa(line),
	}
	if vulnClass != "" {
		args = append(args, "--vuln-class", vulnClass)
	}
	if faultVar != "" {
		args = append(args, "--variable", faultVar)
	}

	cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("root cause analyzer failed: %w, out: %s", err, string(out))
	}

	var report FaultLocalizationReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("invalid root cause report json: %w, out: %s", err, string(out))
	}
	return &report, nil
}
