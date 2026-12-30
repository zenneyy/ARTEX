package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

var (
	checkpointAuthMu          sync.RWMutex
	checkpointAuthRefreshHook func(ctx context.Context, taskID int64) bool
)

// SetCheckpointAuthRefreshHook registers a callback invoked before restoring authenticated
// API FuzzBrain sessions so expiring/expired credentials are checked or renewed cleanly.
func SetCheckpointAuthRefreshHook(fn func(ctx context.Context, taskID int64) bool) {
	checkpointAuthMu.Lock()
	checkpointAuthRefreshHook = fn
	checkpointAuthMu.Unlock()
}

// FuzzCheckpointSpec stores credential-free parameters to restart an interrupted FuzzManager daemon.
type FuzzCheckpointSpec struct {
	SessionID         string `json:"session_id"`
	Binary            string `json:"binary"`
	CorpusDir         string `json:"corpus_dir"`
	Engine            string `json:"engine"`
	DictPath          string `json:"dict_path,omitempty"`
	MaxTime           int    `json:"max_time"`
	PlateauSec        int    `json:"plateau_sec"`
	ArtifactDir       string `json:"artifact_dir,omitempty"`
	StartedAtUnix     int64  `json:"started_at_unix"`
	PausedDurationSec int64  `json:"paused_duration_sec,omitempty"`
}

// APIFuzzCheckpointSpec stores credential-free parameters to restart an interrupted API FuzzBrain daemon.
type APIFuzzCheckpointSpec struct {
	SessionID         string             `json:"session_id"`
	HarnessPath       string             `json:"harness_path"`
	BaseURL           string             `json:"base_url,omitempty"`
	MaxRequests       int                `json:"max_requests"`
	ConsumedRequests  int64              `json:"consumed_requests,omitempty"`
	MaxTimeSec        int                `json:"max_time_sec"`
	PlateauSec        int                `json:"plateau_sec"`
	Workers           int                `json:"workers"`
	RPSLimit          float64            `json:"rps_limit"`
	DryRun            bool               `json:"dry_run"`
	AllowDestructive  bool               `json:"allow_destructive"`
	DisableRace       bool               `json:"disable_race,omitempty"`
	RouteThroughBurp  *bool              `json:"route_through_burp,omitempty"`
	StartedAtUnix     int64              `json:"started_at_unix"`
	PausedDurationSec int64              `json:"paused_duration_sec,omitempty"`
	BrainState        *APIFuzzBrainState `json:"brain_state,omitempty"`
	Anomalies         []APIFuzzAnomaly   `json:"anomalies,omitempty"`
}

// CRSCheckpoint persists active continuous discovery state across task pauses and server restarts
// without ever writing raw passwords, cookies, or API tokens to disk.
type CRSCheckpoint struct {
	TaskID                  int64                   `json:"task_id"`
	UpdatedAtUnix           int64                   `json:"updated_at_unix"`
	MarkerHMACKey           string                  `json:"marker_hmac_key,omitempty"`
	TargetSinksJSON         string                  `json:"target_sinks_json,omitempty"`
	FuzzSpecs               []FuzzCheckpointSpec    `json:"fuzz_specs,omitempty"`
	APIFuzzSpecs            []APIFuzzCheckpointSpec `json:"api_fuzz_specs,omitempty"`
	CrashClusters           []*CrashCluster         `json:"crash_clusters,omitempty"`
	AuthProfileRefs         []string                `json:"auth_profile_refs,omitempty"`
	PendingEndpoints        []CRSSeedEndpoint       `json:"pending_endpoints,omitempty"`
	PendingBinarySeeds      []CRSSeedPayload        `json:"pending_binary_seeds,omitempty"`
	PendingBinaryTargets    []CRSBinaryTarget       `json:"pending_binary_targets,omitempty"`
	PendingHTTPSeeds        []CRSSeedPayload        `json:"pending_http_seeds,omitempty"`
	PendingMobileTargets    []CRSMobileTarget       `json:"pending_mobile_targets,omitempty"`
	PendingExtensionTargets []CRSExtensionTarget    `json:"pending_extension_targets,omitempty"`
	PendingCloudSurfaces    []CRSCloudSurface       `json:"pending_cloud_surfaces,omitempty"`
	BurpHistoryOffset       int                     `json:"burp_history_offset,omitempty"`
	BurpScanIDs             []string                `json:"burp_scan_ids,omitempty"`
	BurpCollabIDs           []string                `json:"burp_collab_ids,omitempty"`
	BurpSeenIssues          []string                `json:"burp_seen_issues,omitempty"`
}

// SetWorkRoot records the task workspace root (<workDir>/tasks/<taskID>) for checkpoint storage.
func (r *CRSRuntime) SetWorkRoot(root string) {
	if r == nil || strings.TrimSpace(root) == "" {
		return
	}
	r.mu.Lock()
	if r.workRoot == "" {
		r.workRoot = filepath.Clean(strings.TrimSpace(root))
	}
	r.mu.Unlock()
}

// WorkRoot returns the configured task workspace root.
func (r *CRSRuntime) WorkRoot() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.workRoot
}

func (r *CRSRuntime) checkpointPath() string {
	root := r.WorkRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "shared", "crs_checkpoint.json")
}

// SaveFuzzCheckpoint adds or updates a binary fuzzing daemon configuration in crs_checkpoint.json.
func (r *CRSRuntime) SaveFuzzCheckpoint(spec FuzzCheckpointSpec) {
	if r == nil || spec.SessionID == "" {
		return
	}
	r.reconMu.Lock()
	if r.fuzzCheckpoints == nil {
		r.fuzzCheckpoints = make(map[string]FuzzCheckpointSpec)
	}
	if spec.StartedAtUnix <= 0 {
		spec.StartedAtUnix = time.Now().Unix()
	}
	r.fuzzCheckpoints[spec.SessionID] = spec
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
}

// RemoveFuzzCheckpoint removes a stopped binary fuzzing session from crs_checkpoint.json.
func (r *CRSRuntime) RemoveFuzzCheckpoint(sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	r.reconMu.Lock()
	delete(r.fuzzCheckpoints, sessionID)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
}

// SaveAPIFuzzCheckpoint adds or updates an API FuzzBrain daemon configuration in crs_checkpoint.json.
func (r *CRSRuntime) SaveAPIFuzzCheckpoint(spec APIFuzzCheckpointSpec) {
	if r == nil || spec.SessionID == "" {
		return
	}
	r.reconMu.Lock()
	if r.apiCheckpoints == nil {
		r.apiCheckpoints = make(map[string]APIFuzzCheckpointSpec)
	}
	if spec.StartedAtUnix <= 0 {
		spec.StartedAtUnix = time.Now().Unix()
	}
	r.apiCheckpoints[spec.SessionID] = spec
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
}

// RemoveAPIFuzzCheckpoint removes a stopped API FuzzBrain session from crs_checkpoint.json.
func (r *CRSRuntime) RemoveAPIFuzzCheckpoint(sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	r.reconMu.Lock()
	delete(r.apiCheckpoints, sessionID)
	r.reconMu.Unlock()
	_ = r.writeCheckpointLockedSafe()
}

func (r *CRSRuntime) writeCheckpointLockedSafe() error {
	path := r.checkpointPath()
	if path == "" {
		return nil
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.RefreshSnapshots(250 * time.Millisecond)
	}
	sharedDir := filepath.Dir(path)
	if taskDir := filepath.Dir(sharedDir); taskDir != "" && taskDir != "." && taskDir != sharedDir {
		_ = ensureSharedTaskDir(taskDir)
	}
	if err := ensureSharedTaskDir(sharedDir); err != nil {
		return err
	}
	cp := r.snapshotCheckpoint()
	b, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o660); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o660)
	return os.Rename(tmp, path)
}

func (r *CRSRuntime) snapshotCheckpoint() CRSCheckpoint {
	r.reconMu.Lock()
	defer r.reconMu.Unlock()

	cp := CRSCheckpoint{
		TaskID:          r.TaskID,
		UpdatedAtUnix:   time.Now().Unix(),
		TargetSinksJSON: r.targetSinksJSON,
	}
	if r.TaskID > 0 {
		if clusters := TaskCrashRegistry(r.TaskID).GetClusters(); len(clusters) > 0 {
			cp.CrashClusters = clusters
		}
	}
	for _, ep := range r.pendingEndpoints {
		ep.URL = config.RedactSecrets(ep.URL)
		cp.PendingEndpoints = append(cp.PendingEndpoints, ep)
	}
	cp.PendingBinarySeeds = append([]CRSSeedPayload(nil), r.pendingBinarySeeds...)
	cp.PendingBinaryTargets = append([]CRSBinaryTarget(nil), r.pendingBinaryTargets...)
	for _, hs := range r.pendingHTTPSeeds {
		hs.Path = config.RedactSecrets(hs.Path)
		hs.Pattern = config.RedactSecrets(hs.Pattern)
		cp.PendingHTTPSeeds = append(cp.PendingHTTPSeeds, hs)
	}
	for _, mt := range r.pendingMobileTargets {
		mt.URL = config.RedactSecrets(mt.URL)
		cp.PendingMobileTargets = append(cp.PendingMobileTargets, mt)
	}
	for _, et := range r.pendingExtensionTargets {
		et.URL = config.RedactSecrets(et.URL)
		cp.PendingExtensionTargets = append(cp.PendingExtensionTargets, et)
	}
	for _, cs := range r.pendingCloudSurfaces {
		cs.Target = config.RedactSecrets(cs.Target)
		cs.Detail = config.RedactSecrets(cs.Detail)
		cp.PendingCloudSurfaces = append(cp.PendingCloudSurfaces, cs)
	}
	for _, fs := range r.fuzzCheckpoints {
		cp.FuzzSpecs = append(cp.FuzzSpecs, fs)
	}
	for _, as := range r.apiCheckpoints {
		as.BaseURL = config.RedactSecrets(as.BaseURL)
		if r.APIFuzzMgr != nil {
			if st, anoms, consumed, ok := r.APIFuzzMgr.CachedSessionSnapshot(as.SessionID); ok {
				if st != nil {
					as.BrainState = st
				}
				if len(anoms) > 0 {
					for i := range anoms {
						anoms[i].BodyExcerpt = config.RedactSecrets(anoms[i].BodyExcerpt)
						anoms[i].URL = config.RedactSecrets(anoms[i].URL)
					}
					as.Anomalies = anoms
				}
				if consumed > as.ConsumedRequests {
					as.ConsumedRequests = consumed
				}
			}
		}
		cp.APIFuzzSpecs = append(cp.APIFuzzSpecs, as)
	}
	seenRef := map[string]bool{}
	for _, aa := range r.pendingAuthArtifacts {
		ref := aa.PrincipalTier + ":" + aa.Kind
		if !seenRef[ref] {
			seenRef[ref] = true
			cp.AuthProfileRefs = append(cp.AuthProfileRefs, ref)
		}
	}
	r.burpMu.Lock()
	cp.BurpHistoryOffset = r.burpHistoryOffset
	if len(r.burpScanIDs) > 0 {
		cp.BurpScanIDs = append([]string(nil), r.burpScanIDs...)
	}
	if len(r.burpCollabIDs) > 0 {
		cp.BurpCollabIDs = append([]string(nil), r.burpCollabIDs...)
	}
	for k := range r.burpSeenIssues {
		if len(cp.BurpSeenIssues) >= 500 {
			break
		}
		cp.BurpSeenIssues = append(cp.BurpSeenIssues, k)
	}
	r.burpMu.Unlock()
	return cp
}

// LoadCheckpoint reads <workRoot>/shared/crs_checkpoint.json if present.
func (r *CRSRuntime) LoadCheckpoint() (*CRSCheckpoint, error) {
	if r == nil {
		return nil, nil
	}
	path := r.checkpointPath()
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cp CRSCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

// RestoreFromCheckpoint restores queued endpoints/seeds and restarts active fuzzing daemons
// onto their persisted corpora (with elapsed budget subtracted). No-op when paused or absent.
func (r *CRSRuntime) RestoreFromCheckpoint(authFn APIFuzzAuthFunc, oastFn APIFuzzOASTFunc) (restoredFuzz, restoredAPI int) {
	if r == nil || r.paused.Load() {
		return 0, 0
	}
	cp, err := r.LoadCheckpoint()
	if err != nil || cp == nil {
		return 0, 0
	}
	if cp.MarkerHMACKey != "" {
		// Legacy plaintext checkpoint migration: import into Vault/encrypted DB and scrub disk JSON.
		SetTaskMarkerHMACKey(r.TaskID, cp.MarkerHMACKey)
		PersistTaskMarkerHMACKey(r.TaskID)
		_ = r.writeCheckpointLockedSafe()
	} else {
		_ = GetOrCreateTaskMarkerHMACKey(r.TaskID)
	}
	if cp.TargetSinksJSON != "" {
		r.reconMu.Lock()
		if r.targetSinksJSON == "" {
			r.targetSinksJSON = cp.TargetSinksJSON
		}
		r.reconMu.Unlock()
	}
	if r.TaskID > 0 && len(cp.CrashClusters) > 0 {
		TaskCrashRegistry(r.TaskID).RestoreClusters(cp.CrashClusters)
	}
	for _, ep := range cp.PendingEndpoints {
		r.QueueEndpoint(ep)
	}
	for _, bs := range cp.PendingBinarySeeds {
		r.QueueBinarySeed(bs)
	}
	for _, bt := range cp.PendingBinaryTargets {
		r.QueueBinaryTarget(bt)
	}
	for _, hs := range cp.PendingHTTPSeeds {
		r.QueueHTTPSeed(hs)
	}
	for _, mt := range cp.PendingMobileTargets {
		r.QueueMobileTarget(mt)
	}
	for _, et := range cp.PendingExtensionTargets {
		r.QueueExtensionTarget(et)
	}
	for _, cs := range cp.PendingCloudSurfaces {
		r.QueueCloudSurface(cs)
	}
	if cp.BurpHistoryOffset > 0 || len(cp.BurpScanIDs) > 0 || len(cp.BurpCollabIDs) > 0 || len(cp.BurpSeenIssues) > 0 {
		r.burpMu.Lock()
		if cp.BurpHistoryOffset > r.burpHistoryOffset {
			r.burpHistoryOffset = cp.BurpHistoryOffset
		}
		seenScan := map[string]bool{}
		for _, id := range r.burpScanIDs {
			seenScan[id] = true
		}
		for _, id := range cp.BurpScanIDs {
			if id != "" && !seenScan[id] {
				r.burpScanIDs = append(r.burpScanIDs, id)
				seenScan[id] = true
			}
		}
		seenCollab := map[string]bool{}
		for _, id := range r.burpCollabIDs {
			seenCollab[id] = true
		}
		for _, id := range cp.BurpCollabIDs {
			if id != "" && !seenCollab[id] {
				r.burpCollabIDs = append(r.burpCollabIDs, id)
				seenCollab[id] = true
			}
		}
		if r.burpSeenIssues == nil {
			r.burpSeenIssues = make(map[string]bool)
		}
		for _, k := range cp.BurpSeenIssues {
			if k != "" {
				r.burpSeenIssues[k] = true
			}
		}
		r.burpMu.Unlock()
		if len(cp.BurpScanIDs) > 0 || len(cp.BurpCollabIDs) > 0 || ResolveBurpConfig().Enabled {
			r.EnsureBurpPoller()
		}
	}
	now := time.Now().Unix()

	if r.FuzzMgr != nil {
		running := map[string]bool{}
		for _, s := range r.FuzzMgr.ListSessions() {
			if s.IsRunning {
				running[s.SessionID] = true
			}
		}
		for _, spec := range cp.FuzzSpecs {
			if running[spec.SessionID] || spec.Binary == "" || spec.CorpusDir == "" {
				continue
			}
			rem := spec.MaxTime
			if rem > 0 && spec.StartedAtUnix > 0 {
				elapsed := int(now - spec.StartedAtUnix - spec.PausedDurationSec)
				if elapsed < 0 {
					elapsed = 0
				}
				rem -= elapsed
				if rem <= 5 {
					continue
				}
			}
			if _, serr := r.FuzzMgr.StartSession(r.Context(), spec.SessionID, spec.Binary, spec.CorpusDir, spec.Engine, spec.DictPath, rem, spec.PlateauSec, spec.ArtifactDir, nil); serr == nil {
				restoredFuzz++
				r.SaveFuzzCheckpoint(spec)
			}
		}
	}

	if r.APIFuzzMgr != nil {
		if authFn != nil && (len(cp.AuthProfileRefs) > 0 || len(cp.APIFuzzSpecs) > 0) {
			checkpointAuthMu.RLock()
			arHook := checkpointAuthRefreshHook
			checkpointAuthMu.RUnlock()
			if arHook != nil {
				_ = arHook(r.Context(), r.TaskID)
			}
		}
		running := map[string]bool{}
		for _, s := range r.APIFuzzMgr.ListSessions() {
			if s.IsRunning {
				running[s.SessionID] = true
			}
		}
		for _, spec := range cp.APIFuzzSpecs {
			if running[spec.SessionID] {
				continue
			}
			rem := spec.MaxTimeSec
			if rem > 0 && spec.StartedAtUnix > 0 {
				elapsed := int(now - spec.StartedAtUnix - spec.PausedDurationSec)
				if elapsed < 0 {
					elapsed = 0
				}
				rem -= elapsed
			}
			remRequests := spec.MaxRequests
			budgetExhausted := false
			if spec.MaxRequests > 0 {
				remRequests = spec.MaxRequests - int(spec.ConsumedRequests)
				if remRequests <= 0 {
					remRequests = 0
					budgetExhausted = true
				}
			}
			dryRun := spec.DryRun
			disableRace := spec.DisableRace
			allowDestructive := spec.AllowDestructive
			if pp := GetTaskProgramProfile(r.TaskID); pp != nil {
				mode := pp.EffectiveExploitationMode()
				switch mode {
				case "dry_run":
					dryRun = true
					disableRace = true
					allowDestructive = false
				case "maximum_destructive":
					dryRun = false
					disableRace = false
					allowDestructive = true
				default:
					if !pp.AllowRace {
						disableRace = true
					}
					if pp.ExploitationMode == "non_destructive" {
						allowDestructive = false
					}
				}
			}
			req := APIFuzzStartRequest{
				SessionID:         spec.SessionID,
				TaskID:            r.TaskID,
				RunDir:            r.WorkRoot(),
				HarnessPath:       spec.HarnessPath,
				BaseURL:           spec.BaseURL,
				MaxRequests:       remRequests,
				MaxTimeSec:        rem,
				PlateauSec:        spec.PlateauSec,
				Workers:           spec.Workers,
				RPSLimit:          spec.RPSLimit,
				DryRun:            dryRun,
				DisableRace:       disableRace,
				AllowDestructive:  allowDestructive,
				RouteThroughBurp:  spec.RouteThroughBurp,
				InitialState:      spec.BrainState,
				RestoredAnomalies: spec.Anomalies,
				ConsumedRequests:  spec.ConsumedRequests,
			}
			if authFn == nil || spec.HarnessPath == "" || budgetExhausted || (spec.MaxTimeSec > 0 && rem <= 5) {
				if len(spec.Anomalies) > 0 || spec.BrainState != nil || spec.ConsumedRequests > 0 {
					r.APIFuzzMgr.RestoreArchivedSession(req, spec.BrainState, spec.Anomalies, spec.ConsumedRequests)
				}
				continue
			}
			if _, serr := r.APIFuzzMgr.StartSession(r.Context(), req, authFn, oastFn); serr == nil {
				restoredAPI++
				// Preserve spec.MaxRequests as the original total budget and spec.ConsumedRequests as the
				// cumulative baseline so subsequent pause/restore cycles never double-subtract prior requests.
				r.SaveAPIFuzzCheckpoint(spec)
			}
		}
	}
	return restoredFuzz, restoredAPI
}

// StopAllDaemonsCleanly terminates running binary/API fuzzers cleanly when a task settles to done/timeout.
func (r *CRSRuntime) StopAllDaemonsCleanly() {
	if r == nil {
		return
	}
	if r.FuzzMgr != nil {
		r.FuzzMgr.SuppressEvents(true)
		r.FuzzMgr.StopAll()
	}
	if r.APIFuzzMgr != nil {
		r.APIFuzzMgr.SuppressEvents(true)
		r.APIFuzzMgr.StopAll()
	}
}
