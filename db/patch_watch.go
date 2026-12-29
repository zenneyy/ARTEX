package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PatchWatchSource configures an opt-in continuous patch/version monitor across Web, API, Cloud/K8s, or Android.
type PatchWatchSource struct {
	ID              int64          `json:"id"`
	CompanyID       *int64         `json:"company_id,omitempty"`
	TaskID          int64          `json:"task_id"`
	DomainKind      string         `json:"domain_kind"` // web_plugin | js_bundle | api_schema | cloud_iac | k8s | android_apk | git_repo
	SourceType      string         `json:"source_type"` // git | npm | pypi | wp_plugin | composer | maven | js_sourcemap | openapi | graphql | proto | iac_helm | container_digest | apk | cloud_iam | k8s_cluster | web_target
	Name            string         `json:"name"`
	TargetURLOrRef  string         `json:"target_url_or_ref"`
	Locator         map[string]any `json:"locator_json,omitempty"`
	AuthCredID      int64          `json:"auth_cred_id,omitempty"`
	CurrentVersion  string         `json:"current_version,omitempty"`
	CurrentDigest   string         `json:"current_digest,omitempty"`
	LastSnapshotID  int64          `json:"last_snapshot_id,omitempty"`
	PollIntervalSec int            `json:"poll_interval_sec"`
	Enabled         bool           `json:"enabled"`
	AutoDraft       bool           `json:"auto_draft"`
	AutoExecute     bool           `json:"auto_execute"`
	LastPolledAt    *time.Time     `json:"last_polled_at,omitempty"`
	LastError       string         `json:"last_error,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// PatchSnapshot is an immutable v_{n-1} / v_n surface or source snapshot.
type PatchSnapshot struct {
	ID              int64          `json:"id"`
	WatchID         int64          `json:"watch_id"`
	TaskID          int64          `json:"task_id"`
	VersionSeq      int            `json:"version_seq"`
	VersionLabel    string         `json:"version_label"`
	ContentDigest   string         `json:"content_digest"`
	ParentSnapshotID int64         `json:"parent_snapshot_id"`
	ArtifactURI     string         `json:"artifact_uri,omitempty"`
	NormalizedAST   map[string]any `json:"normalized_ast_json,omitempty"`
	SurfaceManifest map[string]any `json:"surface_manifest_json,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
}

// PatchDiffEvent links two consecutive immutable snapshots (prev -> curr) with aggregate diff metrics.
type PatchDiffEvent struct {
	ID              int64          `json:"id"`
	WatchID         int64          `json:"watch_id"`
	TaskID          int64          `json:"task_id"`
	PrevSnapshotID  int64          `json:"prev_snapshot_id"`
	CurrSnapshotID  int64          `json:"curr_snapshot_id"`
	Status          string         `json:"status"` // pending | analyzed | drafted | executed | failed
	DiffKind        string         `json:"diff_kind,omitempty"`
	Severity        string         `json:"severity"`
	HighSignalCount int            `json:"high_signal_count"`
	RegressionCount int            `json:"regression_count"`
	Summary         map[string]any `json:"summary_json,omitempty"`
	ExecutionState  string         `json:"execution_state"`
	ChildTaskID     int64          `json:"child_task_id,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// PatchSemanticFinding captures a normalized semantic hunk delta plus Draft A / Draft B plans.
type PatchSemanticFinding struct {
	ID                int64            `json:"id"`
	DiffEventID       int64            `json:"diff_event_id"`
	FindingKind       string           `json:"finding_kind"` // added_guard | weakened_check | removed_guard | new_sink_regression | schema_drift | iam_widening | manifest_exposure | caller_callee_1_2_hop
	DomainKind        string           `json:"domain_kind"`
	Language          string           `json:"language,omitempty"`
	FilePath          string           `json:"file_path,omitempty"`
	SymbolName        string           `json:"symbol_name,omitempty"`
	RouteOrEntrypoint string           `json:"route_or_entrypoint,omitempty"`
	SinkClass         string           `json:"sink_class,omitempty"`
	Confidence        float64          `json:"confidence"`
	ASTDelta          map[string]any   `json:"ast_delta_json,omitempty"`
	CallChain         []map[string]any `json:"call_chain_json,omitempty"`
	DraftA            map[string]any   `json:"draft_a_json,omitempty"`
	DraftB            map[string]any   `json:"draft_b_json,omitempty"`
	CreatedAt         time.Time        `json:"created_at"`
}

// PatchTargetStatus stores tri-state Stage 3 target version classification and execution outcome.
type PatchTargetStatus struct {
	ID              int64          `json:"id"`
	TaskID          int64          `json:"task_id"`
	DiffEventID     int64          `json:"diff_event_id"`
	TargetURL       string         `json:"target_url"`
	Product         string         `json:"product,omitempty"`
	ObservedVersion string         `json:"observed_version,omitempty"`
	PatchStatus     string         `json:"patch_status"` // unpatched | patched | unknown
	BackportCaution bool           `json:"backport_caution"`
	RouteDecision   string         `json:"route_decision,omitempty"`
	Evidence        map[string]any `json:"evidence_json,omitempty"`
	VerifiedMarker  string         `json:"verified_marker,omitempty"`
	CheckedAt       time.Time      `json:"checked_at"`
}

// AssetTechSBOM records normalized technology/component versions per task/domain with patch status.
type AssetTechSBOM struct {
	ID          int64          `json:"id"`
	TaskID      int64          `json:"task_id"`
	AssetID     int64          `json:"asset_id"`
	Domain      string         `json:"domain"`
	Ecosystem   string         `json:"ecosystem"`
	Vendor      string         `json:"vendor"`
	Product     string         `json:"product"`
	Version     string         `json:"version"`
	SourceProbe string         `json:"source_probe"`
	PatchStatus string         `json:"patch_status"` // unpatched | patched | unknown
	Evidence    map[string]any `json:"evidence_json,omitempty"`
	ObservedAt  time.Time      `json:"observed_at"`
}

// PatchWatchStore persists watch sources, immutable snapshots, semantic diff events, and SBOM rows.
type PatchWatchStore struct {
	db *sql.DB
}

// NewPatchWatchStore creates a PatchWatchStore backed by *sql.DB.
func NewPatchWatchStore(pg *DB) *PatchWatchStore {
	if pg == nil {
		return nil
	}
	return &PatchWatchStore{db: pg.DB}
}

func jsonStringOrDefault(v any, def string) string {
	if v == nil {
		return def
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return def
	}
	return string(b)
}

func parseJSONObject(raw []byte) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func parseJSONArray(raw []byte) []map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// CreateWatchSource inserts a new watch configuration. Enabled defaults to false unless caller opts in.
func (s *PatchWatchStore) CreateWatchSource(ctx context.Context, src PatchWatchSource) (*PatchWatchSource, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("patch watch store unavailable")
	}
	if strings.TrimSpace(src.Name) == "" || strings.TrimSpace(src.TargetURLOrRef) == "" {
		return nil, fmt.Errorf("name and target_url_or_ref are required")
	}
	if src.PollIntervalSec < 0 {
		src.PollIntervalSec = 300
	} else if src.PollIntervalSec == 0 && src.Enabled {
		// Unset field on API creation keeps the 300s default when enabled; manual (0) works on explicit updates or disabled/webhook sources.
		src.PollIntervalSec = 300
	}
	locJSON := jsonStringOrDefault(src.Locator, "{}")
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO patch_watch_sources(
    company_id, task_id, domain_kind, source_type, name, target_url_or_ref,
    locator_json, auth_cred_id, current_version, current_digest, poll_interval_sec,
    enabled, auto_draft, auto_execute
)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12,$13,$14)
RETURNING id`,
		src.CompanyID, src.TaskID, src.DomainKind, src.SourceType, strings.TrimSpace(src.Name), strings.TrimSpace(src.TargetURLOrRef),
		locJSON, src.AuthCredID, src.CurrentVersion, src.CurrentDigest, src.PollIntervalSec,
		src.Enabled, src.AutoDraft, src.AutoExecute,
	).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetWatchSource(ctx, id)
}

// GetWatchSource returns a single watch source by ID.
func (s *PatchWatchStore) GetWatchSource(ctx context.Context, id int64) (*PatchWatchSource, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("patch watch store unavailable")
	}
	var out PatchWatchSource
	var cid sql.NullInt64
	var locRaw []byte
	var polled sql.NullTime
	err := s.db.QueryRowContext(ctx, `
SELECT id, company_id, task_id, domain_kind, source_type, name, target_url_or_ref,
       locator_json, auth_cred_id, current_version, current_digest, last_snapshot_id,
       poll_interval_sec, enabled, auto_draft, auto_execute, last_polled_at, last_error,
       created_at, updated_at
FROM patch_watch_sources WHERE id = $1`, id).Scan(
		&out.ID, &cid, &out.TaskID, &out.DomainKind, &out.SourceType, &out.Name, &out.TargetURLOrRef,
		&locRaw, &out.AuthCredID, &out.CurrentVersion, &out.CurrentDigest, &out.LastSnapshotID,
		&out.PollIntervalSec, &out.Enabled, &out.AutoDraft, &out.AutoExecute, &polled, &out.LastError,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if cid.Valid {
		v := cid.Int64
		out.CompanyID = &v
	}
	if polled.Valid {
		t := polled.Time
		out.LastPolledAt = &t
	}
	out.Locator = parseJSONObject(locRaw)
	return &out, nil
}

// ListWatchSources returns configured watch sources filtered optionally by taskID or enabledOnly.
func (s *PatchWatchStore) ListWatchSources(ctx context.Context, taskID int64, enabledOnly bool) ([]PatchWatchSource, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	query := `
SELECT id, company_id, task_id, domain_kind, source_type, name, target_url_or_ref,
       locator_json, auth_cred_id, current_version, current_digest, last_snapshot_id,
       poll_interval_sec, enabled, auto_draft, auto_execute, last_polled_at, last_error,
       created_at, updated_at
FROM patch_watch_sources WHERE 1=1`
	var args []any
	idx := 1
	if taskID > 0 {
		query += fmt.Sprintf(" AND task_id = $%d", idx)
		args = append(args, taskID)
		idx++
	}
	if enabledOnly {
		query += " AND enabled = true"
	}
	query += " ORDER BY id DESC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PatchWatchSource
	for rows.Next() {
		var out PatchWatchSource
		var cid sql.NullInt64
		var locRaw []byte
		var polled sql.NullTime
		if err := rows.Scan(
			&out.ID, &cid, &out.TaskID, &out.DomainKind, &out.SourceType, &out.Name, &out.TargetURLOrRef,
			&locRaw, &out.AuthCredID, &out.CurrentVersion, &out.CurrentDigest, &out.LastSnapshotID,
			&out.PollIntervalSec, &out.Enabled, &out.AutoDraft, &out.AutoExecute, &polled, &out.LastError,
			&out.CreatedAt, &out.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if cid.Valid {
			v := cid.Int64
			out.CompanyID = &v
		}
		if polled.Valid {
			t := polled.Time
			out.LastPolledAt = &t
		}
		out.Locator = parseJSONObject(locRaw)
		list = append(list, out)
	}
	return list, rows.Err()
}

// UpdateWatchSourceFlags updates enabled/auto_draft/auto_execute/poll_interval_sec on a watch source.
func (s *PatchWatchStore) UpdateWatchSourceFlags(ctx context.Context, id int64, enabled, autoDraft, autoExecute *bool, pollIntervalSec *int) (*PatchWatchSource, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("patch watch store unavailable")
	}
	cur, err := s.GetWatchSource(ctx, id)
	if err != nil {
		return nil, err
	}
	en := cur.Enabled
	if enabled != nil {
		en = *enabled
	}
	ad := cur.AutoDraft
	if autoDraft != nil {
		ad = *autoDraft
	}
	ae := cur.AutoExecute
	if autoExecute != nil {
		ae = *autoExecute
	}
	pi := cur.PollIntervalSec
	if pollIntervalSec != nil && *pollIntervalSec >= 0 {
		pi = *pollIntervalSec
	}
	_, err = s.db.ExecContext(ctx, `
UPDATE patch_watch_sources
SET enabled = $2, auto_draft = $3, auto_execute = $4, poll_interval_sec = $5, updated_at = now()
WHERE id = $1`, id, en, ad, ae, pi)
	if err != nil {
		return nil, err
	}
	return s.GetWatchSource(ctx, id)
}

// DeleteWatchSource deletes a watch source and cascades snapshots/events.
func (s *PatchWatchStore) DeleteWatchSource(ctx context.Context, id int64) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("patch watch store unavailable")
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM patch_watch_sources WHERE id = $1`, id)
	return err
}

// RecordSnapshotIfChanged inserts an immutable snapshot ONLY when content_digest changed from the watch's prior snapshot.
// Returns (newSnapshot, createdNew, diffEventIfCreated, err).
func (s *PatchWatchStore) RecordSnapshotIfChanged(ctx context.Context, watchID int64, versionLabel, contentDigest, artifactURI string, normalizedAST, surfaceManifest map[string]any) (*PatchSnapshot, bool, *PatchDiffEvent, error) {
	if s == nil || s.db == nil {
		return nil, false, nil, fmt.Errorf("patch watch store unavailable")
	}
	contentDigest = strings.TrimSpace(contentDigest)
	if contentDigest == "" {
		return nil, false, nil, fmt.Errorf("content_digest is required")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var taskID int64
	var prevSnapID int64
	var domainKind string
	if err := tx.QueryRowContext(ctx, `
SELECT task_id, last_snapshot_id, domain_kind
FROM patch_watch_sources WHERE id = $1 FOR UPDATE`, watchID).Scan(&taskID, &prevSnapID, &domainKind); err != nil {
		return nil, false, nil, err
	}

	var existingID int64
	if err := tx.QueryRowContext(ctx, `
SELECT id FROM patch_snapshots WHERE watch_id = $1 AND content_digest = $2`, watchID, contentDigest).Scan(&existingID); err == nil && existingID > 0 {
		_, _ = tx.ExecContext(ctx, `UPDATE patch_watch_sources SET last_polled_at = now(), last_error = '', updated_at = now() WHERE id = $1`, watchID)
		if cerr := tx.Commit(); cerr != nil {
			return nil, false, nil, cerr
		}
		snap, gerr := s.GetSnapshot(ctx, existingID)
		return snap, false, nil, gerr
	}

	var nextSeq int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_seq), 0) + 1 FROM patch_snapshots WHERE watch_id = $1`, watchID).Scan(&nextSeq); err != nil {
		return nil, false, nil, err
	}

	astJSON := jsonStringOrDefault(normalizedAST, "{}")
	manJSON := jsonStringOrDefault(surfaceManifest, "{}")
	var snapID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO patch_snapshots(
    watch_id, task_id, version_seq, version_label, content_digest, parent_snapshot_id,
    artifact_uri, normalized_ast_json, surface_manifest_json
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb)
RETURNING id`,
		watchID, taskID, nextSeq, strings.TrimSpace(versionLabel), contentDigest, prevSnapID,
		artifactURI, astJSON, manJSON,
	).Scan(&snapID); err != nil {
		return nil, false, nil, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE patch_watch_sources
SET current_version = $2, current_digest = $3, last_snapshot_id = $4,
    last_polled_at = now(), last_error = '', updated_at = now()
WHERE id = $1`, watchID, strings.TrimSpace(versionLabel), contentDigest, snapID); err != nil {
		return nil, false, nil, err
	}

	var diffEventID int64
	if prevSnapID > 0 && prevSnapID != snapID {
		if err := tx.QueryRowContext(ctx, `
INSERT INTO patch_diff_events(watch_id, task_id, prev_snapshot_id, curr_snapshot_id, status, diff_kind, severity)
VALUES ($1,$2,$3,$4,'pending',$5,'medium')
RETURNING id`, watchID, taskID, prevSnapID, snapID, domainKind).Scan(&diffEventID); err != nil {
			return nil, false, nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, false, nil, err
	}
	snap, gerr := s.GetSnapshot(ctx, snapID)
	if gerr != nil {
		return nil, true, nil, gerr
	}
	var diffEv *PatchDiffEvent
	if diffEventID > 0 {
		diffEv, _ = s.GetDiffEvent(ctx, diffEventID)
	}
	return snap, true, diffEv, nil
}

// RecordWatchPollError records the latest polling error timestamp & message on a watch source.
func (s *PatchWatchStore) RecordWatchPollError(ctx context.Context, watchID int64, errMsg string) {
	if s == nil || s.db == nil || watchID <= 0 {
		return
	}
	errMsg = utf8Clean(clipRunes(errMsg, 1000))
	_, _ = s.db.ExecContext(ctx, `
UPDATE patch_watch_sources SET last_polled_at = now(), last_error = $2, updated_at = now() WHERE id = $1`,
		watchID, errMsg)
}

// GetSnapshot loads an immutable snapshot row by ID.
func (s *PatchWatchStore) GetSnapshot(ctx context.Context, id int64) (*PatchSnapshot, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("patch watch store unavailable")
	}
	var out PatchSnapshot
	var astRaw, manRaw []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, watch_id, task_id, version_seq, version_label, content_digest,
       parent_snapshot_id, artifact_uri, normalized_ast_json, surface_manifest_json, created_at
FROM patch_snapshots WHERE id = $1`, id).Scan(
		&out.ID, &out.WatchID, &out.TaskID, &out.VersionSeq, &out.VersionLabel, &out.ContentDigest,
		&out.ParentSnapshotID, &out.ArtifactURI, &astRaw, &manRaw, &out.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	out.NormalizedAST = parseJSONObject(astRaw)
	out.SurfaceManifest = parseJSONObject(manRaw)
	return &out, nil
}

// GetDiffEvent loads a patch diff event by ID.
func (s *PatchWatchStore) GetDiffEvent(ctx context.Context, id int64) (*PatchDiffEvent, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("patch watch store unavailable")
	}
	var out PatchDiffEvent
	var sumRaw []byte
	err := s.db.QueryRowContext(ctx, `
SELECT id, watch_id, task_id, prev_snapshot_id, curr_snapshot_id, status, diff_kind,
       severity, high_signal_count, regression_count, summary_json, execution_state, child_task_id, created_at, updated_at
FROM patch_diff_events WHERE id = $1`, id).Scan(
		&out.ID, &out.WatchID, &out.TaskID, &out.PrevSnapshotID, &out.CurrSnapshotID,
		&out.Status, &out.DiffKind, &out.Severity, &out.HighSignalCount, &out.RegressionCount,
		&sumRaw, &out.ExecutionState, &out.ChildTaskID, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	out.Summary = parseJSONObject(sumRaw)
	return &out, nil
}

// ListDiffEvents lists recent patch diff events (optionally filtered by taskID or watchID).
func (s *PatchWatchStore) ListDiffEvents(ctx context.Context, taskID, watchID int64, limit int) ([]PatchDiffEvent, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	limit = resolveQueryLimit(limit, 50, 0)
	q := `
SELECT id, watch_id, task_id, prev_snapshot_id, curr_snapshot_id, status, diff_kind,
       severity, high_signal_count, regression_count, summary_json, execution_state, child_task_id, created_at, updated_at
FROM patch_diff_events WHERE 1=1`
	var args []any
	idx := 1
	if taskID > 0 {
		q += fmt.Sprintf(" AND task_id = $%d", idx)
		args = append(args, taskID)
		idx++
	}
	if watchID > 0 {
		q += fmt.Sprintf(" AND watch_id = $%d", idx)
		args = append(args, watchID)
		idx++
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", idx)
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PatchDiffEvent
	for rows.Next() {
		var out PatchDiffEvent
		var sumRaw []byte
		if err := rows.Scan(
			&out.ID, &out.WatchID, &out.TaskID, &out.PrevSnapshotID, &out.CurrSnapshotID,
			&out.Status, &out.DiffKind, &out.Severity, &out.HighSignalCount, &out.RegressionCount,
			&sumRaw, &out.ExecutionState, &out.ChildTaskID, &out.CreatedAt, &out.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out.Summary = parseJSONObject(sumRaw)
		list = append(list, out)
	}
	return list, rows.Err()
}

// SaveDiffAnalysis persists semantic findings and updates parent PatchDiffEvent status & counts.
func (s *PatchWatchStore) SaveDiffAnalysis(ctx context.Context, eventID int64, status, severity string, summary map[string]any, findings []PatchSemanticFinding) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("patch watch store unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM patch_semantic_findings WHERE diff_event_id = $1`, eventID); err != nil {
		return err
	}
	highSig := 0
	regCnt := 0
	for _, f := range findings {
		if f.Confidence >= 0.7 {
			highSig++
		}
		if f.FindingKind == "new_sink_regression" || f.FindingKind == "weakened_check" || f.FindingKind == "schema_drift" || f.FindingKind == "iam_widening" || f.FindingKind == "manifest_exposure" {
			regCnt++
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO patch_semantic_findings(
    diff_event_id, finding_kind, domain_kind, language, file_path, symbol_name,
    route_or_entrypoint, sink_class, confidence, ast_delta_json, call_chain_json,
    draft_a_json, draft_b_json
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12::jsonb,$13::jsonb)`,
			eventID, f.FindingKind, f.DomainKind, f.Language, f.FilePath, f.SymbolName,
			f.RouteOrEntrypoint, f.SinkClass, f.Confidence,
			jsonStringOrDefault(f.ASTDelta, "{}"),
			jsonStringOrDefault(f.CallChain, "[]"),
			jsonStringOrDefault(f.DraftA, "{}"),
			jsonStringOrDefault(f.DraftB, "{}"),
		); err != nil {
			return err
		}
	}
	if status == "" {
		status = "analyzed"
	}
	if severity == "" {
		if regCnt > 0 {
			severity = "high"
		} else {
			severity = "medium"
		}
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE patch_diff_events
SET status = $2, severity = $3, high_signal_count = $4, regression_count = $5,
    summary_json = $6::jsonb, updated_at = now()
WHERE id = $1`, eventID, status, severity, highSig, regCnt, jsonStringOrDefault(summary, "{}")); err != nil {
		return err
	}
	return tx.Commit()
}

// ListSemanticFindings lists semantic findings for a diff event.
func (s *PatchWatchStore) ListSemanticFindings(ctx context.Context, diffEventID int64) ([]PatchSemanticFinding, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, diff_event_id, finding_kind, domain_kind, language, file_path, symbol_name,
       route_or_entrypoint, sink_class, confidence, ast_delta_json, call_chain_json,
       draft_a_json, draft_b_json, created_at
FROM patch_semantic_findings WHERE diff_event_id = $1 ORDER BY id`, diffEventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PatchSemanticFinding
	for rows.Next() {
		var out PatchSemanticFinding
		var astRaw, chainRaw, aRaw, bRaw []byte
		if err := rows.Scan(
			&out.ID, &out.DiffEventID, &out.FindingKind, &out.DomainKind, &out.Language,
			&out.FilePath, &out.SymbolName, &out.RouteOrEntrypoint, &out.SinkClass, &out.Confidence,
			&astRaw, &chainRaw, &aRaw, &bRaw, &out.CreatedAt,
		); err != nil {
			return nil, err
		}
		out.ASTDelta = parseJSONObject(astRaw)
		out.CallChain = parseJSONArray(chainRaw)
		out.DraftA = parseJSONObject(aRaw)
		out.DraftB = parseJSONObject(bRaw)
		list = append(list, out)
	}
	return list, rows.Err()
}

// UpdateDiffExecutionState updates the execution_state and status of a PatchDiffEvent.
func (s *PatchWatchStore) UpdateDiffExecutionState(ctx context.Context, eventID int64, status, execState string) error {
	if s == nil || s.db == nil || eventID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE patch_diff_events SET status = COALESCE(NULLIF($2,''), status), execution_state = $3, updated_at = now() WHERE id = $1`,
		eventID, status, execState)
	return err
}

// ClaimDiffEventExecution atomically claims an idle PatchDiffEvent once for auto-execution.
// Returns true strictly for the single caller that flips execution_state from 'idle' -> 'running'.
func (s *PatchWatchStore) ClaimDiffEventExecution(ctx context.Context, diffEventID, targetTaskID int64) (bool, error) {
	if s == nil || s.db == nil || diffEventID <= 0 {
		return false, fmt.Errorf("patch watch store unavailable")
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE patch_diff_events
SET execution_state = 'running',
    child_task_id = CASE WHEN $2 > 0 THEN $2 ELSE child_task_id END,
    updated_at = now()
WHERE id = $1 AND execution_state = 'idle' AND child_task_id = 0`, diffEventID, targetTaskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetDiffEventChildTask links a spawned child execution task ID onto a PatchDiffEvent.
func (s *PatchWatchStore) SetDiffEventChildTask(ctx context.Context, diffEventID, childTaskID int64) error {
	if s == nil || s.db == nil || diffEventID <= 0 || childTaskID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE patch_diff_events SET child_task_id = $2, updated_at = now() WHERE id = $1`, diffEventID, childTaskID)
	return err
}

// ReleaseDiffEventClaim reverts a claimed diff event back to idle when spawning/execution could not proceed.
func (s *PatchWatchStore) ReleaseDiffEventClaim(ctx context.Context, diffEventID int64) error {
	if s == nil || s.db == nil || diffEventID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE patch_diff_events SET execution_state = 'idle', updated_at = now() WHERE id = $1 AND child_task_id = 0`, diffEventID)
	return err
}

// UpsertTargetStatus persists Stage 3 version classification & verified marker per target URL.
func (s *PatchWatchStore) UpsertTargetStatus(ctx context.Context, st PatchTargetStatus) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("patch watch store unavailable")
	}
	if st.PatchStatus == "" {
		st.PatchStatus = "unknown"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO patch_target_status(
    task_id, diff_event_id, target_url, product, observed_version, patch_status,
    backport_caution, route_decision, evidence_json, verified_marker
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)
ON CONFLICT (task_id, diff_event_id, target_url) DO UPDATE SET
    product = COALESCE(NULLIF(EXCLUDED.product, ''), patch_target_status.product),
    observed_version = COALESCE(NULLIF(EXCLUDED.observed_version, ''), patch_target_status.observed_version),
    patch_status = EXCLUDED.patch_status,
    backport_caution = EXCLUDED.backport_caution,
    route_decision = EXCLUDED.route_decision,
    evidence_json = patch_target_status.evidence_json || EXCLUDED.evidence_json,
    verified_marker = COALESCE(NULLIF(EXCLUDED.verified_marker, ''), patch_target_status.verified_marker),
    checked_at = now()`,
		st.TaskID, st.DiffEventID, st.TargetURL, st.Product, st.ObservedVersion,
		st.PatchStatus, st.BackportCaution, st.RouteDecision,
		jsonStringOrDefault(st.Evidence, "{}"), st.VerifiedMarker,
	)
	return err
}

// ListTargetStatuses returns recorded target statuses for a task or diff event.
func (s *PatchWatchStore) ListTargetStatuses(ctx context.Context, taskID, diffEventID int64) ([]PatchTargetStatus, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	q := `
SELECT id, task_id, diff_event_id, target_url, product, observed_version, patch_status,
       backport_caution, route_decision, evidence_json, verified_marker, checked_at
FROM patch_target_status WHERE 1=1`
	var args []any
	idx := 1
	if taskID > 0 {
		q += fmt.Sprintf(" AND task_id = $%d", idx)
		args = append(args, taskID)
		idx++
	}
	if diffEventID > 0 {
		q += fmt.Sprintf(" AND diff_event_id = $%d", idx)
		args = append(args, diffEventID)
		idx++
	}
	limit := resolveQueryLimit(0, 200, 0)
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY checked_at DESC LIMIT $%d", idx)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []PatchTargetStatus
	for rows.Next() {
		var out PatchTargetStatus
		var evRaw []byte
		if err := rows.Scan(
			&out.ID, &out.TaskID, &out.DiffEventID, &out.TargetURL, &out.Product,
			&out.ObservedVersion, &out.PatchStatus, &out.BackportCaution, &out.RouteDecision,
			&evRaw, &out.VerifiedMarker, &out.CheckedAt,
		); err != nil {
			return nil, err
		}
		out.Evidence = parseJSONObject(evRaw)
		list = append(list, out)
	}
	return list, rows.Err()
}

// UpsertTechSBOM records a normalized technology/package version with tri-state patch verdict.
func (s *PatchWatchStore) UpsertTechSBOM(ctx context.Context, item AssetTechSBOM) error {
	if s == nil || s.db == nil || strings.TrimSpace(item.Product) == "" {
		return nil
	}
	if item.PatchStatus == "" {
		item.PatchStatus = "unknown"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO asset_tech_sbom(
    task_id, asset_id, domain, ecosystem, vendor, product, version, source_probe, patch_status, evidence_json
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
ON CONFLICT (task_id, domain, ecosystem, product, version) DO UPDATE SET
    asset_id = CASE WHEN EXCLUDED.asset_id > 0 THEN EXCLUDED.asset_id ELSE asset_tech_sbom.asset_id END,
    vendor = COALESCE(NULLIF(EXCLUDED.vendor, ''), asset_tech_sbom.vendor),
    source_probe = COALESCE(NULLIF(EXCLUDED.source_probe, ''), asset_tech_sbom.source_probe),
    patch_status = EXCLUDED.patch_status,
    evidence_json = asset_tech_sbom.evidence_json || EXCLUDED.evidence_json,
    observed_at = now()`,
		item.TaskID, item.AssetID, strings.ToLower(strings.TrimSpace(item.Domain)),
		strings.ToLower(strings.TrimSpace(item.Ecosystem)), strings.ToLower(strings.TrimSpace(item.Vendor)),
		strings.TrimSpace(item.Product), strings.TrimSpace(item.Version),
		strings.TrimSpace(item.SourceProbe), item.PatchStatus, jsonStringOrDefault(item.Evidence, "{}"),
	)
	return err
}

// ListTechSBOM lists normalized tech/SBOM entries for a task.
func (s *PatchWatchStore) ListTechSBOM(ctx context.Context, taskID int64) ([]AssetTechSBOM, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	q := `
SELECT id, task_id, asset_id, domain, ecosystem, vendor, product, version, source_probe, patch_status, evidence_json, observed_at
FROM asset_tech_sbom`
	var args []any
	idx := 1
	if taskID > 0 {
		q += " WHERE task_id = $1"
		args = append(args, taskID)
		idx++
	}
	args = append(args, resolveQueryLimit(0, 300, 0))
	q += fmt.Sprintf(" ORDER BY observed_at DESC LIMIT $%d", idx)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AssetTechSBOM
	for rows.Next() {
		var out AssetTechSBOM
		var evRaw []byte
		if err := rows.Scan(
			&out.ID, &out.TaskID, &out.AssetID, &out.Domain, &out.Ecosystem, &out.Vendor,
			&out.Product, &out.Version, &out.SourceProbe, &out.PatchStatus, &evRaw, &out.ObservedAt,
		); err != nil {
			return nil, err
		}
		out.Evidence = parseJSONObject(evRaw)
		list = append(list, out)
	}
	return list, rows.Err()
}
