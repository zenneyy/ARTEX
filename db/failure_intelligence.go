package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// WinningBypassRecord captures a confirmed mutation/strategy that bypassed a block.
type WinningBypassRecord struct {
	Technique       string  `json:"technique,omitempty"`
	Encoding        string  `json:"encoding,omitempty"`
	ContentType     string  `json:"content_type,omitempty"`
	HeaderTrick     string  `json:"header_trick,omitempty"`
	ProxyNode       string  `json:"proxy_node,omitempty"`
	IdentityProfile string  `json:"identity_profile,omitempty"`
	Hits            int     `json:"hits,omitempty"`
	Confidence      float64 `json:"confidence,omitempty"`
	UpdatedAt       int64   `json:"updated_at,omitempty"`
}

// FailureIntelligenceRecord stores persistent per-(task, host, waf, endpoint, tool, class)
// failure history, suppressed techniques, and learned winning bypasses.
type FailureIntelligenceRecord struct {
	ID                int64                `json:"id"`
	TaskID            int64                `json:"task_id"`
	Host              string               `json:"host"`
	WAFVendor         string               `json:"waf_vendor"`
	EndpointPattern   string               `json:"endpoint_pattern"`
	ToolName          string               `json:"tool_name"`
	FailureClass      string               `json:"failure_class"`
	Attempts          int                  `json:"attempts"`
	ConsecutiveBlocks int                  `json:"consecutive_blocks"`
	FailedTechniques  []string             `json:"failed_techniques,omitempty"`
	WinningBypass     *WinningBypassRecord `json:"winning_bypass,omitempty"`
	LastDirective     string               `json:"last_directive,omitempty"`
	LastErrorSample   string               `json:"last_error_sample,omitempty"`
	Confidence        float64              `json:"confidence"`
	UpdatedAt         time.Time            `json:"updated_at"`
}

// FailureIntelligenceStore manages PostgreSQL persistence for FailureIntelligenceRecord rows.
type FailureIntelligenceStore struct {
	db *sql.DB
}

// FailureIntelligence returns a PostgreSQL-backed FailureIntelligenceStore.
func (d *DB) FailureIntelligence() *FailureIntelligenceStore {
	if d == nil {
		return nil
	}
	return &FailureIntelligenceStore{db: d.DB}
}

// UpsertRecord atomically persists an updated failure intelligence / winning-bypass snapshot.
func (s *FailureIntelligenceStore) UpsertRecord(ctx context.Context, rec FailureIntelligenceRecord) error {
	if s == nil || s.db == nil {
		return nil
	}
	if rec.TaskID <= 0 {
		return errors.New("task_id is required")
	}
	host := strings.ToLower(strings.TrimSpace(utf8Clean(rec.Host)))
	waf := strings.ToLower(strings.TrimSpace(utf8Clean(rec.WAFVendor)))
	ep := strings.TrimSpace(utf8Clean(rec.EndpointPattern))
	tool := strings.TrimSpace(utf8Clean(rec.ToolName))
	cls := strings.TrimSpace(utf8Clean(rec.FailureClass))
	directive := utf8Clean(rec.LastDirective)

	maxTechs := resolveQueryLimit(0, 64, 0)
	if len(rec.FailedTechniques) > maxTechs {
		rec.FailedTechniques = rec.FailedTechniques[len(rec.FailedTechniques)-maxTechs:]
	}
	failedJSON, _ := json.Marshal(rec.FailedTechniques)
	if len(rec.FailedTechniques) == 0 {
		failedJSON = []byte("[]")
	} else {
		failedJSON = jsonbClean(failedJSON)
	}
	winJSON := []byte("{}")
	if rec.WinningBypass != nil {
		if b, err := json.Marshal(rec.WinningBypass); err == nil && len(b) > 0 {
			winJSON = jsonbClean(b)
		}
	}
	errSample := utf8Clean(clipRunes(rec.LastErrorSample, 512))

	_, err := s.db.ExecContext(ctx, `
INSERT INTO task_failure_intelligence (
	task_id, host, waf_vendor, endpoint_pattern, tool_name, failure_class,
	attempts, consecutive_blocks, failed_techniques, winning_bypass,
	last_directive, last_error_sample, confidence, updated_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13,now())
ON CONFLICT (task_id, host, waf_vendor, endpoint_pattern, tool_name, failure_class) DO UPDATE SET
	attempts           = GREATEST(task_failure_intelligence.attempts, EXCLUDED.attempts),
	consecutive_blocks = EXCLUDED.consecutive_blocks,
	failed_techniques  = EXCLUDED.failed_techniques,
	winning_bypass     = CASE
		WHEN EXCLUDED.winning_bypass <> '{}'::jsonb THEN EXCLUDED.winning_bypass
		ELSE task_failure_intelligence.winning_bypass
	END,
	last_directive     = CASE WHEN EXCLUDED.last_directive <> '' THEN EXCLUDED.last_directive ELSE task_failure_intelligence.last_directive END,
	last_error_sample  = CASE WHEN EXCLUDED.last_error_sample <> '' THEN EXCLUDED.last_error_sample ELSE task_failure_intelligence.last_error_sample END,
	confidence         = GREATEST(task_failure_intelligence.confidence, EXCLUDED.confidence),
	updated_at         = now()`,
		rec.TaskID, host, waf, ep, tool, cls,
		rec.Attempts, rec.ConsecutiveBlocks, string(failedJSON), string(winJSON),
		directive, errSample, rec.Confidence,
	)
	return err
}

// ListByTask returns all stored failure intelligence records for taskID, most recent first.
func (s *FailureIntelligenceStore) ListByTask(ctx context.Context, taskID int64) ([]FailureIntelligenceRecord, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	listLimit := resolveQueryLimit(0, 500, 0)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, task_id, host, waf_vendor, endpoint_pattern, tool_name, failure_class,
       attempts, consecutive_blocks, failed_techniques, winning_bypass,
       last_directive, last_error_sample, confidence, updated_at
FROM task_failure_intelligence
WHERE task_id = $1
ORDER BY confidence DESC, updated_at DESC
LIMIT $2`, taskID, listLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FailureIntelligenceRecord
	for rows.Next() {
		var r FailureIntelligenceRecord
		var failedRaw, winRaw []byte
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.Host, &r.WAFVendor, &r.EndpointPattern, &r.ToolName, &r.FailureClass,
			&r.Attempts, &r.ConsecutiveBlocks, &failedRaw, &winRaw,
			&r.LastDirective, &r.LastErrorSample, &r.Confidence, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if len(failedRaw) > 0 {
			_ = json.Unmarshal(failedRaw, &r.FailedTechniques)
		}
		if len(winRaw) > 2 && string(winRaw) != "{}" {
			var wb WinningBypassRecord
			if json.Unmarshal(winRaw, &wb) == nil && (wb.Technique != "" || wb.Encoding != "" || wb.ContentType != "" || wb.HeaderTrick != "" || wb.ProxyNode != "" || wb.IdentityProfile != "") {
				r.WinningBypass = &wb
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListByHostOrWAF returns sanitized cross-task bypass & failure intelligence matching host or wafVendor
// so new tasks warm-start with proven bypass techniques without transferring task-specific secrets/identities.
func (s *FailureIntelligenceStore) ListByHostOrWAF(ctx context.Context, host, wafVendor string, excludeTaskID int64, limit int) ([]FailureIntelligenceRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	host = strings.ToLower(strings.TrimSpace(host))
	wafVendor = strings.ToLower(strings.TrimSpace(wafVendor))
	if host == "" && wafVendor == "" {
		return nil, nil
	}
	limit = resolveQueryLimit(limit, 64, 0)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, task_id, host, waf_vendor, endpoint_pattern, tool_name, failure_class,
       attempts, consecutive_blocks, failed_techniques, winning_bypass,
       last_directive, confidence, updated_at
FROM task_failure_intelligence
WHERE task_id <> $1
  AND (($2 <> '' AND host = $2) OR ($3 <> '' AND waf_vendor = $3))
  AND (winning_bypass <> '{}'::jsonb OR (jsonb_typeof(failed_techniques) = 'array' AND jsonb_array_length(failed_techniques) > 0))
ORDER BY CASE WHEN winning_bypass <> '{}'::jsonb THEN 0 ELSE 1 END, confidence DESC, updated_at DESC
LIMIT $4`, excludeTaskID, host, wafVendor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FailureIntelligenceRecord
	for rows.Next() {
		var r FailureIntelligenceRecord
		var failedRaw, winRaw []byte
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.Host, &r.WAFVendor, &r.EndpointPattern, &r.ToolName, &r.FailureClass,
			&r.Attempts, &r.ConsecutiveBlocks, &failedRaw, &winRaw,
			&r.LastDirective, &r.Confidence, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if len(failedRaw) > 0 {
			_ = json.Unmarshal(failedRaw, &r.FailedTechniques)
		}
		if len(winRaw) > 2 && string(winRaw) != "{}" {
			var wb WinningBypassRecord
			if json.Unmarshal(winRaw, &wb) == nil {
				// Sanitize task-bound session/proxy fields before cross-task transfer.
				wb.ProxyNode = ""
				wb.IdentityProfile = ""
				if wb.Technique != "" || wb.Encoding != "" || wb.ContentType != "" || wb.HeaderTrick != "" {
					r.WinningBypass = &wb
				}
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteByTask clears all failure intelligence records associated with taskID.
func (s *FailureIntelligenceStore) DeleteByTask(ctx context.Context, taskID int64) error {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM task_failure_intelligence WHERE task_id = $1`, taskID)
	return err
}
