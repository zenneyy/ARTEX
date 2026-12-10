package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TaskPrimitive represents a persisted, typed exploit capability in PostgreSQL.
type TaskPrimitive struct {
	ID           int64           `json:"id"`
	TaskID       int64           `json:"task_id"`
	AssetID      *int64          `json:"asset_id,omitempty"`
	SourceNodeID *int64          `json:"source_node_id,omitempty"`
	Class        string          `json:"class"`
	Name         string          `json:"name"`
	Confidence   string          `json:"confidence"`
	Yields       json.RawMessage `json:"yields"`
	Requires     json.RawMessage `json:"requires"`
	Context      json.RawMessage `json:"context"`
	State        string          `json:"state"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// CapabilityItem represents an extracted capability or requirement item.
type CapabilityItem struct {
	Type  string `json:"type"`
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

// InsertPrimitiveReq specifies arguments to insert a primitive.
type InsertPrimitiveReq struct {
	TaskID       int64
	AssetID      *int64
	SourceNodeID *int64
	Class        string
	Name         string
	Confidence   string
	Yields       []CapabilityItem
	Requires     []CapabilityItem
	Context      map[string]any
}

// PrimitiveStore manages SQL persistence for exploit primitives.
type PrimitiveStore struct {
	db *sql.DB
}

// Primitives returns the PrimitiveStore instance.
func (d *DB) Primitives() *PrimitiveStore {
	return &PrimitiveStore{db: d.DB}
}

// FailureIntelligence exposes the FailureIntelligenceStore backed by the same SQL handle.
func (s *PrimitiveStore) FailureIntelligence() *FailureIntelligenceStore {
	if s == nil || s.db == nil {
		return nil
	}
	return &FailureIntelligenceStore{db: s.db}
}

// NormalizePrimitiveConfidence maps free-form confidence strings onto the
// valid PostgreSQL CHECK enum ('observed', 'verified', 'inferred').
func NormalizePrimitiveConfidence(conf string) string {
	switch strings.ToLower(strings.TrimSpace(conf)) {
	case "verified":
		return "verified"
	case "inferred":
		return "inferred"
	default:
		return "observed"
	}
}

// NormalizePrimitiveState maps lifecycle strings onto the valid PostgreSQL
// CHECK enum ('active', 'consumed', 'superseded', 'mitigated').
func NormalizePrimitiveState(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "consumed":
		return "consumed"
	case "superseded":
		return "superseded"
	case "mitigated", "remediated":
		return "mitigated"
	default:
		return "active"
	}
}

// Insert creates a new primitive in PostgreSQL.
func (s *PrimitiveStore) Insert(ctx context.Context, req InsertPrimitiveReq) (*TaskPrimitive, error) {
	if req.TaskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	if req.Class == "" || req.Name == "" {
		return nil, errors.New("class and name are required")
	}
	req.Confidence = NormalizePrimitiveConfidence(req.Confidence)

	yieldsJSON, _ := json.Marshal(req.Yields)
	requiresJSON, _ := json.Marshal(req.Requires)
	contextJSON, _ := json.Marshal(req.Context)

	if len(req.Yields) == 0 {
		yieldsJSON = []byte("[]")
	}
	if len(req.Requires) == 0 {
		requiresJSON = []byte("[]")
	}
	if len(req.Context) == 0 {
		contextJSON = []byte("{}")
	}

	query := `
		INSERT INTO task_primitives (task_id, asset_id, source_node_id, class, name, confidence, yields, requires, context)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (task_id, COALESCE(asset_id, 0), class, md5(name)) DO UPDATE SET
			confidence = CASE
				WHEN task_primitives.confidence = 'verified' OR EXCLUDED.confidence = 'verified' THEN 'verified'
				WHEN task_primitives.confidence = 'observed' OR EXCLUDED.confidence = 'observed' THEN 'observed'
				ELSE 'inferred'
			END,
			yields = EXCLUDED.yields,
			requires = EXCLUDED.requires,
			context = task_primitives.context || EXCLUDED.context,
			updated_at = now()
		RETURNING id, task_id, asset_id, source_node_id, class, name, confidence, yields, requires, context, state, created_at, updated_at
	`

	var p TaskPrimitive
	err := s.db.QueryRowContext(ctx, query,
		req.TaskID, req.AssetID, req.SourceNodeID, req.Class, req.Name, req.Confidence,
		jsonbClean(yieldsJSON), jsonbClean(requiresJSON), jsonbClean(contextJSON),
	).Scan(
		&p.ID, &p.TaskID, &p.AssetID, &p.SourceNodeID, &p.Class, &p.Name, &p.Confidence,
		&p.Yields, &p.Requires, &p.Context, &p.State, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("insert task primitive: %w", err)
	}

	return &p, nil
}

// GetByID retrieves a single primitive by ID.
func (s *PrimitiveStore) GetByID(ctx context.Context, id int64) (*TaskPrimitive, error) {
	query := `
		SELECT id, task_id, asset_id, source_node_id, class, name, confidence, yields, requires, context, state, created_at, updated_at
		FROM task_primitives WHERE id = $1
	`
	var p TaskPrimitive
	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&p.ID, &p.TaskID, &p.AssetID, &p.SourceNodeID, &p.Class, &p.Name, &p.Confidence,
		&p.Yields, &p.Requires, &p.Context, &p.State, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

// ListByTask queries active primitives for a given task, with optional class filter.
func (s *PrimitiveStore) ListByTask(ctx context.Context, taskID int64, classFilter string) ([]*TaskPrimitive, error) {
	query := `
		SELECT id, task_id, asset_id, source_node_id, class, name, confidence, yields, requires, context, state, created_at, updated_at
		FROM task_primitives WHERE task_id = $1 AND state != 'mitigated'
	`
	args := []any{taskID}
	if classFilter != "" {
		query += " AND class = $2"
		args = append(args, classFilter)
	}
	query += " ORDER BY id ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*TaskPrimitive
	for rows.Next() {
		var p TaskPrimitive
		if err := rows.Scan(
			&p.ID, &p.TaskID, &p.AssetID, &p.SourceNodeID, &p.Class, &p.Name, &p.Confidence,
			&p.Yields, &p.Requires, &p.Context, &p.State, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// UpdateConfidence updates a primitive's verification confidence ('observed', 'verified', 'inferred').
func (s *PrimitiveStore) UpdateConfidence(ctx context.Context, id int64, confidence string) error {
	norm := NormalizePrimitiveConfidence(confidence)
	res, err := s.db.ExecContext(ctx, "UPDATE task_primitives SET confidence = $1, updated_at = now() WHERE id = $2", norm, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateState updates a primitive's lifecycle state (active, consumed, superseded, mitigated).
func (s *PrimitiveStore) UpdateState(ctx context.Context, id int64, state string) error {
	norm := NormalizePrimitiveState(state)
	res, err := s.db.ExecContext(ctx, "UPDATE task_primitives SET state = $1, updated_at = now() WHERE id = $2", norm, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// LinkDAG adds an edge between a provider primitive and a consumer primitive.
func (s *PrimitiveStore) LinkDAG(ctx context.Context, taskID, sourceID, targetID int64, capType, capKey string) error {
	query := `
		INSERT INTO task_primitive_edges (task_id, source_prim_id, target_prim_id, capability_type, capability_key)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT ON CONSTRAINT uq_primitive_edge DO NOTHING
	`
	_, err := s.db.ExecContext(ctx, query, taskID, sourceID, targetID, strings.ToUpper(capType), strings.ToUpper(capKey))
	return err
}
