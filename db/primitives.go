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
	Inherited    bool            `json:"inherited,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// TaskPrimitiveEdge represents a persisted capability-flow edge between two primitives.
type TaskPrimitiveEdge struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	SourcePrimID   int64     `json:"source_prim_id"`
	TargetPrimID   int64     `json:"target_prim_id"`
	CapabilityType string    `json:"capability_type"`
	CapabilityKey  string    `json:"capability_key"`
	CreatedAt      time.Time `json:"created_at"`
}

// TaskBlackboardState persists TaskBlackboard plateau, settled-chain,
// inner-exhaustion, surface-classification, and closed-loop streak state.
type TaskBlackboardState struct {
	TaskID                    int64            `json:"task_id"`
	ConsecutiveStagnantRounds int              `json:"consecutive_stagnant_rounds"`
	SettledChains             map[string]bool  `json:"settled_chains"`
	InnerExhaustedAxes        map[string]int64 `json:"inner_exhausted_axes"`
	HasCodeOrBinarySurface    bool             `json:"has_code_or_binary_surface"`
	ClosedLoopZeroNovelStreak int              `json:"closed_loop_zero_novel_streak"`
	UpdatedAt                 time.Time        `json:"updated_at"`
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
	if s == nil || s.db == nil || taskID <= 0 || sourceID <= 0 || targetID <= 0 {
		return nil
	}
	query := `
		INSERT INTO task_primitive_edges (task_id, source_prim_id, target_prim_id, capability_type, capability_key)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT ON CONSTRAINT uq_primitive_edge DO NOTHING
	`
	_, err := s.db.ExecContext(ctx, query, taskID, sourceID, targetID, strings.ToUpper(capType), strings.ToUpper(capKey))
	return err
}

func collectTaskAndSourceIDs(taskID int64, sourceTaskIDs []int64) []int64 {
	if taskID <= 0 {
		return nil
	}
	ids := make([]int64, 0, 1+len(sourceTaskIDs))
	seen := make(map[int64]bool, 1+len(sourceTaskIDs))
	ids = append(ids, taskID)
	seen[taskID] = true
	addedSources := 0
	for _, sid := range sourceTaskIDs {
		if sid <= 0 || seen[sid] {
			continue
		}
		seen[sid] = true
		ids = append(ids, sid)
		addedSources++
		if addedSources >= MaxTaskSourceCount {
			break
		}
	}
	return ids
}

// DirectSourceTaskIDs resolves live direct source task IDs from task_relations (bounded by MaxTaskSourceCount).
func (s *PrimitiveStore) DirectSourceTaskIDs(ctx context.Context, taskID int64) ([]int64, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT source.id
		FROM tasks owner
		JOIN task_relations relation ON relation.task_id = owner.id
		JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at IS NULL
		WHERE owner.id = $1 AND owner.deleted_at IS NULL
		ORDER BY relation.created_at, source.id
		LIMIT $2
	`, taskID, MaxTaskSourceCount)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		out = append(out, sid)
	}
	return out, rows.Err()
}

// ListByTaskWithSources loads active/consumed primitives for taskID and its direct sourceTaskIDs in one bounded query,
// marking source-task rows Inherited=true.
func (s *PrimitiveStore) ListByTaskWithSources(ctx context.Context, taskID int64, sourceTaskIDs []int64) ([]*TaskPrimitive, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	ids := collectTaskAndSourceIDs(taskID, sourceTaskIDs)
	const maxRows = 5000
	query := `
		SELECT id, task_id, asset_id, source_node_id, class, name, confidence, yields, requires, context, state, created_at, updated_at
		FROM task_primitives
		WHERE task_id = ANY($1) AND state != 'mitigated'
		ORDER BY CASE WHEN task_id = $2 THEN 0 ELSE 1 END, id ASC
		LIMIT $3
	`
	rows, err := s.db.QueryContext(ctx, query, ids, taskID, maxRows)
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
		p.Inherited = p.TaskID != taskID
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ListEdgesByTaskWithSources loads persisted capability DAG edges for taskID and its direct sources in one bounded query.
func (s *PrimitiveStore) ListEdgesByTaskWithSources(ctx context.Context, taskID int64, sourceTaskIDs []int64) ([]TaskPrimitiveEdge, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	ids := collectTaskAndSourceIDs(taskID, sourceTaskIDs)
	const maxEdges = 10000
	query := `
		SELECT id, task_id, source_prim_id, target_prim_id, capability_type, capability_key, created_at
		FROM task_primitive_edges
		WHERE task_id = ANY($1)
		ORDER BY id ASC
		LIMIT $2
	`
	rows, err := s.db.QueryContext(ctx, query, ids, maxEdges)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TaskPrimitiveEdge
	for rows.Next() {
		var e TaskPrimitiveEdge
		if err := rows.Scan(
			&e.ID, &e.TaskID, &e.SourcePrimID, &e.TargetPrimID, &e.CapabilityType, &e.CapabilityKey, &e.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveBlackboardState persists TaskBlackboard state idempotently (safe no-op on nil store).
func (s *PrimitiveStore) SaveBlackboardState(ctx context.Context, st TaskBlackboardState) error {
	if s == nil || s.db == nil || st.TaskID <= 0 {
		return nil
	}
	settled := st.SettledChains
	if settled == nil {
		settled = map[string]bool{}
	}
	exhausted := st.InnerExhaustedAxes
	if exhausted == nil {
		exhausted = map[string]int64{}
	}
	settledJSON, err := json.Marshal(settled)
	if err != nil {
		settledJSON = []byte("{}")
	}
	exhaustedJSON, err := json.Marshal(exhausted)
	if err != nil {
		exhaustedJSON = []byte("{}")
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO task_blackboard_state (
			task_id, consecutive_stagnant_rounds, settled_chains,
			inner_exhausted_axes, has_code_or_binary_surface,
			closed_loop_zero_novel_streak, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, now())
		ON CONFLICT (task_id) DO UPDATE SET
			consecutive_stagnant_rounds = EXCLUDED.consecutive_stagnant_rounds,
			settled_chains = EXCLUDED.settled_chains,
			inner_exhausted_axes = EXCLUDED.inner_exhausted_axes,
			has_code_or_binary_surface = EXCLUDED.has_code_or_binary_surface,
			closed_loop_zero_novel_streak = EXCLUDED.closed_loop_zero_novel_streak,
			updated_at = now()
	`, st.TaskID, st.ConsecutiveStagnantRounds, jsonbClean(settledJSON), jsonbClean(exhaustedJSON), st.HasCodeOrBinarySurface, st.ClosedLoopZeroNovelStreak)
	return err
}

// LoadBlackboardState loads persisted TaskBlackboard state (returns nil, nil on nil store or missing row).
func (s *PrimitiveStore) LoadBlackboardState(ctx context.Context, taskID int64) (*TaskBlackboardState, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	var (
		st           TaskBlackboardState
		settledRaw   json.RawMessage
		exhaustedRaw json.RawMessage
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT task_id, consecutive_stagnant_rounds, settled_chains,
		       inner_exhausted_axes, has_code_or_binary_surface,
		       closed_loop_zero_novel_streak, updated_at
		FROM task_blackboard_state
		WHERE task_id = $1
	`, taskID).Scan(
		&st.TaskID, &st.ConsecutiveStagnantRounds, &settledRaw,
		&exhaustedRaw, &st.HasCodeOrBinarySurface,
		&st.ClosedLoopZeroNovelStreak, &st.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	st.SettledChains = map[string]bool{}
	if len(settledRaw) > 0 {
		_ = json.Unmarshal(settledRaw, &st.SettledChains)
	}
	st.InnerExhaustedAxes = map[string]int64{}
	if len(exhaustedRaw) > 0 {
		_ = json.Unmarshal(exhaustedRaw, &st.InnerExhaustedAxes)
	}
	return &st, nil
}
