package db

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DB returns the backing DB for narrow read-only checks (triage tool).
func (s *ExplorationStore) DB() *DB { return s.db }

// MergeGoalPayload merges fields into a goal node's payload (jsonb ||).
func (s *ExplorationStore) MergeGoalPayload(id int64, fields map[string]any) error {
	raw, _ := json.Marshal(fields)
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = COALESCE(payload,'{}'::jsonb) || $1::jsonb
WHERE id=$2 AND exploration_id=$3 AND kind='goal'`, string(raw), id, s.expID)
	return err
}

func (s *ExplorationStore) MarkGoalUnverified(id int64, reason string) error {
	raw, _ := json.Marshal(map[string]any{
		"unverified":        true,
		"unverified_reason": reason,
	})
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = COALESCE(payload,'{}'::jsonb) || $1::jsonb
WHERE id=$2 AND exploration_id=$3 AND kind='goal'`, string(raw), id, s.expID)
	return err
}

// MergeIntentPayload merges fields into an intent node's payload (jsonb ||).
func (s *ExplorationStore) MergeIntentPayload(id int64, fields map[string]any) error {
	if len(fields) == 0 {
		return nil
	}
	raw, _ := json.Marshal(fields)
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = COALESCE(payload,'{}'::jsonb) || $1::jsonb, content_version = content_version + 1
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, string(raw), id, s.expID)
	return err
}

// ReopenCanceledIntents reopens intents blocked due to context cancellation on shutdown/restart.
func (s *ExplorationStore) ReopenCanceledIntents() (int64, error) {
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL, content_version=content_version+1
WHERE exploration_id=$1 AND kind='intent' AND state='blocked'
  AND blocked_reason ILIKE '%context canceled%'`, s.expID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SetIntentPriority re-ranks one live (open/running/paused) intent.
func (s *ExplorationStore) SetIntentPriority(id int64, priority int) (bool, error) {
	if priority < 0 {
		priority = 0
	}
	if priority > 10 {
		priority = 10
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET priority=$1, content_version=content_version+1, updated_at=now()
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state IN ('open','running','paused')`,
		priority, id, s.expID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CountActiveIntents returns open + running intent count for dispatch heuristics.
func (s *ExplorationStore) CountActiveIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')`, s.expID).Scan(&n)
	return n, err
}

// IntentHygiene is the planner backlog hygiene view for stale or refuted open intents.
type IntentHygiene struct {
	ID       int64    `json:"id"`
	Summary  string   `json:"summary"`
	Priority int      `json:"priority"`
	AgeHours float64  `json:"age_hours"`
	Warnings []string `json:"warnings,omitempty"`
}

const premiseNegationRe = `(不成立|已推翻|推翻|否定|证伪|已过期|死目标|不可用|无效|与事实不符)`

// OpenIntentHygiene lists stale open intents or open intents whose anchor facts were invalidated.
func (s *ExplorationStore) OpenIntentHygiene(staleAfter time.Duration, limit int) ([]IntentHygiene, error) {
	limit = resolveQueryLimit(limit, 40, 0)
	rows, err := s.db.Query(`SELECT id, priority, created_at, COALESCE(payload->>'summary','')
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'
ORDER BY created_at ASC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	type openIntent struct {
		IntentHygiene
		created time.Time
	}
	var all []openIntent
	intentIDs := make([]int64, 0, 16)
	for rows.Next() {
		var it openIntent
		if err := rows.Scan(&it.ID, &it.Priority, &it.created, &it.Summary); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, it)
		intentIDs = append(intentIDs, it.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, nil
	}

	// Batch-load anchor parent fact IDs for all candidate open intents in one query.
	parentsByIntent := make(map[int64][]int64, len(all))
	parentSeen := make(map[int64]bool)
	allParentIDs := make([]int64, 0, len(all))
	pRows, err := s.db.Query(`SELECT e.dst_id, n.id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='fact'
WHERE e.exploration_id=$1 AND e.dst_id = ANY($2::bigint[]) AND e.rel='derived_from'
ORDER BY e.dst_id, n.id`, s.expID, intentIDs)
	if err != nil {
		return nil, err
	}
	for pRows.Next() {
		var dstID, pid int64
		if err := pRows.Scan(&dstID, &pid); err != nil {
			pRows.Close()
			return nil, err
		}
		parentsByIntent[dstID] = append(parentsByIntent[dstID], pid)
		if !parentSeen[pid] {
			parentSeen[pid] = true
			allParentIDs = append(allParentIDs, pid)
		}
	}
	if err := pRows.Err(); err != nil {
		pRows.Close()
		return nil, err
	}
	pRows.Close()

	// Batch-resolve the latest refuting fact for every anchor parent fact in one query.
	refutedByParent := make(map[int64]string, len(allParentIDs))
	if len(allParentIDs) > 0 {
		rRows, err := s.db.Query(`SELECT p.pid, COALESCE((
	SELECT COALESCE(f.payload->>'summary','')
	FROM exploration_nodes f
	WHERE f.exploration_id=$1 AND f.kind='fact' AND f.id > p.pid
	  AND f.payload->>'summary' ~ ('#' || p.pid || '([^0-9]|$)')
	  AND f.payload->>'summary' ~ $3
	ORDER BY f.id DESC LIMIT 1
), '')
FROM unnest($2::bigint[]) AS p(pid)`, s.expID, allParentIDs, premiseNegationRe)
		if err != nil {
			return nil, err
		}
		for rRows.Next() {
			var pid int64
			var newer string
			if err := rRows.Scan(&pid, &newer); err != nil {
				rRows.Close()
				return nil, err
			}
			if newer != "" {
				refutedByParent[pid] = newer
			}
		}
		if err := rRows.Err(); err != nil {
			rRows.Close()
			return nil, err
		}
		rRows.Close()
	}

	now := time.Now()
	out := make([]IntentHygiene, 0, len(all))
	for _, it := range all {
		it.AgeHours = now.Sub(it.created).Hours()
		for _, pid := range parentsByIntent[it.ID] {
			if newer := refutedByParent[pid]; newer != "" {
				it.Warnings = append(it.Warnings, fmt.Sprintf("锚点 fact#%d 疑似被后续 fact 否定：%s", pid, clampRunes(newer, 80)))
			}
		}
		if it.AgeHours >= staleAfter.Hours() || len(it.Warnings) > 0 {
			out = append(out, it.IntentHygiene)
		}
	}
	return out, nil
}

func clampRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// NodeStates batch-loads node states within this exploration.
func (s *ExplorationStore) NodeStates(ids []int64) (map[int64]string, error) {
	out := make(map[int64]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT id, state FROM exploration_nodes
WHERE exploration_id=$1 AND id = ANY($2)`, s.expID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var st string
		if err := rows.Scan(&id, &st); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

// FindSimilarOpenIntent finds an open/running intent with an identical or long overlapping summary.
func (s *ExplorationStore) FindSimilarOpenIntent(summary string) (id int64, existing string, ok bool, err error) {
	norm := normalizeIntentText(summary)
	if len([]rune(norm)) < 6 {
		return 0, "", false, nil
	}
	limit := resolveQueryLimit(0, 200, 0)
	rows, err := s.db.Query(`SELECT id, COALESCE(payload->>'summary','') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running')
ORDER BY id DESC LIMIT $2`, s.expID, limit)
	if err != nil {
		return 0, "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var sum string
		if err := rows.Scan(&nid, &sum); err != nil {
			return 0, "", false, err
		}
		n := normalizeIntentText(sum)
		if n == "" {
			continue
		}
		if n == norm {
			return nid, sum, true, nil
		}
		if len([]rune(n)) >= 12 && len([]rune(norm)) >= 12 &&
			(strings.Contains(n, norm) || strings.Contains(norm, n)) {
			return nid, sum, true, nil
		}
	}
	return 0, "", false, rows.Err()
}

func normalizeIntentText(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch r {
		case ' ', '\t', '\n', '\r', '，', '。', '、', '；', '：', '！', '？', '“', '”', '‘', '’',
			',', '.', ';', ':', '!', '?', '"', '\'', '(', ')', '（', '）', '[', ']', '【', '】', '-', '_', '/':
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ActivityTraceTailTerminalIntent returns the last steps of a terminal intent in chronological order.
func (s *ExplorationStore) ActivityTraceTailTerminalIntent(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 3
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id DESC LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, err := scanTrace(rows)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// StallOverview summarizes round count, recent fact/finding count, and open intent count.
func (s *ExplorationStore) StallOverview() (rounds, recentNew, openCnt int, err error) {
	if err = s.db.QueryRow(`SELECT count(*) FROM activity
		WHERE kind='round' AND exploration_id=$1`, s.expID).Scan(&rounds); err != nil {
		return
	}
	if err = s.db.QueryRow(`SELECT count(*) FROM exploration_nodes
		WHERE exploration_id=$1 AND kind IN ('fact','finding')
		AND created_at > now() - interval '6 hours'`, s.expID).Scan(&recentNew); err != nil {
		return
	}
	err = s.db.QueryRow(`SELECT count(*) FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&openCnt)
	return
}

// RetroBindIntentEvidence binds unbound artifacts under /i<intentID>/ to findingID.
func (s *ExplorationStore) RetroBindIntentEvidence(taskID, intentID, findingID int64) (int, error) {
	pattern := "%/i" + strconv.FormatInt(intentID, 10) + "/%"
	res, err := s.db.Exec(`
UPDATE task_artifacts
SET finding_id=$3
WHERE task_id=$1 AND finding_id IS NULL AND storage_path LIKE $2`,
		taskID, pattern, findingID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
