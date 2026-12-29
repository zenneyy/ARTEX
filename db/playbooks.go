package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"strings"
	"time"
)

// Playbook 武器库（v0.4.94 经验层，Voyager 范式落地）：validator PASS 的
// critical/high 漏洞上报时，自动把成功攻击链快照入库；同类目标（同技术栈/
// 同根域）派新意图时按 Top3 检索注入 planner 态势——「平台越用越强」。
//
// steps 是代码组装的快照（不用 LLM 提炼）：意图原文 + 假设/判据 + 关键事实
// + 机验标记，全部事实已在库。明确不做：LLM 提炼、管理 UI（v0.4.95）。

// PlaybookStep 是一条成功攻击链的快照单元。
type PlaybookStep struct {
	Intent          string   `json:"intent"`                     // 产出该漏洞的意图原文
	Hypothesis      string   `json:"hypothesis,omitempty"`       // 意图假设
	SuccessCriteria string   `json:"success_criteria,omitempty"` // 成功判据
	Facts           []string `json:"facts,omitempty"`            // 支撑该漏洞的关键 fact 文本
	EvidenceExcerpt string   `json:"evidence_excerpt,omitempty"` // 证据摘录（跨任务共享时剥离）
	ValidateMarker  string   `json:"validate_marker,omitempty"`  // validate:<token>:pass
	SinkClass       string   `json:"sink_class,omitempty"`       // vulnclass / sink taxonomy
	HTTPMethod      string   `json:"http_method,omitempty"`      // 触发 HTTP 方法
	Parameter       string   `json:"parameter,omitempty"`        // 触发参数名/字段
	AuthContext     string   `json:"auth_context,omitempty"`     // 所需权限/绕过前提（如有）
}

// Playbook 是一条可复用的成功攻击链。
type Playbook struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	VulnClass  string         `json:"vulnclass"`
	Severity   string         `json:"severity"`
	RootDomain string         `json:"root_domain,omitempty"`
	Techs      []string       `json:"techs,omitempty"`
	URLPattern string         `json:"url_pattern,omitempty"` // 归一化路径模式（数字/hex 归一）
	Steps      []PlaybookStep `json:"steps"`
	FindingID  int64          `json:"finding_id,omitempty"`
	TaskID     int64          `json:"task_id,omitempty"`
	UsedCount  int            `json:"used_count"`
	LastUsedAt *time.Time     `json:"last_used_at,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
}

// playbookFindingRow 是 CapturePlaybook 内部的 finding 快照。
type playbookFindingRow struct {
	VulnClass      string
	Severity       string
	Name           string
	Summary        string
	Evidence       string
	NodeID         sql.NullInt64
	AssetIDs       []byte
	TargetEndpoint string
	HTTPMethod     string
	Parameter      string
	Preconditions  string
}

// EnsurePlaybookSchema 建表/索引（幂等，测试与老库共用）。
func (d *DB) EnsurePlaybookSchema() error {
	// 幂等迁移（v0.9.70）：playbook 是任务级经验，不是全局共享库。旧表的
	// 唯一键 (key,root_domain) 会让 A 任务的成功链被 B 任务检索到，steps 里
	// 还带证据摘录；统一收敛为 (key,root_domain,task_id)。历史 NULL 行归到
	// task 0（不再匹配任何真实任务），需要保留时按 finding_id 回填。
	_, err := d.Exec(`
CREATE TABLE IF NOT EXISTS playbooks (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL DEFAULT '',
    key         TEXT NOT NULL DEFAULT '',
    vulnclass   TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    root_domain TEXT NOT NULL DEFAULT '',
    techs       TEXT[] NOT NULL DEFAULT '{}',
    url_pattern TEXT NOT NULL DEFAULT '',
    steps       JSONB NOT NULL DEFAULT '[]',
    finding_id  BIGINT,
    task_id     BIGINT NOT NULL DEFAULT 0,
    used_count  INTEGER NOT NULL DEFAULT 1,
    last_used_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE playbooks ADD COLUMN IF NOT EXISTS task_id BIGINT;
UPDATE playbooks SET task_id = 0 WHERE task_id IS NULL;
ALTER TABLE playbooks ALTER COLUMN task_id SET DEFAULT 0;
ALTER TABLE playbooks ALTER COLUMN task_id SET NOT NULL;
DROP INDEX IF EXISTS uq_playbooks_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_playbooks_key ON playbooks(key, root_domain, task_id);
CREATE INDEX IF NOT EXISTS idx_playbooks_tech ON playbooks USING gin(techs);
CREATE INDEX IF NOT EXISTS idx_playbooks_task ON playbooks(task_id, vulnclass);
`)
	return err
}

// playbookKey 归一化去重键：vulnclass + 路径模式（数字段→N、hex 段→H）。
// 同类漏洞同路径模式 = 同一条经验，used_count++ 而不是堆行。
func playbookKey(vulnclass, url string) string {
	u, err := neturl.Parse(url)
	if err != nil {
		return strings.ToLower(vulnclass)
	}
	var segs []string
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		switch {
		case simUUIDRE.MatchString(seg):
			segs = append(segs, "U")
		case simHexRE.MatchString(seg):
			segs = append(segs, "H")
		case simNumRE.MatchString(seg):
			segs = append(segs, "N")
		default:
			segs = append(segs, strings.ToLower(seg))
		}
	}
	return strings.ToLower(vulnclass) + "|" + strings.Join(segs, "/")
}

// playbookURLPattern 归一化 URL 路径模式（去 query）。
func playbookURLPattern(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return ""
	}
	var segs []string
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		switch {
		case simUUIDRE.MatchString(seg):
			segs = append(segs, "U")
		case simHexRE.MatchString(seg):
			segs = append(segs, "H")
		case simNumRE.MatchString(seg):
			segs = append(segs, "N")
		default:
			segs = append(segs, strings.ToLower(seg))
		}
	}
	return strings.Join(segs, "/")
}

// CapturePlaybook 从一条已入库的 finding 组装并入库 playbook（agent 上报回调
// 调用）。同 key+root_domain 已存在 → used_count++ / 合并 techs / severity 取
// 更严重者 / steps 追加（上限 5 条防膨胀）。
// 组装内容全部来自库内事实：finding 本体 + 绑定资产（technologies/URL）+
// 源意图（derived_from 回溯的 hypothesis/success_criteria/原文）+ 机验标记。
func (d *DB) CapturePlaybook(taskID int64, findingID int64, validateMarker string) (int64, error) {
	if d == nil {
		return 0, fmt.Errorf("db nil")
	}
	var f playbookFindingRow
	err := d.QueryRow(`SELECT vulnclass, severity, name, summary, evidence, node_id, asset_ids,
       COALESCE(target_endpoint,''), COALESCE(http_method,''), COALESCE(parameter,''), COALESCE(preconditions,'')
FROM findings WHERE id=$1`, findingID).
		Scan(&f.VulnClass, &f.Severity, &f.Name, &f.Summary, &f.Evidence, &f.NodeID, &f.AssetIDs,
			&f.TargetEndpoint, &f.HTTPMethod, &f.Parameter, &f.Preconditions)
	if err != nil {
		return 0, fmt.Errorf("finding %d 不存在: %w", findingID, err)
	}
	// 绑定资产：URL 与技术栈（取第一个带 URL 的）
	var rootDomain, url string
	techs := []string{}
	if len(f.AssetIDs) > 0 {
		var ids []int64
		if json.Unmarshal(f.AssetIDs, &ids) == nil && len(ids) > 0 {
			var techJSON string
			row := d.QueryRow(`SELECT COALESCE(root_domain,''), COALESCE(url,''), COALESCE(array_to_json(technologies)::text,'[]') FROM assets WHERE id=$1`, ids[0])
			if err := row.Scan(&rootDomain, &url, &techJSON); err == nil {
				_ = json.Unmarshal([]byte(techJSON), &techs)
			}
		}
	}
	if techs == nil {
		techs = []string{}
	}
	if url == "" {
		url = f.TargetEndpoint
	}
	urlPattern := playbookURLPattern(url)
	factLimit := resolveQueryLimit(0, 12, 0)
	maxSteps := resolveQueryLimit(0, 20, 0)
	step := PlaybookStep{
		EvidenceExcerpt: clipStrPlaybook(f.Evidence, 1000),
		ValidateMarker:  validateMarker,
		SinkClass:       strings.TrimSpace(f.VulnClass),
		HTTPMethod:      strings.TrimSpace(f.HTTPMethod),
		Parameter:       strings.TrimSpace(f.Parameter),
		AuthContext:     clipStrPlaybook(strings.TrimSpace(f.Preconditions), 240),
	}
	if f.NodeID.Valid {
		// 源意图快照：兼容 derived_from (finding->intent) 与 yields (intent->finding) 双向存储拓扑
		var intentID int64
		var summaryTxt, rawPayload string
		err := d.QueryRow(`
SELECT id, COALESCE(payload->>'summary', payload->>'text', ''), payload::text
FROM exploration_nodes
WHERE kind='intent' AND id IN (
    SELECT dst_id FROM exploration_edges WHERE src_id = $1 AND rel = 'derived_from'
    UNION
    SELECT src_id FROM exploration_edges WHERE dst_id = $1 AND rel = 'yields'
) LIMIT 1`, f.NodeID.Int64).Scan(&intentID, &summaryTxt, &rawPayload)
		if err == nil {
			step.Intent = summaryTxt
			var ip struct {
				Hypothesis      string `json:"hypothesis"`
				SuccessCriteria string `json:"success_criteria"`
			}
			if json.Unmarshal([]byte(rawPayload), &ip) == nil {
				step.Hypothesis = ip.Hypothesis
				step.SuccessCriteria = ip.SuccessCriteria
			}
		}
		factRows, ferr := d.Query(`
SELECT COALESCE(payload->>'summary', payload->>'text', '') FROM exploration_nodes
WHERE kind='fact' AND id IN (
    SELECT dst_id FROM exploration_edges WHERE src_id IN ($1, $2) AND rel = 'yields'
    UNION
    SELECT src_id FROM exploration_edges WHERE dst_id IN ($1, $2) AND rel = 'derived_from'
) ORDER BY id LIMIT $3`, f.NodeID.Int64, intentID, factLimit)
		if ferr != nil {
			return 0, fmt.Errorf("query playbook facts: %w", ferr)
		}
		defer factRows.Close()
		for factRows.Next() {
			var t string
			if scanErr := factRows.Scan(&t); scanErr != nil {
				return 0, fmt.Errorf("scan playbook fact: %w", scanErr)
			}
			if strings.TrimSpace(t) != "" {
				step.Facts = append(step.Facts, clipStrPlaybook(t, 400))
			}
		}
		if rerr := factRows.Err(); rerr != nil {
			return 0, fmt.Errorf("iterate playbook facts: %w", rerr)
		}
	}
	stepsJSON, err := json.Marshal([]PlaybookStep{step})
	if err != nil {
		return 0, err
	}
	name := fmt.Sprintf("%s · %s", f.VulnClass, firstNonEmpty(f.Name, clipStrPlaybook(f.Summary, 60), urlPattern))
	key := playbookKey(f.VulnClass, url)

	// severity 取新旧更严重者（仅在旧行真实存在时比较，避免空白 oldSev 覆盖或降级）。
	sev := f.Severity
	var oldSev string
	if selErr := d.QueryRow(`SELECT severity FROM playbooks WHERE key=$1 AND root_domain=$2 AND task_id=$3`, key, rootDomain, taskID).Scan(&oldSev); selErr == nil {
		if severityRank(oldSev) > severityRank(sev) {
			sev = oldSev
		}
	} else if selErr != sql.ErrNoRows {
		return 0, selErr
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO playbooks(name, key, vulnclass, severity, root_domain, techs, url_pattern, steps, finding_id, task_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)
ON CONFLICT (key, root_domain, task_id) DO UPDATE SET
    used_count = playbooks.used_count + 1,
    last_used_at = now(),
    techs = (SELECT ARRAY(SELECT DISTINCT unnest(playbooks.techs || EXCLUDED.techs))),
    severity = $11,
    steps = CASE WHEN jsonb_typeof(playbooks.steps) <> 'array' OR jsonb_array_length(playbooks.steps) < $12
                 THEN CASE WHEN jsonb_typeof(playbooks.steps) = 'array' THEN playbooks.steps ELSE '[]'::jsonb END || EXCLUDED.steps ELSE playbooks.steps END
RETURNING id`,
		name, key, f.VulnClass, sev, rootDomain, techs, urlPattern, stepsJSON, findingID, taskID, sev, maxSteps,
	).Scan(&id)
	return id, err
}

// MatchPlaybooks 检索本任务历史成功先例（保持任务隔离）：vulnclass/CWE 或技术栈交集，
// Top limit 按 used_count DESC；root_domain 相同的排前。
func (d *DB) MatchPlaybooks(taskID int64, vulnclass string, techs []string, rootDomain string, limit int) []Playbook {
	return d.MatchPlaybooksCrossTask(taskID, vulnclass, techs, rootDomain, limit, false)
}

// MatchPlaybooksCrossTask 检索同类目标的历史成功先例；allowCrossTask=true 时跨任务匹配
// 共享 root_domain / techs / vulnclass 的已验证战术，且对跨任务条目剥离原始证据摘录仅保留战术模板。
func (d *DB) MatchPlaybooksCrossTask(taskID int64, vulnclass string, techs []string, rootDomain string, limit int, allowCrossTask bool) []Playbook {
	if d == nil || taskID <= 0 || limit <= 0 {
		return nil
	}
	if techs == nil {
		techs = []string{}
	}
	vc := strings.TrimSpace(vulnclass)
	var rows *sql.Rows
	var err error
	if !allowCrossTask {
		rows, err = d.Query(`
SELECT id, name, vulnclass, severity, COALESCE(root_domain,''), COALESCE(array_to_json(techs)::text,'[]'),
       COALESCE(url_pattern,''), steps, used_count, last_used_at, task_id
FROM playbooks
WHERE task_id = $1
  AND (
    ($2 <> '' AND LOWER(vulnclass) = LOWER($2))
    OR techs && $3::text[]
  )
ORDER BY (root_domain = $4 AND $4 <> '') DESC, used_count DESC, last_used_at DESC NULLS LAST
LIMIT $5`, taskID, vc, techs, rootDomain, limit)
	} else {
		rows, err = d.Query(`
SELECT id, name, vulnclass, severity, COALESCE(root_domain,''), COALESCE(array_to_json(techs)::text,'[]'),
       COALESCE(url_pattern,''), steps, used_count, last_used_at, task_id
FROM playbooks
WHERE (
    (task_id = $1 AND (($2 <> '' AND LOWER(vulnclass) = LOWER($2)) OR techs && $3::text[]))
    OR ($4 <> '' AND root_domain = $4)
    OR (cardinality($3::text[]) > 0 AND techs && $3::text[])
    OR ($2 <> '' AND LOWER(vulnclass) = LOWER($2))
)
ORDER BY
    (task_id = $1) DESC,
    (root_domain = $4 AND $4 <> '') DESC,
    ($2 <> '' AND LOWER(vulnclass) = LOWER($2)) DESC,
    CASE LOWER(severity) WHEN 'exceptional' THEN 5 WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,
    used_count DESC,
    last_used_at DESC NULLS LAST
LIMIT $5`, taskID, vc, techs, rootDomain, limit)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Playbook
	for rows.Next() {
		var p Playbook
		var techJSON string
		var stepsJSON []byte
		if err := rows.Scan(&p.ID, &p.Name, &p.VulnClass, &p.Severity, &p.RootDomain, &techJSON,
			&p.URLPattern, &stepsJSON, &p.UsedCount, &p.LastUsedAt, &p.TaskID); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(techJSON), &p.Techs)
		_ = json.Unmarshal(stepsJSON, &p.Steps)
		if allowCrossTask && p.TaskID != taskID {
			// Sanitize cross-task steps: retain methodology/hypothesis/criteria/pattern while stripping target-specific evidence.
			for i := range p.Steps {
				p.Steps[i].EvidenceExcerpt = ""
				p.Steps[i].ValidateMarker = ""
				p.Steps[i].Facts = nil
			}
		}
		out = append(out, p)
	}
	if rows.Err() != nil {
		return out
	}
	return out
}

// MarkPlaybookUsed 显式记录一次「先例被参考」。
func (d *DB) MarkPlaybookUsed(id int64) {
	if d == nil || id <= 0 {
		return
	}
	_, _ = d.Exec(`UPDATE playbooks SET used_count = used_count + 1, last_used_at = now() WHERE id=$1`, id)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func clipStrPlaybook(s string, n int) string {
	clipped := clipRunes(s, n)
	if len(clipped) < len(s) {
		return clipped + "…"
	}
	return clipped
}

// severityRank 越严重越大（exceptional=5, critical=4）；用于 playbook severity 取更严重者。
func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "exceptional":
		return 5
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
