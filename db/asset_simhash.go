package db

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// 资产 URL 结构指纹（v0.4.94 经验层）：同 root_domain 下「同模式」的 endpoint
// 归为一簇，供变体分析意图族找同类端点。指纹是 64-bit simhash：
//   - 路径段归一（数字→N、长 hex→H、UUID→U——版本号/ID 差异不破坏相似性）
//   - 参数名集合（值不参与——同参数名即同语义入口）
//   - title 与 content_length 分桶（页面同构性弱信号）
//
// 归一策略来自 XBOW 资产分簇（SimHash）与 bbot 的 URL 类型化思想，实现自研。
// 明文偏好：只吃结构特征，不存内容。

var (
	simNumRE  = regexp.MustCompile(`^\d+$`)
	simHexRE  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	simUUIDRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// simFeatures 抽取 URL 的结构特征 token（加权语义：路径段 ×3、参数名 ×2、title ×1）。
func simFeatures(rawURL, title string, contentLength int64) map[string]int {
	feats := map[string]int{}
	add := func(tok string, w int) { feats[tok] += w }
	u, err := url.Parse(rawURL)
	if err != nil {
		return feats
	}
	add("scheme:"+u.Scheme, 1)
	add("host:"+u.Hostname(), 2)
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		switch {
		case simUUIDRE.MatchString(seg):
			add("seg:U", 3)
		case simHexRE.MatchString(seg):
			add("seg:H", 3)
		case simNumRE.MatchString(seg):
			add("seg:N", 3)
		case strings.Contains(seg, "."):
			add("seg:file:"+strings.ToLower(filepathExt(seg)), 3)
		default:
			add("seg:"+strings.ToLower(seg), 3)
		}
	}
	q := u.Query()
	for k := range q {
		add("param:"+strings.ToLower(k), 2)
	}
	tt := strings.ToLower(strings.TrimSpace(title))
	if tt != "" {
		for _, w := range strings.Fields(tt) {
			if len(w) > 2 {
				add("title:"+w, 1)
			}
		}
	}
	switch {
	case contentLength <= 0:
		add("len:0", 1)
	case contentLength < 1024:
		add("len:S", 1)
	case contentLength < 10240:
		add("len:M", 1)
	default:
		add("len:L", 1)
	}
	return feats
}

func filepathExt(name string) string {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return name
	}
	return name[i+1:]
}

// URLStructureSimhash 计算 64-bit simhash：每个特征 token 的哈希按符号加权累加，
// 最终按位取符号（>0 为 1）。
func URLStructureSimhash(rawURL, title string, contentLength int64) int64 {
	feats := simFeatures(rawURL, title, contentLength)
	if len(feats) == 0 {
		return 0
	}
	var v [64]int
	for tok, w := range feats {
		h := fnv64(tok)
		for bit := 0; bit < 64; bit++ {
			if h&(1<<uint(bit)) != 0 {
				v[bit] += w
			} else {
				v[bit] -= w
			}
		}
	}
	var out int64
	for bit := 0; bit < 64; bit++ {
		if v[bit] > 0 {
			out |= 1 << uint(bit)
		}
	}
	return out
}

// fnv64 是 FNV-1a 64bit（无依赖、分布足够用于 simhash 位折叠）。
func fnv64(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// Hamming64 计算 64-bit 指纹的汉明距离。
func Hamming64(a, b int64) int {
	x := uint64(a ^ b)
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

// SimhashHex 指纹的十六进制展示（调试/列表用）。
func SimhashHex(v int64) string {
	return "0x" + strconv.FormatUint(uint64(v), 16)
}

// SimilarHTTPEndpoints 在同 root_domain 下找与 simhash 汉明距离 ≤6 的同类端点
// （变体分析意图族的候选来源）。候选集为该域的全部 service 资产（有限集），
// Go 内存算距离；excludeID 用于排除源资产。
func (d *DB) SimilarHTTPEndpoints(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]Asset, error) {
	if d == nil || taskID <= 0 || rootDomain == "" || simhash == 0 {
		return nil, nil
	}
	limit = resolveQueryLimit(limit, 5, 0)
	rows, err := d.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.url, COALESCE(a.page_title,''), COALESCE(array_to_json(a.technologies)::text,'[]')
FROM assets a
WHERE a.root_domain = $2 AND a.type IN ('service', 'endpoint') AND a.simhash <> 0 AND a.id <> $3
  AND (
    EXISTS (SELECT 1 FROM context_tasks ct WHERE ct.task_id = ANY(a.task_ids))
    OR a.id IN (SELECT id FROM target)
  )
  AND bit_count((a.simhash # $4)::bit(64)) <= 6
ORDER BY bit_count((a.simhash # $4)::bit(64)) ASC, a.id ASC
LIMIT $5`,
		taskID, rootDomain, excludeID, simhash, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Asset, 0, limit)
	for rows.Next() {
		var a Asset
		var techJSON string
		if err := rows.Scan(&a.ID, &a.URL, &a.PageTitle, &techJSON); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SimilarTechEndpoints 在同一任务范围内找与本 finding 资产共享技术栈的
// endpoint/service/app（变体 2.0 的第二条候选来源，v0.9.86）。SimHash 只覆盖
// “URL 结构同模式”，技术栈交集覆盖“同组件但结构不同”的同源实现。
func (d *DB) SimilarTechEndpoints(taskID int64, techs []string, excludeID int64, limit int) ([]Asset, error) {
	if d == nil || taskID <= 0 || len(techs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 2
	}
	rows, err := d.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, COALESCE(a.url,''), COALESCE(a.page_title,''), COALESCE(array_to_json(a.technologies)::text,'[]')
FROM assets a
WHERE a.id <> $2
  AND a.type IN ('endpoint','service','app')
  AND a.technologies && $3::text[]
  AND (
    EXISTS (SELECT 1 FROM context_tasks ct WHERE ct.task_id = ANY(a.task_ids))
    OR a.id IN (SELECT id FROM target)
  )
ORDER BY (COALESCE(a.url,'') <> '') DESC, a.id DESC
LIMIT $4`, taskID, excludeID, techs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		var techJSON string
		if err := rows.Scan(&a.ID, &a.URL, &a.PageTitle, &techJSON); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		out = append(out, a)
	}
	return out, rows.Err()
}

// derefI64 安全解引用 *int64（nil=0）。
func derefI64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
