package eval

// 知识库检索评测。
//
// 现有 eval 包评的是“任务是否打中预期漏洞”；这里评的是“kb_search 能不能把
// 正确条目排进前 K”。两者口径不同，所以单独建类型，不污染 Scenario/ScoreTask。
// 纯 Go、只读；评测模式不写检索日志（Search 识别 NoLog）。
//
// 内置样本只依赖本仓库随包分发的 3 个 kb-pack（Web/API、Java 中间件、云/K8s），
// 查询与期望标题都写死在代码里，不访问外网、不依赖数据库里的既有 id。

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

//go:embed golden_builtin.jsonl
var builtinGoldenJSONL []byte

// GoldenQuery 是一条人工/半自动标注的检索查询。ExpectedIDs 与 ExpectedTitles
// 至少给一个：前者用于固定库基线，后者用于跨部署（id 不稳定）的内置样本。
type GoldenQuery struct {
	ID             string   `json:"id"`
	Query          string   `json:"query"`
	ExpectedIDs    []int64  `json:"expected_ids,omitempty"`
	ExpectedTitles []string `json:"expected_titles,omitempty"`
	K              int      `json:"k,omitempty"`
	Note           string   `json:"note,omitempty"`
}

func (q GoldenQuery) expectedCount() int {
	if len(q.ExpectedIDs) > 0 {
		return len(q.ExpectedIDs)
	}
	return len(q.ExpectedTitles)
}

// KBSearcher 是评测需要的最小检索接口；*db.KBStore 直接满足。
type KBSearcher interface {
	Search(db.KBSearchQuery) ([]*db.KBSearchHit, error)
}

// RetrievalMetrics 是一组查询的聚合指标。
type RetrievalMetrics struct {
	Queries      int       `json:"queries"`
	RecallAt5    float64   `json:"recall_at_5"`
	MRRAt10      float64   `json:"mrr_at_10"`
	NDCGAt10     float64   `json:"ndcg_at_10"`
	NoResultRate float64   `json:"no_result_rate"`
	P95LatencyMS float64   `json:"p95_latency_ms"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
}

func parseGoldenQueries(r io.Reader) ([]GoldenQuery, error) {
	var out []GoldenQuery
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var q GoldenQuery
		if err := json.Unmarshal([]byte(text), &q); err != nil {
			return nil, fmt.Errorf("golden line %d: %w", line, err)
		}
		if strings.TrimSpace(q.Query) == "" || q.expectedCount() == 0 {
			continue
		}
		if q.K < 0 {
			q.K = 0
		}
		out = append(out, q)
	}
	return out, sc.Err()
}

// LoadGoldenQueries 读 JSONL（每行一条）。空行与 # 注释跳过。
func LoadGoldenQueries(path string) ([]GoldenQuery, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseGoldenQueries(f)
}

// WriteGoldenQueries 写 JSONL（构建基线用）。
func WriteGoldenQueries(path string, queries []GoldenQuery) error {
	var b strings.Builder
	for _, q := range queries {
		raw, err := json.Marshal(q)
		if err != nil {
			return err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(b.String()))
}

func resolveBuildGoldenLimit(limit int) int {
	cfgMax := config.Snapshot().Config.Eval.MaxQueries
	if limit <= 0 {
		if cfgMax > 0 {
			return cfgMax
		}
		return 120
	}
	if cfgMax > 0 && limit > cfgMax {
		return cfgMax
	}
	if cfgMax <= 0 && limit > 500 {
		return 500
	}
	return limit
}

// BuildGoldenFromKB 用 approved 条目的标题生成“自检查询”。这是基线，不是
// 人工黄金集：它衡量“从标题回查自己”的下限。
func BuildGoldenFromKB(ctx context.Context, kb *db.KBStore, limit int) ([]GoldenQuery, error) {
	if kb == nil {
		return nil, fmt.Errorf("kb store 为空")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	limit = resolveBuildGoldenLimit(limit)
	var out []GoldenQuery
	page := 1
	for len(out) < limit {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		entries, total, err := kb.List(db.KBFilter{Status: db.KBStatusApproved}, page, 100)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			break
		}
		for _, e := range entries {
			title := strings.TrimSpace(e.Title)
			if title == "" {
				continue
			}
			out = append(out, GoldenQuery{
				ID:          fmt.Sprintf("kb-%d", e.ID),
				Query:       title,
				ExpectedIDs: []int64{e.ID},
				K:           10,
				Note:        "title-derived baseline",
			})
			if len(out) >= limit {
				break
			}
		}
		if page*100 >= total {
			break
		}
		page++
	}
	return out, nil
}

// EvaluateQueries 逐条检索并计算 Recall@5 / MRR@10 / nDCG@10。
// ExpectedTitles 与命中标题按小写、空白折叠比较；ExpectedIDs 优先。
func EvaluateQueries(ctx context.Context, searcher KBSearcher, queries []GoldenQuery) RetrievalMetrics {
	m := RetrievalMetrics{Queries: len(queries), StartedAt: time.Now()}
	if len(queries) == 0 {
		m.FinishedAt = time.Now()
		return m
	}
	defaultK := config.Snapshot().Config.Eval.DefaultK
	var recall, mrr, ndcg float64
	var noResult int
	latencies := make([]float64, 0, len(queries))
	for _, q := range queries {
		if ctx != nil && ctx.Err() != nil {
			noResult++
			continue
		}
		searchLimit := q.K
		recallK, mrrK, ndcgK := 5, 10, 10
		if searchLimit > 0 {
			recallK, mrrK, ndcgK = searchLimit, searchLimit, searchLimit
		} else if defaultK > 0 {
			searchLimit = defaultK
			recallK, mrrK, ndcgK = defaultK, defaultK, defaultK
		} else {
			searchLimit = 10
		}
		if searcher == nil {
			noResult++
			continue
		}
		start := time.Now()
		hits, err := searcher.Search(db.KBSearchQuery{Query: q.Query, Limit: searchLimit, NoLog: true})
		latencies = append(latencies, float64(time.Since(start).Milliseconds()))
		if err != nil || len(hits) == 0 {
			noResult++
			continue
		}
		if len(hits) > searchLimit {
			hits = hits[:searchLimit]
		}
		relevant := make([]bool, len(hits))
		idSet := map[int64]bool{}
		for _, id := range q.ExpectedIDs {
			idSet[id] = true
		}
		titleSet := map[string]bool{}
		for _, t := range q.ExpectedTitles {
			titleSet[normGoldenTitle(t)] = true
		}
		for i, h := range hits {
			if h == nil || h.KBEntry == nil {
				continue
			}
			if idSet[h.ID] || titleSet[normGoldenTitle(h.Title)] {
				relevant[i] = true
			}
		}
		expectedN := q.expectedCount()
		recall += recallAtK(relevant, expectedN, recallK)
		mrr += reciprocalRank(relevant, mrrK)
		ndcg += ndcgAtK(relevant, expectedN, ndcgK)
	}
	n := float64(len(queries))
	m.RecallAt5 = recall / n
	m.MRRAt10 = mrr / n
	m.NDCGAt10 = ndcg / n
	m.NoResultRate = float64(noResult) / n
	m.P95LatencyMS = percentile(latencies, 0.95)
	m.FinishedAt = time.Now()
	return m
}

func normGoldenTitle(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func recallAtK(relevant []bool, expectedN, k int) float64 {
	if expectedN == 0 {
		return 0
	}
	hit := 0
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			hit++
		}
	}
	if hit > expectedN {
		hit = expectedN
	}
	return float64(hit) / float64(expectedN)
}

func reciprocalRank(relevant []bool, k int) float64 {
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			return 1 / float64(i+1)
		}
	}
	return 0
}

func ndcgAtK(relevant []bool, expectedN, k int) float64 {
	dcg := 0.0
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			dcg += 1 / log2(float64(i+2))
		}
	}
	ideal := 0.0
	for i := 0; i < expectedN && i < k; i++ {
		ideal += 1 / log2(float64(i+2))
	}
	if ideal == 0 {
		return 0
	}
	return dcg / ideal
}

func log2(v float64) float64 {
	if v <= 0 {
		return 1
	}
	return math.Log2(v)
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]float64(nil), values...)
	sort.Float64s(cp)
	// 最近秩法（nearest-rank）：P95 of 5 = 最大值。用 ceil 而不是 floor，
	// 避免小样本把 P95 报成比实际更好的分位数。
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// BuiltinGoldenQueries 是随二进制分发的检索回归样本：覆盖 3 个已发布
// kb-pack 的中文长句、英文组件名与云元数据场景。期望标题必须与包内标题
// 完全一致（大小写/空白归一后比较）；包未导入时对应查询会记入无结果率。
func BuiltinGoldenQueries() []GoldenQuery {
	qs, err := LoadBuiltinGoldenQueries()
	if err != nil {
		return nil
	}
	return qs
}

// LoadBuiltinGoldenQueries 解析随包嵌入的内置检索回归样本 JSONL。
func LoadBuiltinGoldenQueries() ([]GoldenQuery, error) {
	return parseGoldenQueries(bytes.NewReader(builtinGoldenJSONL))
}
