package eval

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

type fakeKBSearcher struct {
	byQuery    map[string][]*db.KBSearchHit
	seenLimits []int
}

func (f *fakeKBSearcher) Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error) {
	f.seenLimits = append(f.seenLimits, q.Limit)
	return f.byQuery[q.Query], nil
}

func kbHit(id int64, title string) *db.KBSearchHit {
	return &db.KBSearchHit{KBEntry: &db.KBEntry{ID: id, Title: title}}
}

func TestEvaluateQueriesMetrics(t *testing.T) {
	searcher := &fakeKBSearcher{byQuery: map[string][]*db.KBSearchHit{
		"q1": {kbHit(2, "wrong"), kbHit(1, "right")},
		"q2": nil,
	}}
	queries := []GoldenQuery{
		{ID: "1", Query: "q1", ExpectedIDs: []int64{1}},
		{ID: "2", Query: "q2", ExpectedIDs: []int64{9}},
	}
	m := EvaluateQueries(context.Background(), searcher, queries)
	if m.Queries != 2 {
		t.Fatalf("queries=%d", m.Queries)
	}
	if math.Abs(m.RecallAt5-0.5) > 1e-9 {
		t.Fatalf("Recall@5=%v want 0.5", m.RecallAt5)
	}
	if math.Abs(m.MRRAt10-0.25) > 1e-9 {
		t.Fatalf("MRR@10=%v want 0.25", m.MRRAt10)
	}
	wantNDCG := (1 / math.Log2(3)) / 2
	if math.Abs(m.NDCGAt10-wantNDCG) > 1e-9 {
		t.Fatalf("nDCG@10=%v want %v", m.NDCGAt10, wantNDCG)
	}
	if math.Abs(m.NoResultRate-0.5) > 1e-9 {
		t.Fatalf("NoResultRate=%v want 0.5", m.NoResultRate)
	}
	if m.StartedAt.IsZero() || m.FinishedAt.IsZero() {
		t.Fatalf("时间戳未记录")
	}
}

func TestEvaluateQueriesByTitle(t *testing.T) {
	searcher := &fakeKBSearcher{byQuery: map[string][]*db.KBSearchHit{
		"中文 查询": {kbHit(7, "目标条目：Nacos 未授权")},
	}}
	m := EvaluateQueries(context.Background(), searcher, []GoldenQuery{
		{Query: "中文 查询", ExpectedTitles: []string{"目标条目：Nacos 未授权"}},
	})
	if m.RecallAt5 != 1 || m.MRRAt10 != 1 || m.NoResultRate != 0 {
		t.Fatalf("标题匹配指标异常: %+v", m)
	}
}

func TestBuiltinGoldenQueries(t *testing.T) {
	qs := BuiltinGoldenQueries()
	if len(qs) < 10 {
		t.Fatalf("内置样本过少: %d", len(qs))
	}
	seen := map[string]bool{}
	for _, q := range qs {
		if q.Query == "" || len(q.ExpectedTitles) == 0 {
			t.Fatalf("内置样本字段不完整: %+v", q)
		}
		if seen[q.ID] {
			t.Fatalf("内置样本 ID 重复: %s", q.ID)
		}
		seen[q.ID] = true
	}
}

func TestLoadGoldenQueries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "golden.jsonl")
	body := `# comment
{"id":"a","query":"nacos","expected_titles":["Nacos 未授权/默认 token 密钥"]}
{"id":"b","query":"jwt","expected_ids":[3],"k":5}
{"id":"skip","query":""}
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	qs, err := LoadGoldenQueries(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(qs) != 2 {
		t.Fatalf("解析条数=%d want 2", len(qs))
	}
	if qs[1].K != 5 {
		t.Fatalf("K 未保留: %+v", qs[1])
	}
	if qs[0].K != 0 {
		t.Fatalf("未指定 K 时应保留 0 以区分显式设置: %+v", qs[0])
	}
}

func TestEvaluateQueriesHonorsQueryK(t *testing.T) {
	hits := make([]*db.KBSearchHit, 15)
	for i := range hits {
		hits[i] = kbHit(int64(i+100), "other")
	}
	hits[2] = kbHit(1, "rank-3")
	hits[11] = kbHit(2, "rank-12")

	searcher := &fakeKBSearcher{byQuery: map[string][]*db.KBSearchHit{"q": hits}}

	// K=2: rank-3 must be excluded even if searcher ignores Limit.
	m2 := EvaluateQueries(context.Background(), searcher, []GoldenQuery{
		{ID: "k2", Query: "q", ExpectedIDs: []int64{1}, K: 2},
	})
	if m2.RecallAt5 != 0 || m2.MRRAt10 != 0 || m2.NDCGAt10 != 0 || m2.NoResultRate != 0 {
		t.Fatalf("K=2 did not cap evaluation: %+v", m2)
	}
	// K=15: rank-12 must be found instead of being cut off at 5/10.
	m15 := EvaluateQueries(context.Background(), searcher, []GoldenQuery{
		{ID: "k15", Query: "q", ExpectedIDs: []int64{2}, K: 15},
	})
	if math.Abs(m15.RecallAt5-1) > 1e-9 || math.Abs(m15.MRRAt10-(1.0/12.0)) > 1e-9 {
		t.Fatalf("K=15 was not honored: %+v", m15)
	}
	if len(searcher.seenLimits) != 2 || searcher.seenLimits[0] != 2 || searcher.seenLimits[1] != 15 {
		t.Fatalf("searcher limits = %v, want [2 15]", searcher.seenLimits)
	}
}

func TestResolveBuildGoldenLimitAndConfig(t *testing.T) {
	prev := config.Snapshot().Config.Eval
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Eval = prev
		})
	})
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Eval = config.EvalConfig{}
	})

	if got := resolveBuildGoldenLimit(0); got != 120 {
		t.Fatalf("default limit = %d, want 120", got)
	}
	if got := resolveBuildGoldenLimit(250); got != 250 {
		t.Fatalf("explicit limit = %d, want 250", got)
	}
	if got := resolveBuildGoldenLimit(600); got != 500 {
		t.Fatalf("limit > 500 clamped to %d, want 500 (not 120)", got)
	}

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Eval = config.EvalConfig{MaxQueries: 700}
	})
	if got := resolveBuildGoldenLimit(600); got != 600 {
		t.Fatalf("configured MaxQueries=700 should allow 600, got %d", got)
	}
	if got := resolveBuildGoldenLimit(0); got != 700 {
		t.Fatalf("limit=0 with MaxQueries=700 got %d", got)
	}
}

func TestBuiltinGoldenQueriesEmbeddedRoundTrip(t *testing.T) {
	fromEmbed, err := LoadBuiltinGoldenQueries()
	if err != nil {
		t.Fatal(err)
	}
	if len(fromEmbed) != len(BuiltinGoldenQueries()) || len(fromEmbed) != 12 {
		t.Fatalf("embedded golden count=%d builtin=%d", len(fromEmbed), len(BuiltinGoldenQueries()))
	}
	outPath := filepath.Join(t.TempDir(), "golden.jsonl")
	if err := WriteGoldenQueries(outPath, fromEmbed); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadGoldenQueries(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded) != len(fromEmbed) {
		t.Fatalf("roundtrip count=%d want %d", len(reloaded), len(fromEmbed))
	}
}

func TestEvaluateQueriesCancelledAndNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	searcher := &fakeKBSearcher{byQuery: map[string][]*db.KBSearchHit{"q": {kbHit(1, "hit")}}}
	m := EvaluateQueries(ctx, searcher, []GoldenQuery{{Query: "q", ExpectedIDs: []int64{1}}})
	if m.NoResultRate != 1 || len(searcher.seenLimits) != 0 {
		t.Fatalf("cancelled ctx called searcher or wrong rate: %+v calls=%d", m, len(searcher.seenLimits))
	}
	mNil := EvaluateQueries(context.Background(), nil, []GoldenQuery{{Query: "q", ExpectedIDs: []int64{1}}})
	if mNil.NoResultRate != 1 {
		t.Fatalf("nil searcher rate=%v want 1", mNil.NoResultRate)
	}
}

func TestPercentile(t *testing.T) {
	got := percentile([]float64{5, 1, 3, 2, 4}, 0.95)
	if got != 5 {
		t.Fatalf("P95=%v want 5", got)
	}
	if percentile(nil, 0.95) != 0 {
		t.Fatalf("空样本应返回 0")
	}
}
