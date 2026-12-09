package db

import "testing"

// 本地靶场实测：GET /api/commands?size=100000 一次返回 4.4 MB / 1935 条；
// LLM 记录同样没有上限。单页大小必须收口。
func TestClampListSize(t *testing.T) {
	cases := map[int]int{-5: 50, 0: 50, 1: 1, 499: 499, 500: 500, 501: 500, 100000: 500}
	for in, want := range cases {
		if got := clampListSize(in, 50); got != want {
			t.Fatalf("clampListSize(%d)=%d want %d", in, got, want)
		}
	}
}

func TestListLLMRecordsCapsPageSize(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	marker := "page-cap-test"
	if _, err := d.Exec(`
INSERT INTO llm_records(model, session_id, status)
SELECT 'cap-test', $1, 'ok' FROM generate_series(1, 600)`, marker); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records WHERE session_id=$1`, marker) })

	recs, _, err := d.ListLLMRecords("", marker, "", 0, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) > maxListPageSize {
		t.Fatalf("单页返回 %d 条，超过上限 %d", len(recs), maxListPageSize)
	}
}
