package vulnintel

import (
	"context"
	"testing"
)

func TestN10_RangeMatchVersionDisjointEvaluation(t *testing.T) {
	r1 := CPERange{StartIncluding: "1.0.0", EndExcluding: "1.2.0"}
	r2 := CPERange{StartIncluding: "2.0.0", EndExcluding: "2.3.0"}

	checkAny := func(ver string) bool {
		return rangeMatchVersion(r1, ver) || rangeMatchVersion(r2, ver)
	}

	if !checkAny("1.1.5") {
		t.Fatal("expected 1.1.5 to match first disjoint range [1.0.0, 1.2.0)")
	}
	if checkAny("1.5.0") {
		t.Fatal("expected 1.5.0 NOT to match disjoint ranges [1.0.0, 1.2.0) and [2.0.0, 2.3.0)")
	}
	if !checkAny("2.1.0") {
		t.Fatal("expected 2.1.0 to match second disjoint range [2.0.0, 2.3.0)")
	}
}

func TestN10_VersionInRange_DisjointDBRoundTrip(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	id := "CVE-9090-0010"
	t.Cleanup(func() {
		_, _ = st.db.Exec(`DELETE FROM vuln_cves WHERE cve_id=$1`, id)
		_, _ = st.db.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id=$1`, id)
	})

	err := st.UpsertCVE(ctx, CVE{
		ID:       id,
		Title:    "Disjoint range test",
		Severity: "HIGH",
		Ranges: []CPERange{
			{Criteria: "cpe:2.3:a:n10vendor:n10prod:*:*:*:*:*:*:*:*", StartIncluding: "1.0.0", EndExcluding: "1.2.0"},
			{Criteria: "cpe:2.3:a:n10vendor:n10prod:*:*:*:*:*:*:*:*", StartIncluding: "2.0.0", EndExcluding: "2.3.0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if in, comp := st.VersionInRange(ctx, id, "n10prod", "1.5.0"); !comp || in {
		t.Fatalf("expected 1.5.0 out of disjoint ranges (in=%v comp=%v)", in, comp)
	}
	if in, comp := st.VersionInRange(ctx, id, "n10prod", "2.1.0"); !comp || !in {
		t.Fatalf("expected 2.1.0 inside second disjoint range (in=%v comp=%v)", in, comp)
	}
}
