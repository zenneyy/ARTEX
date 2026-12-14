package db

import (
	"context"
	"testing"
)

func TestPatchWatchStore_SnapshotsDiffsAndSBOM(t *testing.T) {
	pg := openKBTestDB(t)
	store := NewPatchWatchStore(pg)
	ctx := context.Background()

	src, err := store.CreateWatchSource(ctx, PatchWatchSource{
		TaskID:          0,
		DomainKind:      "git_repo",
		SourceType:      "git",
		Name:            "test-watch-unit",
		TargetURLOrRef:  "https://example.com/org/repo.git",
		PollIntervalSec: 120,
		Enabled:         false,
		AutoDraft:       true,
	})
	if err != nil {
		t.Fatalf("CreateWatchSource failed: %v", err)
	}
	defer func() { _ = store.DeleteWatchSource(ctx, src.ID) }()

	// 1. First snapshot v1 creates no diff
	s1, created1, diff1, err := store.RecordSnapshotIfChanged(ctx, src.ID, "v1.0.0", "sha256:aaa111", "", map[string]any{"routes": 2}, nil)
	if err != nil || !created1 || diff1 != nil || s1.VersionSeq != 1 {
		t.Fatalf("unexpected v1 snapshot result: s1=%+v created=%v diff=%+v err=%v", s1, created1, diff1, err)
	}

	// 2. Same digest is idempotent (no duplicate snapshot)
	s1b, created1b, diff1b, err := store.RecordSnapshotIfChanged(ctx, src.ID, "v1.0.0", "sha256:aaa111", "", nil, nil)
	if err != nil || created1b || diff1b != nil || s1b.ID != s1.ID {
		t.Fatalf("expected identical digest deduplication, got created=%v id=%d vs %d err=%v", created1b, s1b.ID, s1.ID, err)
	}

	// 3. New digest v2 creates snapshot #2 + patch_diff_event
	s2, created2, diff2, err := store.RecordSnapshotIfChanged(ctx, src.ID, "v1.0.1", "sha256:bbb222", "", map[string]any{"routes": 3}, nil)
	if err != nil || !created2 || diff2 == nil || s2.VersionSeq != 2 || diff2.PrevSnapshotID != s1.ID || diff2.CurrSnapshotID != s2.ID {
		t.Fatalf("expected v2 diff event creation, got s2=%+v diff2=%+v err=%v", s2, diff2, err)
	}

	// 4. Semantic findings save & tri-state target status + SBOM persistence
	err = store.SaveDiffAnalysis(ctx, diff2.ID, "drafted", "high", map[string]any{"regression_count": 1}, []PatchSemanticFinding{
		{
			FindingKind:       "new_sink_regression",
			DomainKind:        "web_plugin",
			Language:          "javascript",
			FilePath:          "routes/admin.js",
			SymbolName:        "updateProfile",
			RouteOrEntrypoint: "/api/admin/profile",
			SinkClass:         "CMDI",
			Confidence:        0.9,
			DraftB:            map[string]any{"draft_kind": "B_regression", "target_route": "/api/admin/profile"},
		},
	})
	if err != nil {
		t.Fatalf("SaveDiffAnalysis failed: %v", err)
	}
	findings, err := store.ListSemanticFindings(ctx, diff2.ID)
	if err != nil || len(findings) != 1 || findings[0].FindingKind != "new_sink_regression" {
		t.Fatalf("expected 1 semantic finding, got %+v err=%v", findings, err)
	}

	if err := store.UpsertTargetStatus(ctx, PatchTargetStatus{
		TaskID:          0,
		DiffEventID:     diff2.ID,
		TargetURL:       "https://app.example.com",
		Product:         "nginx",
		ObservedVersion: "1.24.0",
		PatchStatus:     "unknown",
		BackportCaution: true,
		RouteDecision:   "draft_a_and_b",
	}); err != nil {
		t.Fatalf("UpsertTargetStatus failed: %v", err)
	}
	if err := store.UpsertTechSBOM(ctx, AssetTechSBOM{
		TaskID:      0,
		Domain:      "app.example.com",
		Ecosystem:   "debian",
		Vendor:      "f5",
		Product:     "nginx",
		Version:     "1.24.0",
		SourceProbe: "http_headers",
		PatchStatus: "unknown",
	}); err != nil {
		t.Fatalf("UpsertTechSBOM failed: %v", err)
	}
}
