package traffic

import (
	"context"
	"path/filepath"
	"testing"
)

func TestRecordSyntheticExchange_AndReadEvidence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	id, err := tr.RecordSyntheticExchange(
		"POST",
		"https://api.target.com/v1/orders/42",
		"POST /v1/orders/42 HTTP/1.1\nHost: api.target.com\nCookie: sid=alice",
		[]byte(`{"qty":1}`),
		200,
		"HTTP 200\nContent-Type: application/json",
		[]byte(`{"order_id":42,"owner":"bob"}`),
		"application/json",
	)
	if err != nil || id == "" {
		t.Fatalf("RecordSyntheticExchange failed: id=%q err=%v", id, err)
	}

	var gotURL, gotMethod string
	var gotStatus int
	if err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		gotURL = e.URL
		gotMethod = e.Method
		gotStatus = e.Status
		return nil
	}); err != nil {
		t.Fatalf("ReadEvidence failed: %v", err)
	}
	if gotURL != "https://api.target.com/v1/orders/42" || gotMethod != "POST" || gotStatus != 200 {
		t.Fatalf("unexpected evidence exchange: url=%q method=%q status=%d", gotURL, gotMethod, gotStatus)
	}
}
