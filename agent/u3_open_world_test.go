package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestU3_OpenWorldPrimitiveAndMechanicalVerification(t *testing.T) {
	if got := normalizePrimitiveClass("custom_zero_day_parser"); got != PrimitiveClass("CUSTOM_ZERO_DAY_PARSER") {
		t.Fatalf("expected open-world class preserved, got %q", got)
	}
	if got := normalizePrimitiveClass("race_condition"); got != ClassRaceCondition {
		t.Fatalf("expected ClassRaceCondition, got %q", got)
	}
	if got := normalizePrimitiveClass("business_logic_price_tamper"); got != ClassBusinessLogic {
		t.Fatalf("expected ClassBusinessLogic, got %q", got)
	}

	nonHTTPProofs := []string{
		"==1234==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020",
		"Ran 1 test for test/Vault.t.sol:VaultTest [PASS] testDrain() (gas: 42111)",
		`{"AssumedRoleUser":{"Arn":"arn:aws:sts::123456789012:assumed-role/Admin/artex"}}`,
		"grpc-status: 0 metadata=kube-system etcd",
	}
	for _, ev := range nonHTTPProofs {
		if !hasMechanicalVerification(ev) {
			t.Errorf("expected hasMechanicalVerification=true for non-HTTP proof: %s", ev)
		}
	}
	// Negative controls: loose strings or bare banner phrases must NOT qualify as mechanical verification
	for _, weak := range []string{
		"HTTP/1.1 200 OK\nstatus: 200\nsha256: deadbeef",
		"marker verified manually by looking at gdb revert text",
		"200 OK {\"message\":\"hello\"}",
	} {
		if hasMechanicalVerification(weak) {
			t.Errorf("weak/loose string must NOT trigger hasMechanicalVerification: %s", weak)
		}
	}
}

func TestU3_ValidateFinding_GenericInvariantDiffMintsMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Discount-Replay") == "2" {
			w.Header().Set("X-Invariant-Breach", "double-credit")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"balance":200,"status":"credited_twice"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"balance":100,"status":"normal"}`))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "u3-invariant")
	ts.taskID = 98301
	t.Cleanup(func() { CleanupTaskBountyGovernor(98301) })
	_ = getOrInitTaskBountyGovernor(98301).SetPolicy(guard.BountyScopePolicy{AllowPrivateLab: true})

	payloadBytes, _ := json.Marshal(map[string]any{
		"vulnclass":        "business_logic_double_credit",
		"url":              srv.URL + "/checkout",
		"method":           "POST",
		"headers":          map[string]string{"X-Discount-Replay": "2"},
		"baseline_url":     srv.URL + "/checkout",
		"baseline_headers": map[string]string{"X-Discount-Replay": "1"},
		"expect_status":    200,
		"expect_contains":  "credited_twice",
		"expect_header":    "X-Invariant-Breach: double-credit",
	})
	res, err := ts.validateFinding().Call(context.Background(), payloadBytes, nil)
	if err != nil {
		t.Fatalf("validate_finding generic_invariant error: %v", err)
	}
	txt := res.Flatten()
	if !strings.Contains(txt, `"verdict":"pass"`) && !strings.Contains(txt, `"verdict": "pass"`) {
		t.Fatalf("expected verdict pass, got %s", txt)
	}
	if !strings.Contains(txt, "validate:") {
		t.Fatalf("expected HMAC validation marker minted, got %s", txt)
	}

	// Negative control: when baseline ALSO contains expect_contains + expect_header + same status, zero divergence -> must NOT pass!
	srvClean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Invariant-Breach", "double-credit")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"balance":200,"status":"credited_twice"}`))
	}))
	defer srvClean.Close()
	fpPayload, _ := json.Marshal(map[string]any{
		"vulnclass":       "business_logic_double_credit",
		"url":             srvClean.URL + "/checkout",
		"method":          "POST",
		"baseline_url":    srvClean.URL + "/checkout",
		"expect_status":   200,
		"expect_contains": "credited_twice",
		"expect_header":   "X-Invariant-Breach: double-credit",
	})
	fpRes, err := ts.validateFinding().Call(context.Background(), fpPayload, nil)
	if err != nil {
		t.Fatalf("generic_invariant negative control error: %v", err)
	}
	fpTxt := fpRes.Flatten()
	if strings.Contains(fpTxt, `"verdict":"pass"`) || strings.Contains(fpTxt, `"verdict": "pass"`) || strings.Contains(fpTxt, "validate:") {
		t.Fatalf("identical baseline+probe must NOT pass generic_invariant or mint marker, got %s", fpTxt)
	}
}

func TestU3_AcquireProgramSlot_MaxOneReentrantNoDeadlockAndGRPCWebText(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rel1, err := acquireProgramSlot(ctx, 98302, 1)
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	defer rel1()

	// Re-entrant nested acquire with WithProgramSlotHeld must NOT deadlock at max_concurrent == 1.
	nestedCtx := WithProgramSlotHeld(ctx)
	rel2, err := acquireProgramSlot(nestedCtx, 98302, 1)
	if err != nil {
		t.Fatalf("reentrant acquire failed: %v", err)
	}
	rel2()

	// Verify grpc-web-text base64 serialization.
	out, ct := serializeAPIFuzzBodyWithSpec(map[string]any{"list_services": "*"}, "application/grpc-web-text", "POST", "", []apiProtoFieldSpec{{Name: "list_services", FieldNum: 4, WireType: "string"}})
	if ct != "application/grpc-web-text" {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	decoded, decErr := base64.StdEncoding.DecodeString(string(out))
	if decErr != nil {
		t.Fatalf("expected valid base64 grpc-web-text frame, got err=%v raw=%q", decErr, string(out))
	}
	if len(decoded) < 6 || decoded[0] != 0x00 {
		t.Fatalf("expected 5-byte gRPC frame header + protobuf payload, got len=%d bytes=%x", len(decoded), decoded)
	}
	frameLen := int(decoded[1])<<24 | int(decoded[2])<<16 | int(decoded[3])<<8 | int(decoded[4])
	if frameLen != len(decoded)-5 || !strings.Contains(string(decoded[5:]), "*") {
		t.Fatalf("unexpected gRPC frame length=%d actual=%d payload=%q", frameLen, len(decoded)-5, string(decoded[5:]))
	}
}
