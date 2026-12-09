package guard

import (
	"testing"
)

func TestRewriteDeferredPayloadAndAPKPathPolicy(t *testing.T) {
	outer := []byte(`{"tool_name":"Bash","params":{"command":"curl https://a.com"}}`)
	updatedInner := rewriteCommandField([]byte(`{"command":"curl https://a.com"}`), "command", "curl -A Safari https://a.com")
	wrapped := rewriteDeferredPayload(outer, updatedInner)
	if len(wrapped) == 0 {
		t.Fatalf("expected wrapped deferred payload")
	}
	innerName, innerPayload, ok := unwrapDeferredToolCall("ExecuteExtraTool", wrapped)
	if !ok || innerName != "Bash" || len(innerPayload) == 0 {
		t.Fatalf("failed to unwrap rewritten deferred call: ok=%v name=%s", ok, innerName)
	}

	policy := PathPolicy{AllowedReadRoots: []string{"/tmp/task1"}}
	if reason, blocked := policy.validateToolCall("mobile_apk_audit", []byte(`{"apk_path":"/etc/passwd"}`)); !blocked {
		t.Fatalf("expected out-of-root apk_path to be blocked, got reason=%q", reason)
	}
	if reason, blocked := policy.validateToolCall("smart_contract_audit", []byte(`{"project_dir":"/etc/ssl"}`)); !blocked {
		t.Fatalf("expected out-of-root project_dir to be blocked, got reason=%q", reason)
	}
}
