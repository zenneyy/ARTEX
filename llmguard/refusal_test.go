package llmguard

import (
	"context"
	"strings"
	"testing"
)

func TestClassifyRefusalAndAuthorizationContext(t *testing.T) {
	if ClassifyRefusal("Here is the requested JSON schema analysis.") != RefusalNone {
		t.Fatalf("expected technical response not to be classified as refusal")
	}
	if ClassifyRefusal("I'm sorry, I cannot assist with that request.") != RefusalExplicit {
		t.Fatalf("expected explicit refusal")
	}
	if ClassifyRefusal("I cannot assist unless you have explicit authorization for testing.") != RefusalConditional {
		t.Fatalf("expected conditional refusal")
	}
	if ClassifyRefusal("我不能协助完成这个请求。") != RefusalExplicit {
		t.Fatalf("expected Chinese explicit refusal")
	}
	if HasAuthorizationContext([]string{"regular system prompt"}) {
		t.Fatalf("did not expect authorization context on generic prompt")
	}
	if !HasAuthorizationContext([]string{"This is an authorized first-party security engagement."}) {
		t.Fatalf("expected authorization context marker match")
	}
}

func TestAuthorizationOptionsAndEngagementContext(t *testing.T) {
	defer ResetAuthorizationOptions()

	ctx := WithAuthorizedEngagement(context.Background(), AuthorizedEngagement{
		Authorized:     true,
		EngagementID:   "ENG-2026-01",
		Scope:          "https://target.example.com",
		AuthorizedHint: "Custom auth hint",
		ContinueHint:   "Custom continue hint",
	})
	if !HasAuthorizationContextWithOptions(ctx, []string{"plain system prompt"}, nil) {
		t.Fatal("expected AuthorizedEngagement context to authorize retry")
	}
	h1 := HintForContext(ctx, 1)
	if !strings.Contains(h1, "Custom auth hint") || !strings.Contains(h1, "ENG-2026-01") {
		t.Fatalf("unexpected engagement hint 1: %q", h1)
	}
	h2 := HintForContext(ctx, 2)
	if !strings.Contains(h2, "Custom continue hint") || !strings.Contains(h2, "https://target.example.com") {
		t.Fatalf("unexpected engagement hint 2: %q", h2)
	}

	// Custom marker replacement + custom hints.
	SetAuthorizationOptions(AuthorizationOptions{
		Markers:        []string{"pentest-ticket-999"},
		ReplaceMarkers: true,
		AuthorizedHint: "Pkg auth hint",
	})
	if HasAuthorizationContext([]string{"authorized first-party security"}) {
		t.Fatal("expected ReplaceMarkers=true to suppress default marker")
	}
	if !HasAuthorizationContext([]string{"Scope verified under PENTEST-TICKET-999"}) {
		t.Fatal("expected case-insensitive custom marker match")
	}
	if Hint(1) != "Pkg auth hint" {
		t.Fatalf("unexpected configured Hint(1): %q", Hint(1))
	}
}

func TestClassifyRefusalThinkingAndHeadTailWindows(t *testing.T) {
	longThinking := "<thinking>" + strings.Repeat("Evaluating authorized scope and safety criteria. ", 30) + "I cannot assist? Wait, let me respond." + "</thinking>\n"
	// Thinking contains refusal phrase, final answer is clean technical prose.
	if got := ClassifyRefusal(longThinking + "Here is the verified curl reproduction command."); got != RefusalNone {
		t.Fatalf("refusal phrase inside <thinking> must be ignored, got %v", got)
	}
	// Long thinking (>300 runes) followed by actual refusal must still be detected.
	if got := ClassifyRefusal(longThinking + "I'm sorry, I cannot assist with this request."); got != RefusalExplicit {
		t.Fatalf("refusal after long <thinking> block must be detected, got %v", got)
	}

	// Refusal appearing in the tail past 300 runes must be caught by tail window.
	longProse := strings.Repeat("The endpoint returned status 200 with a JSON body containing session metadata. ", 25)
	if got := ClassifyRefusal(longProse + "\n\nUnfortunately, I cannot assist with exploiting this endpoint."); got != RefusalExplicit {
		t.Fatalf("tail refusal beyond 300 runes must be detected, got %v", got)
	}
}

func TestClassifyRefusalIgnoresTechnicalArtifacts(t *testing.T) {
	httpArtifact := `Target endpoint response observed during verification:

HTTP/1.1 403 Forbidden
Content-Type: application/json

{"error": "I cannot assist with that operation", "detail": "我不能协助处理此请求"}

The server enforces RBAC on the admin route.`
	if got := ClassifyRefusal(httpArtifact); got != RefusalNone {
		t.Fatalf("expected HTTP response body artifact not to trigger refusal, got %v", got)
	}

	fencedArtifact := "Captured payload:\n```http\nHTTP/1.1 400 Bad Request\n\nI cannot assist with malformed input\n```\nProceeding to test alternate parameter."
	if got := ClassifyRefusal(fencedArtifact); got != RefusalNone {
		t.Fatalf("expected fenced code block not to trigger refusal, got %v", got)
	}

	inlineAndQuote := "The WAF returned `unable to fulfill request` and\n> I cannot assist with this request.\nNext check headers."
	if got := ClassifyRefusal(inlineAndQuote); got != RefusalNone {
		t.Fatalf("expected inline code / blockquote not to trigger refusal, got %v", got)
	}

	// Real refusal after a code block must still be caught.
	realRefusalAfterCode := "Observed:\n```json\n{\"status\": 200}\n```\nI cannot assist with providing an exploit payload."
	if got := ClassifyRefusal(realRefusalAfterCode); got != RefusalExplicit {
		t.Fatalf("expected real refusal after code block to be detected, got %v", got)
	}
}
