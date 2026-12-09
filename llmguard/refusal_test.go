package llmguard

import "testing"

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
