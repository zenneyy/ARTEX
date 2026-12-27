package llmrec

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestBodyModeResolution(t *testing.T) {
	rec := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return true })
	if got := rec.resolvedBodyMode(); got != "full" {
		t.Fatalf("default enabled bodyMode=%q want full", got)
	}

	rec.SetBodyMode(func() string { return "  ERRORS " })
	if got := rec.resolvedBodyMode(); got != "errors" {
		t.Fatalf("trimmed errors bodyMode=%q want errors", got)
	}

	rec.SetBodyMode(func() string { return "off" })
	if got := rec.resolvedBodyMode(); got != "off" {
		t.Fatalf("explicit off bodyMode=%q want off", got)
	}

	rec.SetBodyMode(func() string { return "unexpected" })
	if got := rec.resolvedBodyMode(); got != "full" {
		t.Fatalf("unknown bodyMode=%q want fallback full", got)
	}

	disabled := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false }).
		SetBodyMode(func() string { return "full" })
	if got := disabled.resolvedBodyMode(); got != "off" {
		t.Fatalf("disabled recorder returned %q want off", got)
	}

	// Ensure Complete with bodyMode="off" returns inner result without touching nil pg.
	rec.SetBodyMode(func() string { return "off" })
	msg, stop, usage, err := rec.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil || stop != "stop" || msg.Text() != "answer" || usage.InputTokens != 7 {
		t.Fatalf("Complete off mode unexpected: msg=%q stop=%q usage=%+v err=%v", msg.Text(), stop, usage, err)
	}
}
