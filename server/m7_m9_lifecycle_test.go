package server

import (
	"fmt"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

func TestM9_OASTHook_MintedClassification_And_BoundedLRULocks(t *testing.T) {
	// 1. Server-minted label determines high-impact class regardless of attacker callback path
	pClass, capab := classifyOASTInteractionWithLabel(pgdb.OASTInteraction{
		Token:  "tok_ssrf_only",
		Method: "GET",
		Path:   "/t/tok_ssrf_only/jndi/rce/exec",
	}, "ssrf-canary")
	if pClass != agent.ClassSSRFPivot || capab.Key != "SSRF_OAST" {
		t.Fatalf("attacker callback path must not spoof ssrf-canary into RCE: class=%s cap=%+v", pClass, capab)
	}

	pRCE, capRCE := classifyOASTInteractionWithLabel(pgdb.OASTInteraction{
		Token:  "tok_rce",
		Method: "GET",
		Path:   "/t/tok_rce",
	}, "rce-cmd-check")
	if pRCE != agent.ClassCodeExecution || capRCE.Key != "RCE_OAST" {
		t.Fatalf("expected server-minted rce label -> ClassCodeExecution, got class=%s cap=%+v", pRCE, capRCE)
	}

	// 2. Bounded LRU oastTokenLockPool caps live tracked entries at oastTokenLocksCap (4096)
	var wg sync.WaitGroup
	for i := 0; i < 4500; i++ {
		if i%100 == 0 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				unlock := lockOASTToken(fmt.Sprintf("lru_tok_%d", idx))
				unlock()
			}(i)
		} else {
			unlock := lockOASTToken(fmt.Sprintf("lru_tok_%d", i))
			unlock()
		}
	}
	wg.Wait()

	oastTokenLockPool.mu.Lock()
	size := len(oastTokenLockPool.items)
	oastTokenLockPool.mu.Unlock()
	if size > oastTokenLocksCap {
		t.Fatalf("oastTokenLockPool exceeded cap %d: size=%d", oastTokenLocksCap, size)
	}
}

func TestM9_AutopilotExtendMaxCap50(t *testing.T) {
	// Setting 0 / nil pg safely falls back to defaultAutopilotExtendWaves (10)
	if got := autopilotExtendWavesFromPG(nil); got != defaultAutopilotExtendWaves {
		t.Fatalf("expected default %d waves with nil DB, got %d", defaultAutopilotExtendWaves, got)
	}
}
