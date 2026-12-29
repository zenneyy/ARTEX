// MCP 连接失败的短期熔断。
//
// wireAgentAugment 在每个 agent run 都会把「enabled 且对该 agent 可见」的 MCP
// 连一遍。一个连不上的 MCP（比如 browser 用 `npx @playwright/mcp` 启动，而宿主
// 上没装 Node）就会在**每个 worker 启动时**刷一条错误——几十轮下来日志几乎
// 全是它，真正的问题被淹掉，而且每次都要 fork 一次进程去等它失败。
//
// 这里按 MCP 名字记住「最近失败时间」，失败后一段时间内直接跳过。成功一次
// 就清掉，下一轮照常重连（所以装好 npx 之后无需重启服务，最多等一个窗口）。
package server

import (
	"sync"
	"time"
)

const (
	defaultMCPFailureCooldown = 15 * time.Second
	maxMCPFailureCooldown     = 5 * time.Minute
	maxMCPFailureEntries      = 256
)

type mcpFailEntry struct {
	until time.Time
	fails int
}

var (
	mcpFailMu   sync.Mutex
	mcpFailures = map[string]mcpFailEntry{}
)

func pruneExpiredMCPFailuresLocked(now time.Time) {
	for k, e := range mcpFailures {
		if now.After(e.until.Add(maxMCPFailureCooldown)) {
			delete(mcpFailures, k)
		}
	}
	if len(mcpFailures) >= maxMCPFailureEntries {
		for k, e := range mcpFailures {
			if now.After(e.until) {
				delete(mcpFailures, k)
			}
		}
	}
}

// markMCPFailed records a connection failure using bounded exponential backoff
// (15s -> 30s -> 1m -> 2m -> 5m) unless an explicit cooldown duration is provided.
func markMCPFailed(name string, cooldown time.Duration) {
	if name == "" {
		return
	}
	now := time.Now()
	mcpFailMu.Lock()
	pruneExpiredMCPFailuresLocked(now)
	entry := mcpFailures[name]
	entry.fails++
	d := cooldown
	if d <= 0 {
		d = defaultMCPFailureCooldown << min(entry.fails-1, 5)
		if d > maxMCPFailureCooldown {
			d = maxMCPFailureCooldown
		}
	}
	entry.until = now.Add(d)
	mcpFailures[name] = entry
	mcpFailMu.Unlock()
}

// mcpFailedUntil reports the cooldown deadline for a previously failed MCP.
// The second return is false when there is no recorded failure (or it expired).
func mcpFailedUntil(name string) (time.Time, bool) {
	now := time.Now()
	mcpFailMu.Lock()
	defer mcpFailMu.Unlock()
	entry, ok := mcpFailures[name]
	if !ok {
		return time.Time{}, false
	}
	if now.After(entry.until) {
		if now.After(entry.until.Add(maxMCPFailureCooldown)) {
			delete(mcpFailures, name)
		}
		// Retain fail count weakly across short expiry unless cleared on success so
		// backoff escalates smoothly while allowing half-open retries now.
		return time.Time{}, false
	}
	return entry.until, true
}

// clearMCPFailure forgets a recorded failure so the next run reconnects at once.
func clearMCPFailure(name string) {
	mcpFailMu.Lock()
	delete(mcpFailures, name)
	mcpFailMu.Unlock()
}
