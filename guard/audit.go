package guard

import (
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

// SecurityEvent captures one high-signal security control event across ARTEX
// (auth rate limit, setup guard, proxy SSRF block, path jail block, MCP policy, etc.).
type SecurityEvent struct {
	TS       int64  `json:"ts"`
	Category string `json:"category"` // guard|auth|proxy|workspace|playwright|mcp|skill
	Severity string `json:"severity"` // info|warn|high|critical
	Detail   string `json:"detail"`
}

const maxSecurityEvents = 1000

var (
	secAuditMu     sync.Mutex
	secAuditEvents []SecurityEvent
)

// RecordSecurityEvent appends a redacted security event to the in-memory ring and
// writes a structured [SECURITY_AUDIT] line to the standard logger.
func RecordSecurityEvent(category, severity, detail string) {
	clean := config.RedactSecrets(detail)
	ev := SecurityEvent{
		TS:       time.Now().Unix(),
		Category: category,
		Severity: severity,
		Detail:   clean,
	}
	secAuditMu.Lock()
	secAuditEvents = append(secAuditEvents, ev)
	if len(secAuditEvents) > maxSecurityEvents {
		secAuditEvents = secAuditEvents[len(secAuditEvents)-maxSecurityEvents:]
	}
	secAuditMu.Unlock()

	log.Printf("[SECURITY_AUDIT] category=%s severity=%s %s", category, severity, clean)
}

// SecurityEvents returns the newest limit security events (newest first).
func SecurityEvents(limit int) []SecurityEvent {
	secAuditMu.Lock()
	defer secAuditMu.Unlock()
	if len(secAuditEvents) == 0 {
		return []SecurityEvent{}
	}
	if limit <= 0 || limit > len(secAuditEvents) {
		limit = len(secAuditEvents)
	}
	out := make([]SecurityEvent, 0, limit)
	for i := len(secAuditEvents) - 1; i >= len(secAuditEvents)-limit; i-- {
		out = append(out, secAuditEvents[i])
	}
	return out
}
