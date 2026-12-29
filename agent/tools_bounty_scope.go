package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	taskBountyGovernors     = make(map[int64]*guard.BountyScopeGovernor)
	taskPlaywrightStates    = make(map[int64]string)
	bountyGovMu             sync.RWMutex
	OnBountyPolicyCommitted func(taskID int64, policy guard.BountyScopePolicy)
)

// SetTaskPlaywrightProfile binds a Playwright storageState file path to taskID
// so web crawlers and scanners reuse authenticated dashboard sessions automatically.
func SetTaskPlaywrightProfile(taskID int64, statePath string) {
	if taskID <= 0 {
		return
	}
	bountyGovMu.Lock()
	if statePath == "" {
		delete(taskPlaywrightStates, taskID)
	} else {
		taskPlaywrightStates[taskID] = statePath
	}
	bountyGovMu.Unlock()
}

// GetTaskPlaywrightProfile returns the bound Playwright storageState path for taskID.
func GetTaskPlaywrightProfile(taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	bountyGovMu.RLock()
	p := taskPlaywrightStates[taskID]
	bountyGovMu.RUnlock()
	return p
}

// GetOrInitTaskBountyGovernor returns the exported governor scoped to taskID.
func GetOrInitTaskBountyGovernor(taskID int64) *guard.BountyScopeGovernor {
	return getOrInitTaskBountyGovernor(taskID)
}

// getOrInitTaskBountyGovernor returns the governor scoped to taskID.
// Fails closed by default against RFC1918, loopback, CGNAT, and cloud metadata IPs
// unless explicitly enabled via SetTaskBountyPolicy (AllowPrivateLab: true) or ARTEX_ALLOW_PRIVATE_LAB=1.
func getOrInitTaskBountyGovernor(taskID int64) *guard.BountyScopeGovernor {
	bountyGovMu.Lock()
	defer bountyGovMu.Unlock()

	if gov, ok := taskBountyGovernors[taskID]; ok && gov != nil {
		return gov
	}
	allowLab := strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1" ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1"
	defaultPolicy := guard.BountyScopePolicy{
		ProgramName:        "DefaultProgram",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: !allowLab,
		AllowPrivateLab:    allowLab,
		StrictDNS:          !allowLab && strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) != "0",
		MaxRequestsPerSec:  20.0,
		EnforceRateLimit:   false,
	}
	gov, _ := guard.NewBountyScopeGovernor(defaultPolicy)
	taskBountyGovernors[taskID] = gov
	return gov
}

// SetTaskBountyPolicy compiles and activates policy for taskID cleanly.
func SetTaskBountyPolicy(taskID int64, policy guard.BountyScopePolicy) (*guard.BountyScopeGovernor, error) {
	gov, err := guard.NewBountyScopeGovernor(policy)
	if err != nil {
		return nil, err
	}
	bountyGovMu.Lock()
	taskBountyGovernors[taskID] = gov
	cb := OnBountyPolicyCommitted
	bountyGovMu.Unlock()
	if cb != nil && taskID > 0 {
		cb(taskID, policy)
	}
	return gov, nil
}

// GetTaskBountySnapshot returns the active policy and recorded audit trail for taskID.
func GetTaskBountySnapshot(taskID int64) (guard.BountyScopePolicy, []guard.ScopeAuditEvent) {
	gov := getOrInitTaskBountyGovernor(taskID)
	return gov.Policy(), gov.AuditLog()
}

// CleanupTaskBountyGovernor removes in-memory RoE policy state when a task finishes or is deleted.
func CleanupTaskBountyGovernor(taskID int64) {
	if taskID <= 0 {
		return
	}
	bountyGovMu.Lock()
	delete(taskBountyGovernors, taskID)
	delete(taskPlaywrightStates, taskID)
	bountyGovMu.Unlock()
}

// getOrInitBountyGovernor returns the default unscoped (taskID=0) governor for standalone callers/tests.
func getOrInitBountyGovernor() *guard.BountyScopeGovernor {
	return getOrInitTaskBountyGovernor(0)
}

// bountySetScopePolicy sets the program-specific Rules of Engagement (RoE) boundaries.
func (t *ToolSet) bountySetScopePolicy() actool.CoreTool {
	return writeTool(
		"bounty_set_scope_policy",
		"Configure Bug Bounty Rules of Engagement (RoE) policy: in-scope wildcard domains, in-scope CIDRs, allowed ports, explicitly out-of-scope domains (payment/auth partners), out-of-scope regex patterns, RFC1918 private IP protection, and token-bucket request rate limits.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"program_name": map[string]any{
					"type":        "string",
					"description": "Bug bounty program or target engagement name (e.g. 'Shopify HackerOne', 'Uber Bugcrowd').",
				},
				"in_scope_domains": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "List of authorized in-scope domains or wildcard patterns (e.g. ['*.example.com', 'api.example.com']).",
				},
				"in_scope_cidrs": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional list of authorized IP ranges in CIDR format (e.g. ['203.0.113.0/24']).",
				},
				"in_scope_ports": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "integer"},
					"description": "Optional list of allowed TCP ports (e.g. [80, 443, 8080, 8443]). Empty allows all.",
				},
				"out_of_scope_domains": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Explicitly excluded third-party or partner domains (e.g. ['payment.example.com', 'status.example.com']).",
				},
				"out_of_scope_patterns": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Regex patterns matching excluded assets (e.g. ['.*-internal\\\\.example\\\\.com']).",
				},
				"max_requests_per_sec": map[string]any{
					"type":        "number",
					"description": "Maximum requests per second allowed by program RoE (defaults to 10.0).",
				},
				"enforce_rate_limit": map[string]any{
					"type":        "boolean",
					"description": "Whether to enforce token-bucket throttling (defaults to true).",
				},
			},
			"required": []any{"program_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProgramName        string   `json:"program_name"`
				InScopeDomains     []string `json:"in_scope_domains"`
				InScopeCIDRs       []string `json:"in_scope_cidrs"`
				InScopePorts       []int    `json:"in_scope_ports"`
				OutOfScopeDomains  []string `json:"out_of_scope_domains"`
				OutOfScopePatterns []string `json:"out_of_scope_patterns"`
				DisallowPrivateIPs *bool    `json:"disallow_private_ips"`
				MaxRequestsPerSec  float64  `json:"max_requests_per_sec"`
				EnforceRateLimit   *bool    `json:"enforce_rate_limit"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			// Preserve server/admin-authorized private lab flag, operator exclusions, port restrictions,
			// and RPS caps; tool args can tighten boundaries but must never clear or widen them.
			allowLab := strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1" ||
				strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1"
			disallowPrivate := !allowLab
			var prevPol guard.BountyScopePolicy
			hasExistingCustomPol := false
			if prevGov := getOrInitTaskBountyGovernor(t.taskID); prevGov != nil {
				prevPol = prevGov.Policy()
				allowLab = prevPol.AllowPrivateLab
				disallowPrivate = prevPol.DisallowPrivateIPs
				hasExistingCustomPol = prevPol.ProgramName != "" && prevPol.ProgramName != "DefaultProgram"
			}
			if in.DisallowPrivateIPs != nil && *in.DisallowPrivateIPs {
				disallowPrivate = true
				allowLab = false
			}
			enforceLimit := true
			if in.EnforceRateLimit != nil {
				enforceLimit = *in.EnforceRateLimit
			}
			rps := in.MaxRequestsPerSec
			if rps <= 0 {
				rps = 10.0
			}

			outDomains := append([]string(nil), in.OutOfScopeDomains...)
			outPatterns := append([]string(nil), in.OutOfScopePatterns...)
			inPorts := append([]int(nil), in.InScopePorts...)

			if hasExistingCustomPol {
				seenDom := make(map[string]bool, len(outDomains))
				for _, d := range outDomains {
					seenDom[strings.ToLower(strings.TrimSpace(d))] = true
				}
				for _, d := range prevPol.OutOfScopeDomains {
					k := strings.ToLower(strings.TrimSpace(d))
					if k != "" && !seenDom[k] {
						seenDom[k] = true
						outDomains = append(outDomains, d)
					}
				}
				seenPat := make(map[string]bool, len(outPatterns))
				for _, p := range outPatterns {
					seenPat[strings.TrimSpace(p)] = true
				}
				for _, p := range prevPol.OutOfScopePatterns {
					pt := strings.TrimSpace(p)
					if pt != "" && !seenPat[pt] {
						seenPat[pt] = true
						outPatterns = append(outPatterns, p)
					}
				}
				if len(prevPol.InScopePorts) > 0 {
					allowedPorts := make(map[int]bool, len(prevPol.InScopePorts))
					for _, port := range prevPol.InScopePorts {
						allowedPorts[port] = true
					}
					if len(inPorts) == 0 {
						inPorts = append([]int(nil), prevPol.InScopePorts...)
					} else {
						filtered := make([]int, 0, len(inPorts))
						for _, port := range inPorts {
							if allowedPorts[port] {
								filtered = append(filtered, port)
							}
						}
						inPorts = filtered
					}
				}
				if prevPol.EnforceRateLimit {
					enforceLimit = true
					if prevPol.MaxRequestsPerSec > 0 && rps > prevPol.MaxRequestsPerSec {
						rps = prevPol.MaxRequestsPerSec
					}
				}
			}

			if prof := t.programProfile; prof != nil {
				if len(prof.Excluded) > 0 {
					seenDom := make(map[string]bool, len(outDomains))
					for _, d := range outDomains {
						seenDom[strings.ToLower(strings.TrimSpace(d))] = true
					}
					for _, ex := range prof.Excluded {
						k := strings.ToLower(strings.TrimSpace(ex))
						if k != "" && !seenDom[k] {
							seenDom[k] = true
							outDomains = append(outDomains, ex)
						}
					}
				}
				if prof.RPS > 0 {
					enforceLimit = true
					if rps > prof.RPS {
						rps = prof.RPS
					}
				}
			}

			policy := guard.BountyScopePolicy{
				ProgramName:        in.ProgramName,
				InScopeDomains:     in.InScopeDomains,
				InScopeCIDRs:       in.InScopeCIDRs,
				InScopePorts:       inPorts,
				OutOfScopeDomains:  outDomains,
				OutOfScopePatterns: outPatterns,
				DisallowPrivateIPs: disallowPrivate,
				AllowPrivateLab:    allowLab,
				StrictDNS:          disallowPrivate && !allowLab && strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) != "0",
				MaxRequestsPerSec:  rps,
				EnforceRateLimit:   enforceLimit,
			}

			if _, err := SetTaskBountyPolicy(t.taskID, policy); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to configure bounty scope governor: %v", err)})
			}

			return jsonResult(map[string]any{
				"status":               "active",
				"task_id":              t.taskID,
				"program_name":         policy.ProgramName,
				"in_scope_domains":     len(policy.InScopeDomains),
				"in_scope_cidrs":       len(policy.InScopeCIDRs),
				"out_of_scope_domains": len(policy.OutOfScopeDomains),
				"disallow_private_ips": policy.DisallowPrivateIPs,
				"allow_private_lab":    policy.AllowPrivateLab,
				"max_requests_per_sec": policy.MaxRequestsPerSec,
				"enforce_rate_limit":   policy.EnforceRateLimit,
			})
		},
	)
}

// bountyValidateTarget performs pre-flight verification of a destination against active RoE.
func (t *ToolSet) bountyValidateTarget() actool.CoreTool {
	return readTool(
		"bounty_validate_target",
		"Verify whether a destination URL, hostname, or IP is authorized under active Bug Bounty RoE rules. Checks in-scope wildcards, out-of-scope exclusions, allowed ports, and RFC1918 egress restrictions.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{
					"type":        "string",
					"description": "Destination URL, hostname, or IP to validate (e.g. 'https://api.example.com/v1' or 'payment.example.com').",
				},
			},
			"required": []any{"target"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			gov := getOrInitTaskBountyGovernor(t.taskID)
			allowed, reason := gov.ValidateTarget(in.Target)

			return jsonResult(map[string]any{
				"target":  in.Target,
				"allowed": allowed,
				"reason":  reason,
			})
		},
	)
}

// bountyGetAuditLog retrieves recorded RoE compliance events.
func (t *ToolSet) bountyGetAuditLog() actool.CoreTool {
	return readTool(
		"bounty_get_audit_log",
		"Retrieve the audit trail of target evaluations to verify zero out-of-scope infractions have occurred.",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			gov := getOrInitTaskBountyGovernor(t.taskID)
			log := gov.AuditLog()
			return jsonResult(map[string]any{
				"total_evaluations": len(log),
				"events":            log,
			})
		},
	)
}
