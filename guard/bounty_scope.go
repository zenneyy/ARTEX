package guard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	// ErrBountyOutOfScope indicates an asset is strictly out of the bounty program's authorized scope.
	ErrBountyOutOfScope = errors.New("bounty scope violation: target is outside authorized program boundaries")
	// ErrBountyExcluded indicates an asset was explicitly excluded in the RoE (e.g. payment/auth partner).
	ErrBountyExcluded = errors.New("bounty scope violation: target domain or pattern is explicitly excluded")
	// ErrBountyRateLimitExceeded indicates request rate exceeds agreed RoE ceiling.
	ErrBountyRateLimitExceeded = errors.New("bounty rate limit exceeded")
	// ErrDialTimeRoEViolation indicates dial-time IP resolution violated RoE (e.g. DNS rebinding).
	ErrDialTimeRoEViolation = errors.New("dial-time RoE violation: resolved IP is out of authorized scope")
)

// RFC1918 and cloud metadata CIDRs
var privateCIDRs []*net.IPNet

func init() {
	blocks := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, b := range blocks {
		_, ipnet, err := net.ParseCIDR(b)
		if err == nil {
			privateCIDRs = append(privateCIDRs, ipnet)
		}
	}
}

// BountyScopePolicy defines program-specific Rules of Engagement.
type BountyScopePolicy struct {
	ProgramName        string   `json:"program_name"`
	InScopeDomains     []string `json:"in_scope_domains"`      // e.g. "*.example.com", "api.example.com"
	InScopeCIDRs       []string `json:"in_scope_cidrs"`        // e.g. "203.0.113.0/24"
	InScopePorts       []int    `json:"in_scope_ports"`        // empty = [80, 443, 8080, 8443] default
	OutOfScopeDomains  []string `json:"out_of_scope_domains"`  // e.g. "payment.example.com", "auth.example.com"
	OutOfScopePatterns []string `json:"out_of_scope_patterns"` // regex e.g. ".*-test\\.example\\.com"
	DisallowPrivateIPs bool     `json:"disallow_private_ips"`  // strict RFC1918/loopback/CGNAT egress guard
	AllowPrivateLab    bool     `json:"allow_private_lab,omitempty"` // explicit opt-in for authorized localhost/lab targets
	StrictDNS          bool     `json:"strict_dns,omitempty"`  // fail-closed if hostname DNS resolution fails
	MaxRequestsPerSec  float64  `json:"max_requests_per_sec"`  // rate limit ceiling
	EnforceRateLimit   bool     `json:"enforce_rate_limit"`
}

// ScopeAuditEvent logs all target evaluations for compliance reporting.
type ScopeAuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	Allowed   bool      `json:"allowed"`
	Reason    string    `json:"reason"`
	IP        string    `json:"ip,omitempty"`
}

// TokenBucket implements a thread-safe token bucket rate limiter.
type TokenBucket struct {
	mu           sync.Mutex
	rate         float64   // tokens per second
	capacity     float64   // max tokens
	tokens       float64   // current available tokens
	lastRefilled time.Time // last refill timestamp
}

func NewTokenBucket(ratePerSec float64, capacity float64) *TokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 10.0
	}
	if capacity <= 0 {
		capacity = ratePerSec * 2.0
	}
	return &TokenBucket{
		rate:         ratePerSec,
		capacity:     capacity,
		tokens:       capacity,
		lastRefilled: time.Now(),
	}
}

func (tb *TokenBucket) Wait(ctx context.Context) error {
	for {
		tb.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(tb.lastRefilled).Seconds()
		tb.tokens = tb.tokens + (elapsed * tb.rate)
		if tb.tokens > tb.capacity {
			tb.tokens = tb.capacity
		}
		tb.lastRefilled = now

		if tb.tokens >= 1.0 {
			tb.tokens -= 1.0
			tb.mu.Unlock()
			return nil
		}

		needed := 1.0 - tb.tokens
		sleepDuration := time.Duration((needed / tb.rate) * float64(time.Second))
		tb.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleepDuration):
		}
	}
}

// BountyScopeGovernor enforces RoE boundaries and dial-time checks (Trap 4).
type BountyScopeGovernor struct {
	mu                 sync.RWMutex
	policy             BountyScopePolicy
	inScopeCIDRs       []*net.IPNet
	compiledOutRegexes []*regexp.Regexp
	rateLimiter        *TokenBucket
	auditLog           []ScopeAuditEvent
}

// NewScopeEngineFromBountyPolicy converts a task BountyScopePolicy into a Guard ScopeEngine
// enforcing the exact same allowlist, exclusions, private-IP blocks, and ports across Bash/job tools.
func NewScopeEngineFromBountyPolicy(policy BountyScopePolicy) (*ScopeEngine, error) {
	blocked := append([]*net.IPNet{}, DefaultBlockedCIDRs()...)
	if policy.DisallowPrivateIPs && !policy.AllowPrivateLab {
		blocked = append(blocked, privateCIDRs...)
	}
	var allowedCIDRs []*net.IPNet
	for _, c := range policy.InScopeCIDRs {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			_, ipnet, err := net.ParseCIDR(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid in-scope CIDR %q: %w", c, err)
			}
			allowedCIDRs = append(allowedCIDRs, ipnet)
		}
	}
	var outRegexes []*regexp.Regexp
	for _, pat := range policy.OutOfScopePatterns {
		if trimmed := strings.TrimSpace(pat); trimmed != "" {
			rx, err := regexp.Compile(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid out-of-scope regex %q: %w", pat, err)
			}
			outRegexes = append(outRegexes, rx)
		}
	}
	allowUnlisted := len(policy.InScopeDomains) == 0 && len(allowedCIDRs) == 0
	strictDNS := policy.StrictDNS || strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) == "1"
	return NewScopeEngine(ScopePolicy{
		Name:               policy.ProgramName,
		AllowedDomains:     policy.InScopeDomains,
		AllowedCIDRs:       allowedCIDRs,
		AllowedPorts:       policy.InScopePorts,
		BlockedCIDRs:       blocked,
		ExplicitExclusions: policy.OutOfScopeDomains,
		OutOfScopePatterns: outRegexes,
		StrictDNS:          strictDNS,
		AllowUnlistedHosts: allowUnlisted,
	}), nil
}

// StrictDNSEnabled reports whether unresolvable hostnames should fail closed on DNS checks.
func (g *BountyScopeGovernor) StrictDNSEnabled() bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.policy.StrictDNS || strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) == "1"
}

// NewBountyScopeGovernor instantiates and compiles a bounty scope governor.
func NewBountyScopeGovernor(policy BountyScopePolicy) (*BountyScopeGovernor, error) {
	gov := &BountyScopeGovernor{}
	if err := gov.SetPolicy(policy); err != nil {
		return nil, err
	}
	return gov, nil
}

// SetPolicy updates and recompiles scope rules and rate limits.
func (g *BountyScopeGovernor) SetPolicy(policy BountyScopePolicy) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	var cidrs []*net.IPNet
	for _, c := range policy.InScopeCIDRs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			return fmt.Errorf("invalid in-scope CIDR %q: %w", c, err)
		}
		cidrs = append(cidrs, ipnet)
	}

	var regexes []*regexp.Regexp
	for _, pat := range policy.OutOfScopePatterns {
		trimmed := strings.TrimSpace(pat)
		if trimmed == "" {
			continue
		}
		rx, err := regexp.Compile(trimmed)
		if err != nil {
			return fmt.Errorf("invalid out-of-scope regex pattern %q: %w", pat, err)
		}
		regexes = append(regexes, rx)
	}

	rps := policy.MaxRequestsPerSec
	if rps <= 0 {
		rps = 10.0
	}
	g.policy = policy
	g.inScopeCIDRs = cidrs
	g.compiledOutRegexes = regexes
	g.rateLimiter = NewTokenBucket(rps, rps*2)
	return nil
}

// GetPolicy retrieves the active policy.
func (g *BountyScopeGovernor) GetPolicy() BountyScopePolicy {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.policy
}

// ValidateTarget verifies a URL or hostname against program in-scope/out-of-scope policies.
func (g *BountyScopeGovernor) ValidateTarget(target string) (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	host := strings.TrimSpace(target)
	port := 0
	hasExplicitPort := false
	if strings.Contains(host, "://") {
		parsed, err := url.Parse(host)
		if err != nil {
			g.recordAudit(target, false, "unparseable URL", "")
			return false, "unparseable URL"
		}
		host = parsed.Hostname()
		if parsed.Port() != "" {
			hasExplicitPort = true
			fmt.Sscanf(parsed.Port(), "%d", &port)
		} else {
			if parsed.Scheme == "https" {
				port = 443
			} else if parsed.Scheme == "http" {
				port = 80
			}
		}
	} else {
		if idx := strings.IndexAny(host, "/?#"); idx != -1 {
			host = host[:idx]
		}
		if strings.Contains(host, ":") {
			h, p, err := net.SplitHostPort(host)
			if err == nil {
				host = h
				if p != "" {
					hasExplicitPort = true
					fmt.Sscanf(p, "%d", &port)
				}
			}
		}
	}
	host = strings.Trim(host, "[]")
	if zIdx := strings.Index(host, "%"); zIdx > 0 && strings.Contains(host, ":") {
		host = host[:zIdx]
	}
	host = strings.TrimSuffix(host, ".")
	hostLower := strings.ToLower(host)
	if hostLower == "metadata.google.internal" || hostLower == "metadata" {
		g.recordAudit(target, false, "cloud metadata host blocked", "")
		return false, fmt.Sprintf("cloud metadata host %s is unconditionally blocked", host)
	}

	ip := NormalizeIP(host)
	normHost := hostLower
	if ip != nil {
		normHost = strings.ToLower(ip.String())
	}

	// 1. Check explicit Out-of-Scope domains (both raw and canonicalized IP string)
	for _, outDomain := range g.policy.OutOfScopeDomains {
		od := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(outDomain), "."))
		if matchDomainRule(hostLower, od) || (normHost != hostLower && matchDomainRule(normHost, od)) {
			g.recordAudit(target, false, fmt.Sprintf("explicitly out-of-scope domain match: %s", outDomain), "")
			return false, fmt.Sprintf("domain %s is explicitly excluded from scope", host)
		}
	}

	// 2. Check explicit Out-of-Scope regex patterns against full target URL and canonical host
	targetLower := strings.ToLower(target)
	for _, rx := range g.compiledOutRegexes {
		if rx.MatchString(targetLower) || rx.MatchString(hostLower) || (normHost != hostLower && rx.MatchString(normHost)) {
			g.recordAudit(target, false, fmt.Sprintf("out-of-scope pattern match: %s", rx.String()), "")
			return false, fmt.Sprintf("domain %s matches out-of-scope pattern %s", host, rx.String())
		}
	}

	// 3. Port check (enforce explicit :0 without false-matching IPv6 colons like 2001:0db8::1)
	if len(g.policy.InScopePorts) > 0 && (port > 0 || hasExplicitPort) {
		portOk := false
		for _, p := range g.policy.InScopePorts {
			if p == port {
				portOk = true
				break
			}
		}
		if !portOk {
			g.recordAudit(target, false, fmt.Sprintf("port %d not in in-scope ports", port), "")
			return false, fmt.Sprintf("port %d is not in authorized ports", port)
		}
	}

	// 4. IP check if target is an IP (handles standard, IPv4-mapped/NAT64/6to4 IPv6, hex, octal, dword, 2/3-part shorthand)
	if ip != nil {
		for _, blocked := range DefaultBlockedCIDRs() {
			if blocked.Contains(ip) {
				g.recordAudit(target, false, "destination IP in restricted metadata/link-local CIDR", ip.String())
				return false, fmt.Sprintf("restricted IP %s blocked by default safety policy", ip.String())
			}
		}
		if g.policy.DisallowPrivateIPs && !g.policy.AllowPrivateLab && isPrivateIP(ip) {
			g.recordAudit(target, false, "private/internal IP disallowed by RoE", ip.String())
			return false, fmt.Sprintf("private IP %s disallowed by RoE policy", ip.String())
		}
		if len(g.inScopeCIDRs) > 0 {
			ipInCIDR := false
			for _, cidr := range g.inScopeCIDRs {
				if cidr.Contains(ip) {
					ipInCIDR = true
					break
				}
			}
			if !ipInCIDR {
				g.recordAudit(target, false, "IP not in allowed CIDRs", ip.String())
				return false, fmt.Sprintf("IP %s is not in authorized CIDRs", ip.String())
			}
		}
		g.recordAudit(target, true, "authorized IP destination", ip.String())
		return true, "authorized"
	}

	// 5. Check in-scope domains
	domainAllowed := false
	for _, inDomain := range g.policy.InScopeDomains {
		if matchDomainRule(hostLower, strings.ToLower(inDomain)) {
			domainAllowed = true
			break
		}
	}

	if !domainAllowed && len(g.policy.InScopeDomains) > 0 {
		g.recordAudit(target, false, "domain not in in-scope domains", "")
		return false, fmt.Sprintf("domain %s is not in authorized in-scope list", host)
	}

	g.recordAudit(target, true, "authorized domain", "")
	return true, "authorized"
}

// CheckIPScope verifies whether an IP is in-scope and not violating RFC1918 (used by dial controller).
func (g *BountyScopeGovernor) CheckIPScope(ip net.IP) error {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if ip == nil {
		return errors.New("nil IP address")
	}

	// Always enforce metadata / link-local / CGNAT / multicast exclusions even if DisallowPrivateIPs is false.
	for _, blocked := range DefaultBlockedCIDRs() {
		if blocked.Contains(ip) {
			return fmt.Errorf("%w: IP %s is in restricted metadata/link-local range", ErrBountyOutOfScope, ip.String())
		}
	}

	// RFC1918 / Loopback check (skipped only on explicit authorized local-lab opt-in)
	if g.policy.DisallowPrivateIPs && !g.policy.AllowPrivateLab && isPrivateIP(ip) {
		return fmt.Errorf("%w: IP %s is a private or link-local address", ErrBountyOutOfScope, ip.String())
	}

	// If in-scope CIDRs defined, ensure IP is included
	if len(g.inScopeCIDRs) > 0 {
		inScope := false
		for _, cidr := range g.inScopeCIDRs {
			if cidr.Contains(ip) {
				inScope = true
				break
			}
		}
		if !inScope {
			return fmt.Errorf("%w: IP %s not within program CIDRs", ErrBountyOutOfScope, ip.String())
		}
	}

	return nil
}

// WaitRateLimit throttles dispatch according to policy limits.
func (g *BountyScopeGovernor) WaitRateLimit(ctx context.Context) error {
	g.mu.RLock()
	enforce := g.policy.EnforceRateLimit
	tb := g.rateLimiter
	g.mu.RUnlock()

	if !enforce || tb == nil {
		return nil
	}
	return tb.Wait(ctx)
}

// NewScopedHTTPClient returns an http.Client with socket-level dial enforcement (Trap 4).
func (g *BountyScopeGovernor) NewScopedHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := NormalizeIP(host)
			if ip != nil {
				if err := g.CheckIPScope(ip); err != nil {
					return fmt.Errorf("%w: %v", ErrDialTimeRoEViolation, err)
				}
			}
			return nil
		},
	}

	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if req != nil && req.URL != nil {
				if ok, reason := g.ValidateTarget(req.URL.String()); !ok {
					return fmt.Errorf("%w: redirect blocked (%s)", ErrBountyOutOfScope, reason)
				}
			}
			return nil
		},
	}
}

// AuditLog returns a copy of all recorded scope events.
func (g *BountyScopeGovernor) AuditLog() []ScopeAuditEvent {
	g.mu.RLock()
	defer g.mu.RUnlock()
	res := make([]ScopeAuditEvent, len(g.auditLog))
	copy(res, g.auditLog)
	return res
}

// Policy returns a copy of the active BountyScopePolicy.
func (g *BountyScopeGovernor) Policy() BountyScopePolicy {
	g.mu.RLock()
	defer g.mu.RUnlock()
	cp := g.policy
	cp.InScopeDomains = append([]string(nil), g.policy.InScopeDomains...)
	cp.InScopeCIDRs = append([]string(nil), g.policy.InScopeCIDRs...)
	cp.InScopePorts = append([]int(nil), g.policy.InScopePorts...)
	cp.OutOfScopeDomains = append([]string(nil), g.policy.OutOfScopeDomains...)
	cp.OutOfScopePatterns = append([]string(nil), g.policy.OutOfScopePatterns...)
	return cp
}

func (g *BountyScopeGovernor) recordAudit(target string, allowed bool, reason string, ip string) {
	g.auditLog = append(g.auditLog, ScopeAuditEvent{
		Timestamp: time.Now(),
		Target:    target,
		Allowed:   allowed,
		Reason:    reason,
		IP:        ip,
	})
	if len(g.auditLog) > 1000 {
		g.auditLog = g.auditLog[len(g.auditLog)-1000:]
	}
}

func isPrivateIP(ip net.IP) bool {
	for _, cidr := range privateCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
