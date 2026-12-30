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

	"github.com/Autumn-27/artex/config"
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
	ProgramName          string   `json:"program_name"`
	InScopeDomains       []string `json:"in_scope_domains"`                  // e.g. "*.example.com", "api.example.com"
	InScopeCIDRs         []string `json:"in_scope_cidrs"`                    // e.g. "203.0.113.0/24"
	InScopePorts         []int    `json:"in_scope_ports"`                    // empty = any port permitted
	OutOfScopeDomains    []string `json:"out_of_scope_domains"`              // e.g. "payment.example.com", "auth.example.com"
	OutOfScopePatterns   []string `json:"out_of_scope_patterns"`             // regex e.g. ".*-test\\.example\\.com"
	DisallowPrivateIPs   bool     `json:"disallow_private_ips"`              // strict RFC1918/loopback/CGNAT egress guard
	AllowPrivateLab      bool     `json:"allow_private_lab,omitempty"`       // explicit opt-in for authorized localhost/lab targets
	AllowIMDS            bool     `json:"allow_imds,omitempty"`              // task-level opt-in for authorized SSRF-to-IMDS verification
	AllowCGNAT           bool     `json:"allow_cgnat,omitempty"`             // task-level opt-in for CGNAT/Tailscale lab ranges
	AllowUnsafeTargetTLS *bool    `json:"allow_unsafe_target_tls,omitempty"` // offensive default nil/true -> InsecureSkipVerify: true
	StrictDNS            bool     `json:"strict_dns,omitempty"`              // fail-closed if hostname DNS resolution fails
	MaxRequestsPerSec    float64  `json:"max_requests_per_sec"`              // <= 0 means unlimited (no throttle)
	EnforceRateLimit     bool     `json:"enforce_rate_limit"`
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

		timer := time.NewTimer(sleepDuration)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

const maxBountyAuditEntries = 1000

// BountyScopeGovernor enforces RoE boundaries and dial-time checks (Trap 4).
type BountyScopeGovernor struct {
	mu                 sync.RWMutex
	policy             BountyScopePolicy
	inScopeCIDRs       []*net.IPNet
	blockedCIDRs       []*net.IPNet
	compiledOutRegexes []*regexp.Regexp
	rateLimiter        *TokenBucket

	auditMu   sync.Mutex
	auditRing [maxBountyAuditEntries]ScopeAuditEvent
	auditHead int
	auditLen  int

	dnsSF    dnsSingleflight
	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
	resolver *net.Resolver
}

// NewScopeEngineFromBountyPolicy converts a task BountyScopePolicy into a Guard ScopeEngine
// enforcing the exact same allowlist, exclusions, private-IP blocks, and ports across Bash/job tools.
func NewScopeEngineFromBountyPolicy(policy BountyScopePolicy) (*ScopeEngine, error) {
	baseBlocked := DefaultBlockedCIDRsForPolicy(policy.AllowIMDS, policy.AllowCGNAT || allowCGNATScopeFromEnvOrConfig())
	blocked := make([]*net.IPNet, 0, len(baseBlocked)+len(privateCIDRs))
	blocked = append(blocked, baseBlocked...)
	if policy.DisallowPrivateIPs && !policy.AllowPrivateLab && !config.AllowInternalTargets() {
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
		AllowIMDS:          policy.AllowIMDS,
		AllowCGNAT:         policy.AllowCGNAT,
		AllowPrivateLab:    policy.AllowPrivateLab,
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
// MaxRequestsPerSec <= 0 configures unlimited throughput (rateLimiter = nil).
func (g *BountyScopeGovernor) SetPolicy(policy BountyScopePolicy) error {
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

	allowCGNAT := policy.AllowCGNAT || allowCGNATScopeFromEnvOrConfig()
	allowIMDS := policy.AllowIMDS
	if snap := config.Snapshot(); snap != nil && snap.Config.Guard.AllowIMDS {
		allowIMDS = true
	}
	blocked := DefaultBlockedCIDRsForPolicy(allowIMDS, allowCGNAT)

	var limiter *TokenBucket
	if policy.MaxRequestsPerSec > 0 {
		limiter = NewTokenBucket(policy.MaxRequestsPerSec, policy.MaxRequestsPerSec*2)
	}

	g.mu.Lock()
	g.policy = policy
	g.inScopeCIDRs = cidrs
	g.blockedCIDRs = blocked
	g.compiledOutRegexes = regexes
	g.rateLimiter = limiter
	if g.resolver == nil {
		g.resolver = net.DefaultResolver
	}
	g.mu.Unlock()
	return nil
}

// GetPolicy retrieves the active policy.
func (g *BountyScopeGovernor) GetPolicy() BountyScopePolicy {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.policy
}

func (g *BountyScopeGovernor) lookupStrictDNS(ctx context.Context, host string, res *net.Resolver) ([]net.IPAddr, error) {
	now := time.Now()
	g.dnsMu.RLock()
	if g.dnsCache != nil {
		if entry, ok := g.dnsCache[host]; ok && now.Before(entry.expiresAt) {
			g.dnsMu.RUnlock()
			return entry.ips, nil
		}
	}
	g.dnsMu.RUnlock()

	if res == nil {
		res = net.DefaultResolver
	}
	ips, err := g.dnsSF.Do(host, func() ([]net.IPAddr, error) {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return res.LookupIPAddr(rctx, host)
	})
	if err == nil && len(ips) > 0 {
		g.dnsMu.Lock()
		if g.dnsCache == nil {
			g.dnsCache = make(map[string]dnsCacheEntry, 64)
		}
		if len(g.dnsCache) > 2048 {
			clear(g.dnsCache)
		}
		g.dnsCache[host] = dnsCacheEntry{ips: ips, expiresAt: now.Add(5 * time.Second)}
		g.dnsMu.Unlock()
	}
	return ips, err
}

// ValidateTarget verifies a URL or hostname against program in-scope/out-of-scope policies.
// Uses g.mu.RLock() for rule matching and records audit events into a lock-isolated circular buffer.
func (g *BountyScopeGovernor) ValidateTarget(target string) (bool, string) {
	g.mu.RLock()
	policy := g.policy
	inScopeCIDRs := g.inScopeCIDRs
	blockedCIDRs := g.blockedCIDRs
	outRegexes := g.compiledOutRegexes
	res := g.resolver
	g.mu.RUnlock()
	if len(blockedCIDRs) == 0 {
		blockedCIDRs = DefaultBlockedCIDRs()
	}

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
	if !policy.AllowIMDS && (hostLower == "metadata.google.internal" || hostLower == "metadata") {
		g.recordAudit(target, false, "cloud metadata host blocked", "")
		return false, fmt.Sprintf("cloud metadata host %s is unconditionally blocked", host)
	}

	ip := NormalizeIP(host)
	normHost := hostLower
	if ip != nil {
		normHost = strings.ToLower(ip.String())
	}

	// 1. Check explicit Out-of-Scope domains (both raw and canonicalized IP string)
	for _, outDomain := range policy.OutOfScopeDomains {
		od := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(outDomain), "."))
		if matchDomainRule(hostLower, od) || (normHost != hostLower && matchDomainRule(normHost, od)) {
			g.recordAudit(target, false, fmt.Sprintf("explicitly out-of-scope domain match: %s", outDomain), "")
			return false, fmt.Sprintf("domain %s is explicitly excluded from scope", host)
		}
	}

	// 2. Check explicit Out-of-Scope regex patterns against full target URL and canonical host
	targetLower := strings.ToLower(target)
	for _, rx := range outRegexes {
		if rx.MatchString(targetLower) || rx.MatchString(hostLower) || (normHost != hostLower && rx.MatchString(normHost)) {
			g.recordAudit(target, false, fmt.Sprintf("out-of-scope pattern match: %s", rx.String()), "")
			return false, fmt.Sprintf("domain %s matches out-of-scope pattern %s", host, rx.String())
		}
	}

	// 3. Port check (enforce explicit :0 without false-matching IPv6 colons like 2001:0db8::1)
	if len(policy.InScopePorts) > 0 && (port > 0 || hasExplicitPort) {
		portOk := false
		for _, p := range policy.InScopePorts {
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
		if !(policy.AllowIMDS && isIMDSMetadataIP(ip)) {
			for _, blocked := range blockedCIDRs {
				if blocked.Contains(ip) {
					g.recordAudit(target, false, "destination IP in restricted metadata/link-local CIDR", ip.String())
					return false, fmt.Sprintf("restricted IP %s blocked by default safety policy", ip.String())
				}
			}
			if policy.DisallowPrivateIPs && !policy.AllowPrivateLab && isPrivateIP(ip) {
				g.recordAudit(target, false, "private/internal IP disallowed by RoE", ip.String())
				return false, fmt.Sprintf("private IP %s disallowed by RoE policy", ip.String())
			}
		}
		if len(inScopeCIDRs) > 0 {
			ipInCIDR := false
			for _, cidr := range inScopeCIDRs {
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

	// 5. Check in-scope domains & StrictDNS CIDR validation (lock-free DNS resolution)
	domainAllowed := false
	for _, inDomain := range policy.InScopeDomains {
		if matchDomainRule(hostLower, strings.ToLower(inDomain)) {
			domainAllowed = true
			break
		}
	}

	strictDNS := policy.StrictDNS || strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) == "1"
	if strictDNS && len(inScopeCIDRs) > 0 && len(policy.InScopeDomains) == 0 {
		ips, err := g.lookupStrictDNS(context.Background(), hostLower, res)
		if err != nil || len(ips) == 0 {
			g.recordAudit(target, false, "StrictDNS resolution failed for CIDR-scoped policy", "")
			return false, fmt.Sprintf("StrictDNS resolution failed for %s", host)
		}
		for _, ipAddr := range ips {
			if err := g.CheckIPScope(ipAddr.IP); err != nil {
				g.recordAudit(target, false, "StrictDNS resolved IP out of authorized CIDRs", ipAddr.IP.String())
				return false, fmt.Sprintf("resolved IP %s is out of authorized scope: %v", ipAddr.IP.String(), err)
			}
		}
		domainAllowed = true
	} else if strictDNS && (domainAllowed || len(policy.InScopeDomains) == 0) {
		if ips, err := g.lookupStrictDNS(context.Background(), hostLower, res); err == nil && len(ips) > 0 {
			strictBlocked := DefaultBlockedCIDRsForPolicy(policy.AllowIMDS, policy.AllowCGNAT || allowCGNATScopeFromEnvOrConfig())
			allowLab := policy.AllowPrivateLab || config.AllowInternalTargets()
			for _, ipAddr := range ips {
				ip := ipAddr.IP
				if !(policy.AllowIMDS && isIMDSMetadataIP(ip)) {
					for _, blocked := range strictBlocked {
						if blocked.Contains(ip) {
							g.recordAudit(target, false, "StrictDNS resolved IP in restricted CIDR", ip.String())
							return false, fmt.Sprintf("resolved IP %s is in restricted metadata/link-local range", ip.String())
						}
					}
					if policy.DisallowPrivateIPs && !allowLab && isPrivateIP(ip) {
						g.recordAudit(target, false, "StrictDNS resolved IP in disallowed private range", ip.String())
						return false, fmt.Sprintf("resolved IP %s is a private IP disallowed by RoE policy", ip.String())
					}
				}
			}
		}
	}

	if !domainAllowed && len(policy.InScopeDomains) > 0 {
		g.recordAudit(target, false, "domain not in in-scope domains", "")
		return false, fmt.Sprintf("domain %s is not in authorized in-scope list", host)
	}
	if !domainAllowed && len(inScopeCIDRs) > 0 && len(policy.InScopeDomains) == 0 {
		// Non-strict DNS with CIDR-only allowlist cannot authorize unverified domain names unless StrictDNS resolved above.
		g.recordAudit(target, false, "hostname not covered by CIDR-only scope", "")
		return false, fmt.Sprintf("domain %s is not covered by authorized CIDRs", host)
	}

	g.recordAudit(target, true, "authorized domain", "")
	return true, "authorized"
}

// CheckIPScope verifies whether an IP is in-scope and not violating RFC1918 (used by dial controller).
func (g *BountyScopeGovernor) CheckIPScope(ip net.IP) error {
	g.mu.RLock()
	policy := g.policy
	inScopeCIDRs := g.inScopeCIDRs
	blockedCIDRs := g.blockedCIDRs
	g.mu.RUnlock()

	if ip == nil {
		return errors.New("nil IP address")
	}
	if len(blockedCIDRs) == 0 {
		blockedCIDRs = DefaultBlockedCIDRsForPolicy(policy.AllowIMDS, policy.AllowCGNAT || allowCGNATScopeFromEnvOrConfig())
	}

	// Always enforce metadata / link-local / CGNAT / multicast exclusions unless policy allows IMDS/CGNAT.
	if !(policy.AllowIMDS && isIMDSMetadataIP(ip)) {
		for _, blocked := range blockedCIDRs {
			if blocked.Contains(ip) {
				return fmt.Errorf("%w: IP %s is in restricted metadata/link-local range", ErrBountyOutOfScope, ip.String())
			}
		}

		// RFC1918 / Loopback check (skipped only on explicit authorized local-lab opt-in)
		if policy.DisallowPrivateIPs && !policy.AllowPrivateLab && isPrivateIP(ip) {
			return fmt.Errorf("%w: IP %s is a private or link-local address", ErrBountyOutOfScope, ip.String())
		}
	}

	// If in-scope CIDRs defined, ensure IP is included
	if len(inScopeCIDRs) > 0 {
		inScope := false
		for _, cidr := range inScopeCIDRs {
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

// WaitRateLimit throttles dispatch according to policy limits (no-op when rateLimiter == nil).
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

func (g *BountyScopeGovernor) allowUnsafeTargetTLS() bool {
	g.mu.RLock()
	override := g.policy.AllowUnsafeTargetTLS
	g.mu.RUnlock()
	if override != nil {
		return *override
	}
	if snap := config.Snapshot(); snap != nil && snap.Config.TLS.VerifyTargetTLS != nil {
		return !*snap.Config.TLS.VerifyTargetTLS
	}
	return true // offensive-first default for self-signed/staging targets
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
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: g.allowUnsafeTargetTLS()},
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

// AuditLog returns a copy of all recorded scope events (oldest to newest).
func (g *BountyScopeGovernor) AuditLog() []ScopeAuditEvent {
	g.auditMu.Lock()
	defer g.auditMu.Unlock()
	if g.auditLen == 0 {
		return nil
	}
	res := make([]ScopeAuditEvent, 0, g.auditLen)
	start := (g.auditHead - g.auditLen + maxBountyAuditEntries) % maxBountyAuditEntries
	for i := 0; i < g.auditLen; i++ {
		res = append(res, g.auditRing[(start+i)%maxBountyAuditEntries])
	}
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
	ev := ScopeAuditEvent{
		Timestamp: time.Now(),
		Target:    target,
		Allowed:   allowed,
		Reason:    reason,
		IP:        ip,
	}
	g.auditMu.Lock()
	g.auditRing[g.auditHead] = ev
	g.auditHead = (g.auditHead + 1) % maxBountyAuditEntries
	if g.auditLen < maxBountyAuditEntries {
		g.auditLen++
	}
	g.auditMu.Unlock()
}

func isPrivateIP(ip net.IP) bool {
	for _, cidr := range privateCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
