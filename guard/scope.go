package guard

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
)

var (
	// ErrOutOfScope indicates an operation targets a destination outside authorized RoE.
	ErrOutOfScope = errors.New("destination is out of authorized scope")
	// ErrBlockedCIDR indicates an operation explicitly targets a blacklisted CIDR (e.g., metadata service).
	ErrBlockedCIDR = errors.New("destination is in a restricted/blacklisted CIDR")
	// ErrDNSResolutionFailed indicates a domain could not be resolved to verify scope.
	ErrDNSResolutionFailed = errors.New("DNS resolution failed or produced no valid records")
	// ErrInvalidTarget indicates an unparseable target string.
	ErrInvalidTarget = errors.New("invalid target destination format")
)

// TargetDestination represents an extracted network destination.
type TargetDestination struct {
	Original string
	Host     string
	Port     int
	IP       net.IP
	IsIP     bool
}

// ScopePolicy defines the boundaries for offensive actions.
type ScopePolicy struct {
	Name                string           `json:"name"`
	AllowedCIDRs        []*net.IPNet     `json:"allowed_cidrs"`
	AllowedDomains      []string         `json:"allowed_domains"` // e.g. "target.com", "*.target.com"
	AllowedPorts        []int            `json:"allowed_ports"`   // empty = any port permitted
	BlockedCIDRs        []*net.IPNet     `json:"blocked_cidrs"`   // default blocks: metadata 169.254.169.254, etc.
	BlockedControlPorts []int            `json:"blocked_control_ports,omitempty"`
	ExplicitExclusions  []string         `json:"explicit_exclusions,omitempty"`
	OutOfScopePatterns  []*regexp.Regexp `json:"-"`
	StrictDNS           bool             `json:"strict_dns"`           // if true, domains must resolve to an allowed CIDR
	AllowUnlistedHosts  bool             `json:"allow_unlisted_hosts"` // true for open-scope tasks (still enforces BlockedCIDRs & exclusions)
	AllowIMDS           bool             `json:"allow_imds,omitempty"`
	AllowCGNAT          bool             `json:"allow_cgnat,omitempty"`
	AllowPrivateLab     bool             `json:"allow_private_lab,omitempty"`
	FailClosedDNS       bool             `json:"fail_closed_dns,omitempty"`
	ResolveTimeout      time.Duration    `json:"resolve_timeout,omitempty"`
	DNSCacheTTL         time.Duration    `json:"dns_cache_ttl,omitempty"`
}

var (
	defaultBlockedCoreCIDRs    []*net.IPNet
	defaultBlockedIMDSCIDRs    []*net.IPNet
	defaultBlockedNoCGNAT      []*net.IPNet
	defaultBlockedWithCGNAT    []*net.IPNet
	defaultBlockedIMDSNoCGNAT  []*net.IPNet
	defaultBlockedIMDSCGNAT    []*net.IPNet
	defaultControlPorts        = []int{8787, 5432}
)

func init() {
	mustParse := func(strs []string) []*net.IPNet {
		out := make([]*net.IPNet, 0, len(strs))
		for _, c := range strs {
			if _, ipnet, err := net.ParseCIDR(c); err == nil {
				out = append(out, ipnet)
			}
		}
		return out
	}
	defaultBlockedCoreCIDRs = mustParse([]string{
		"169.254.0.0/16", // Link-Local IPv4
		"0.0.0.0/8",      // Unspecified / local network
		"fe80::/10",      // Link-Local IPv6
		"224.0.0.0/4",    // Multicast
		"ff00::/8",       // IPv6 Multicast
	})
	defaultBlockedIMDSCIDRs = mustParse([]string{
		"169.254.169.254/32", // AWS/GCP/Azure Cloud Metadata Endpoint
		"100.100.100.200/32", // Alibaba Cloud Metadata
		"fd00:ec2::254/128",  // AWS IPv6 IMDS
	})
	cgnat := mustParse([]string{"100.64.0.0/10"})

	combine := func(parts ...[]*net.IPNet) []*net.IPNet {
		var out []*net.IPNet
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	defaultBlockedWithCGNAT = combine(defaultBlockedIMDSCIDRs, defaultBlockedCoreCIDRs)
	defaultBlockedNoCGNAT = combine(defaultBlockedIMDSCIDRs, defaultBlockedCoreCIDRs, cgnat)
	defaultBlockedIMDSCGNAT = combine(defaultBlockedCoreCIDRs)
	defaultBlockedIMDSNoCGNAT = combine(defaultBlockedCoreCIDRs, cgnat)
}

func allowCGNATScopeFromEnvOrConfig() bool {
	if strings.TrimSpace(os.Getenv("ARTEX_ALLOW_CGNAT_SCOPE")) == "1" {
		return true
	}
	if snap := config.Snapshot(); snap != nil && snap.Config.Guard.AllowCGNAT {
		return true
	}
	return false
}

// DefaultBlockedCIDRs returns pre-compiled essential protective exclusions (zero CIDR parse allocations).
func DefaultBlockedCIDRs() []*net.IPNet {
	allowIMDS := false
	if snap := config.Snapshot(); snap != nil && snap.Config.Guard.AllowIMDS {
		allowIMDS = true
	}
	return DefaultBlockedCIDRsForPolicy(allowIMDS, allowCGNATScopeFromEnvOrConfig())
}

// DefaultBlockedCIDRsForPolicy returns pre-compiled CIDR exclusions parameterized by task IMDS/CGNAT policy.
func DefaultBlockedCIDRsForPolicy(allowIMDS, allowCGNAT bool) []*net.IPNet {
	switch {
	case allowIMDS && allowCGNAT:
		return defaultBlockedIMDSCGNAT
	case allowIMDS && !allowCGNAT:
		return defaultBlockedIMDSNoCGNAT
	case !allowIMDS && allowCGNAT:
		return defaultBlockedWithCGNAT
	default:
		return defaultBlockedNoCGNAT
	}
}

type dnsCacheEntry struct {
	ips       []net.IPAddr
	expiresAt time.Time
}

type dnsFlight struct {
	wg  sync.WaitGroup
	ips []net.IPAddr
	err error
}

type dnsSingleflight struct {
	mu sync.Mutex
	m  map[string]*dnsFlight
}

func (g *dnsSingleflight) Do(key string, fn func() ([]net.IPAddr, error)) ([]net.IPAddr, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*dnsFlight)
	}
	if call, ok := g.m[key]; ok {
		g.mu.Unlock()
		call.wg.Wait()
		return call.ips, call.err
	}
	call := &dnsFlight{}
	call.wg.Add(1)
	g.m[key] = call
	g.mu.Unlock()

	call.ips, call.err = fn()
	call.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	return call.ips, call.err
}

const maxDNSCacheEntries = 4096

// ScopeEngine provides high-performance, deterministic RoE evaluation.
type ScopeEngine struct {
	mu             sync.RWMutex
	policy         ScopePolicy
	resolver       *net.Resolver
	resolveTimeout time.Duration
	dnsCacheTTL    time.Duration
	dnsCache       sync.Map // hostLower -> dnsCacheEntry
	dnsCacheOps    atomic.Uint64
	dnsSF          dnsSingleflight
}

func hydrateScopePolicy(policy ScopePolicy) (ScopePolicy, time.Duration, time.Duration) {
	snap := config.Snapshot()
	if snap != nil {
		if snap.Config.Guard.AllowIMDS {
			policy.AllowIMDS = true
		}
		if snap.Config.Guard.AllowCGNAT {
			policy.AllowCGNAT = true
		}
		if snap.Config.Guard.FailClosedDNS {
			policy.FailClosedDNS = true
		}
		if snap.InternalTargets {
			policy.AllowPrivateLab = true
		}
	}
	allowCGNAT := policy.AllowCGNAT || allowCGNATScopeFromEnvOrConfig()
	if len(policy.BlockedCIDRs) == 0 {
		base := DefaultBlockedCIDRsForPolicy(policy.AllowIMDS, allowCGNAT)
		if snap != nil && len(snap.Config.Guard.CustomBlockedCIDRs) > 0 {
			policy.BlockedCIDRs = append([]*net.IPNet(nil), base...)
			for _, raw := range snap.Config.Guard.CustomBlockedCIDRs {
				if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(raw)); err == nil {
					policy.BlockedCIDRs = append(policy.BlockedCIDRs, ipnet)
				}
			}
		} else {
			policy.BlockedCIDRs = base
		}
	}
	if len(policy.BlockedControlPorts) == 0 {
		policy.BlockedControlPorts = defaultControlPorts
	}
	resTimeout := policy.ResolveTimeout
	if resTimeout <= 0 && snap != nil && snap.Config.Guard.ResolveTimeoutSec > 0 {
		resTimeout = time.Duration(snap.Config.Guard.ResolveTimeoutSec) * time.Second
	}
	if resTimeout <= 0 {
		resTimeout = 2 * time.Second
	}
	cacheTTL := policy.DNSCacheTTL
	if cacheTTL <= 0 && snap != nil && snap.Config.Guard.DNSCacheTTLSec > 0 {
		cacheTTL = time.Duration(snap.Config.Guard.DNSCacheTTLSec) * time.Second
	}
	if cacheTTL <= 0 {
		cacheTTL = 30 * time.Second
	}
	return policy, resTimeout, cacheTTL
}

// NewScopeEngine initializes an engine with given boundaries.
func NewScopeEngine(policy ScopePolicy) *ScopeEngine {
	hydrated, resTimeout, cacheTTL := hydrateScopePolicy(policy)
	return &ScopeEngine{
		policy:         hydrated,
		resolver:       net.DefaultResolver,
		resolveTimeout: resTimeout,
		dnsCacheTTL:    cacheTTL,
	}
}

// SetPolicy updates the active policy dynamically.
func (e *ScopeEngine) SetPolicy(policy ScopePolicy) {
	hydrated, resTimeout, cacheTTL := hydrateScopePolicy(policy)
	e.mu.Lock()
	e.policy = hydrated
	e.resolveTimeout = resTimeout
	e.dnsCacheTTL = cacheTTL
	e.mu.Unlock()
}

// GetPolicy returns a copy of the current policy.
func (e *ScopeEngine) GetPolicy() ScopePolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

// CheckTarget checks whether a target string (IP, hostname, or URL) is allowed.
func (e *ScopeEngine) CheckTarget(ctx context.Context, target string) error {
	dest, err := ParseTarget(target)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	return e.CheckDestination(ctx, dest)
}

// CheckDestination deterministically validates a parsed target against active boundaries.
func (e *ScopeEngine) CheckDestination(ctx context.Context, dest TargetDestination) error {
	e.mu.RLock()
	policy := e.policy
	resTimeout := e.resolveTimeout
	cacheTTL := e.dnsCacheTTL
	e.mu.RUnlock()

	// 0. Control-plane loopback port isolation (e.g. ARTEX server :8787, Postgres :5432)
	if dest.Port > 0 && isControlPortBlocked(dest.Port, policy.BlockedControlPorts) {
		if isControlLoopbackTarget(dest) {
			return fmt.Errorf("%w: loopback control-plane port %d is protected", ErrBlockedCIDR, dest.Port)
		}
	}

	// 1. Port verification (if AllowedPorts is configured and a port or explicit :0 was supplied)
	if len(policy.AllowedPorts) > 0 && (dest.Port > 0 || strings.HasSuffix(dest.Original, ":0")) {
		portAllowed := false
		for _, p := range policy.AllowedPorts {
			if p == dest.Port && dest.Port > 0 {
				portAllowed = true
				break
			}
		}
		if !portAllowed {
			return fmt.Errorf("%w: port %d not in allowed list", ErrOutOfScope, dest.Port)
		}
	}

	// 1.5 Explicit Out-of-Scope domain & regex exclusions (apply even when AllowUnlistedHosts=true)
	hostLower := strings.ToLower(dest.Host)
	for _, ex := range policy.ExplicitExclusions {
		if matchDomainRule(hostLower, strings.ToLower(strings.TrimSpace(ex))) {
			return fmt.Errorf("%w: domain %s is explicitly excluded", ErrOutOfScope, dest.Host)
		}
	}
	for _, rx := range policy.OutOfScopePatterns {
		if rx != nil && rx.MatchString(dest.Original) {
			return fmt.Errorf("%w: target %s matches excluded pattern", ErrOutOfScope, dest.Original)
		}
	}
	if !policy.AllowIMDS && (strings.EqualFold(hostLower, "metadata.google.internal") || strings.EqualFold(hostLower, "metadata")) {
		return fmt.Errorf("%w: cloud metadata host %s is blocked", ErrBlockedCIDR, dest.Host)
	}

	// 2. Direct IP verification
	if dest.IsIP {
		return e.checkIP(dest.IP, policy)
	}

	// 3. Domain match verification
	domainAllowed := policy.AllowUnlistedHosts
	for _, d := range policy.AllowedDomains {
		if d == "*" || matchDomainRule(hostLower, strings.ToLower(d)) {
			domainAllowed = true
			break
		}
	}

	// If domain is strictly not allowed and StrictDNS is false, fail fast
	if !domainAllowed && !policy.StrictDNS {
		return fmt.Errorf("%w: domain %s not allowed", ErrOutOfScope, dest.Host)
	}

	// 4. DNS Resolution & Rebinding Check (bypass cache when StrictDNS is enabled to block rebinding TOCTOU;
	// use singleflight to deduplicate concurrent lookups and periodically evict expired cache entries).
	var ips []net.IPAddr
	var err error
	now := time.Now()
	if !policy.StrictDNS {
		if cached, ok := e.dnsCache.Load(hostLower); ok {
			entry := cached.(dnsCacheEntry)
			if now.Before(entry.expiresAt) {
				ips = entry.ips
			}
		}
	}
	if ips == nil {
		ips, err = e.dnsSF.Do(hostLower, func() ([]net.IPAddr, error) {
			resolveCtx, cancel := context.WithTimeout(ctx, resTimeout)
			defer cancel()
			return e.resolver.LookupIPAddr(resolveCtx, dest.Host)
		})
		if err == nil && len(ips) > 0 && !policy.StrictDNS {
			e.storeDNSCache(hostLower, ips, now.Add(cacheTTL), now)
		}
	}
	if err != nil || len(ips) == 0 {
		if domainAllowed && !policy.StrictDNS && !policy.FailClosedDNS {
			// Domain is whitelisted (not open-ended), resolution failed (e.g. offline/internal test)
			return nil
		}
		return fmt.Errorf("%w: %s (%v)", ErrDNSResolutionFailed, dest.Host, err)
	}

	// Validate every resolved IP against blocked CIDRs, control ports, and allowed boundaries
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		if dest.Port > 0 && isControlPortBlocked(dest.Port, policy.BlockedControlPorts) && (ip.IsLoopback() || ip.IsUnspecified()) {
			return fmt.Errorf("%w: domain %s resolved to loopback control port %d (%s)", ErrBlockedCIDR, dest.Host, dest.Port, ip.String())
		}
		// Check blocked list first (e.g. DNS rebinding to metadata), unless AllowIMDS permits authorized IMDS verification.
		if !(policy.AllowIMDS && isIMDSMetadataIP(ip)) {
			for _, blocked := range policy.BlockedCIDRs {
				if blocked.Contains(ip) {
					return fmt.Errorf("%w: domain %s resolved to blocked IP %s", ErrBlockedCIDR, dest.Host, ip.String())
				}
			}
		}

		if policy.StrictDNS && len(policy.AllowedCIDRs) > 0 {
			ipAllowed := false
			for _, allowed := range policy.AllowedCIDRs {
				if allowed.Contains(ip) {
					ipAllowed = true
					break
				}
			}
			if !ipAllowed {
				return fmt.Errorf("%w: domain %s resolved to out-of-scope IP %s", ErrOutOfScope, dest.Host, ip.String())
			}
		}
	}

	if !domainAllowed && policy.StrictDNS && len(policy.AllowedCIDRs) > 0 {
		// StrictDNS passed all explicitly allowed CIDRs
		return nil
	}

	if !domainAllowed {
		return fmt.Errorf("%w: domain %s not allowed", ErrOutOfScope, dest.Host)
	}

	return nil
}

func (e *ScopeEngine) storeDNSCache(host string, ips []net.IPAddr, expiresAt, now time.Time) {
	e.dnsCache.Store(host, dnsCacheEntry{ips: ips, expiresAt: expiresAt})
	if e.dnsCacheOps.Add(1)&255 == 0 {
		count := 0
		e.dnsCache.Range(func(k, v any) bool {
			entry := v.(dnsCacheEntry)
			if !now.Before(entry.expiresAt) {
				e.dnsCache.Delete(k)
				return true
			}
			count++
			if count > maxDNSCacheEntries {
				e.dnsCache.Delete(k)
			}
			return true
		})
	}
}

func isIMDSMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return (v4[0] == 169 && v4[1] == 254 && v4[2] == 169 && v4[3] == 254) ||
			(v4[0] == 100 && v4[1] == 100 && v4[2] == 100 && v4[3] == 200)
	}
	ip16 := ip.To16()
	return ip16 != nil && ip16.Equal(net.ParseIP("fd00:ec2::254"))
}

func isControlPortBlocked(port int, blocked []int) bool {
	for _, p := range blocked {
		if p == port {
			return true
		}
	}
	return false
}

func isControlLoopbackTarget(dest TargetDestination) bool {
	if dest.IsIP && dest.IP != nil {
		return dest.IP.IsLoopback() || dest.IP.IsUnspecified()
	}
	h := strings.ToLower(strings.TrimSpace(dest.Host))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func (e *ScopeEngine) checkIP(ip net.IP, policy ScopePolicy) error {
	// First check explicit blocklist (e.g. 169.254.169.254 metadata), unless AllowIMDS authorizes IMDS verification.
	if !(policy.AllowIMDS && isIMDSMetadataIP(ip)) {
		for _, blocked := range policy.BlockedCIDRs {
			if blocked.Contains(ip) {
				return fmt.Errorf("%w: IP %s in blocked CIDR %s", ErrBlockedCIDR, ip.String(), blocked.String())
			}
		}
	}

	if policy.AllowUnlistedHosts {
		return nil
	}

	// Wildcard "*" domain allows non-blocked IPs unless Restricted to AllowedCIDRs
	hasWildcard := false
	for _, d := range policy.AllowedDomains {
		if strings.TrimSpace(d) == "*" {
			hasWildcard = true
			break
		}
	}
	if len(policy.AllowedCIDRs) == 0 && hasWildcard {
		return nil
	}

	// If no allowed CIDRs defined, but allowed domains exist, an unmapped raw IP is out of scope
	if len(policy.AllowedCIDRs) == 0 {
		return fmt.Errorf("%w: raw IP %s not in allowed list", ErrOutOfScope, ip.String())
	}

	// Check allowed list
	for _, allowed := range policy.AllowedCIDRs {
		if allowed.Contains(ip) {
			return nil
		}
	}

	return fmt.Errorf("%w: IP %s not in allowed CIDRs", ErrOutOfScope, ip.String())
}

// matchDomainRule matches a host against a rule (e.g. "*.example.com" or "example.com").
func matchDomainRule(host, rule string) bool {
	host = strings.TrimSuffix(host, ".")
	rule = strings.TrimSuffix(rule, ".")

	if rule == host {
		return true
	}

	if rule == "*" && host != "" {
		return true
	}

	if strings.HasPrefix(rule, "*.") {
		baseDomain := rule[2:]
		if host == baseDomain {
			return true
		}
		if strings.HasSuffix(host, "."+baseDomain) {
			return true
		}
	}
	return false
}

// ParseTarget parses a URL, host:port, or raw IP string into a TargetDestination.
func ParseTarget(raw string) (TargetDestination, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return TargetDestination{}, errors.New("empty target")
	}

	original := raw
	var port int
	var host string

	// Check for URL scheme
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return TargetDestination{}, fmt.Errorf("%w: %s", ErrInvalidTarget, original)
		}
		host = u.Hostname()
		pStr := u.Port()
		if pStr != "" {
			if p, err := strconv.Atoi(pStr); err == nil {
				port = p
			}
		} else {
			switch strings.ToLower(u.Scheme) {
			case "http":
				port = 80
			case "https":
				port = 443
			case "ssh":
				port = 22
			case "ftp":
				port = 21
			}
		}
	}

	// If not parsed via URL scheme
	if host == "" {
		// Strip possible trailing path/query if input was an un-schemed URI like "domain.com/path"
		if idx := strings.IndexAny(raw, "/?#"); idx != -1 {
			raw = raw[:idx]
		}

		if h, pStr, err := net.SplitHostPort(raw); err == nil {
			host = h
			if p, err := strconv.Atoi(pStr); err == nil {
				port = p
			}
		} else {
			host = raw
		}
	}

	// Normalize host (remove brackets, trailing FQDN dot, and IPv6 zone IDs)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	if zIdx := strings.Index(host, "%"); zIdx > 0 && strings.Contains(host, ":") {
		host = host[:zIdx]
	}

	// Try normalized IP decoding (handles hex, octal, decimal, shorthand, and zoned IPv6 representations)
	if ip := NormalizeIP(host); ip != nil {
		return TargetDestination{
			Original: original,
			Host:     ip.String(),
			Port:     port,
			IP:       ip,
			IsIP:     true,
		}, nil
	}

	return TargetDestination{
		Original: original,
		Host:     host,
		Port:     port,
		IP:       nil,
		IsIP:     false,
	}, nil
}

// NormalizeIP parses standard and obfuscated IP representations (hex, octal, dword, 2/3-part shorthand, zoned IPv6).
func NormalizeIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	if zIdx := strings.Index(raw, "%"); zIdx > 0 && strings.Contains(raw, ":") {
		raw = raw[:zIdx]
	}
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return nil
	}

	// Standard parse + IPv4-in-IPv6 unwrapping (mapped ::ffff:, NAT64 64:ff9b::/96, 6to4 2002::/16)
	if ip := net.ParseIP(raw); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
		if ip16 := ip.To16(); ip16 != nil {
			// NAT64 well-known prefix 64:ff9b::/96 -> last 4 bytes hold embedded IPv4.
			if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b &&
				ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
				ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0 {
				return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
			}
			// 6to4 prefix 2002::/16 -> bytes [2:6] hold embedded IPv4.
			if ip16[0] == 0x20 && ip16[1] == 0x02 {
				return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5])
			}
		}
		return ip
	}

	parseOctetVal := func(part string, maxVal uint64) (uint64, bool) {
		p := strings.TrimSpace(part)
		if p == "" {
			return 0, false
		}
		var val uint64
		var err error
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			val, err = strconv.ParseUint(p[2:], 16, 32)
		} else if strings.HasPrefix(p, "0") && len(p) > 1 {
			val, err = strconv.ParseUint(p[1:], 8, 32)
		} else {
			val, err = strconv.ParseUint(p, 10, 32)
		}
		if err != nil || val > maxVal {
			return 0, false
		}
		return val, true
	}

	// Check for single 32-bit integer / DWORD (e.g. 2130706433 or 0x7f000001)
	if !strings.Contains(raw, ".") && !strings.Contains(raw, ":") {
		var n *big.Int
		var ok bool
		if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
			n, ok = new(big.Int).SetString(raw[2:], 16)
		} else if strings.HasPrefix(raw, "0") && len(raw) > 1 {
			n, ok = new(big.Int).SetString(raw[1:], 8)
		} else {
			n, ok = new(big.Int).SetString(raw, 10)
		}

		if ok && n.Sign() >= 0 && n.Cmp(big.NewInt(0xFFFFFFFF)) <= 0 {
			val := uint32(n.Uint64())
			return net.IPv4(byte(val>>24), byte(val>>16), byte(val>>8), byte(val))
		}
	}

	// Check for 2/3/4-part dotted IPv4 (inet_aton rules: a.b, a.b.c, a.b.c.d with dec/hex/octal)
	parts := strings.Split(raw, ".")
	switch len(parts) {
	case 4:
		var bytes [4]byte
		for i, part := range parts {
			val, ok := parseOctetVal(part, 255)
			if !ok {
				return nil
			}
			bytes[i] = byte(val)
		}
		return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3])
	case 3:
		a, okA := parseOctetVal(parts[0], 255)
		b, okB := parseOctetVal(parts[1], 255)
		c, okC := parseOctetVal(parts[2], 0xFFFF)
		if okA && okB && okC {
			return net.IPv4(byte(a), byte(b), byte(c>>8), byte(c))
		}
	case 2:
		a, okA := parseOctetVal(parts[0], 255)
		b, okB := parseOctetVal(parts[1], 0xFFFFFF)
		if okA && okB {
			return net.IPv4(byte(a), byte(b>>16), byte(b>>8), byte(b))
		}
	}

	return nil
}
