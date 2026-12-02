package guard

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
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
	Name               string           `json:"name"`
	AllowedCIDRs       []*net.IPNet     `json:"allowed_cidrs"`
	AllowedDomains     []string         `json:"allowed_domains"` // e.g. "target.com", "*.target.com"
	AllowedPorts       []int            `json:"allowed_ports"`   // empty = any port permitted
	BlockedCIDRs       []*net.IPNet     `json:"blocked_cidrs"`   // default blocks: metadata 169.254.169.254, etc.
	ExplicitExclusions []string         `json:"explicit_exclusions,omitempty"`
	OutOfScopePatterns []*regexp.Regexp `json:"-"`
	StrictDNS          bool             `json:"strict_dns"`           // if true, domains must resolve to an allowed CIDR
	AllowUnlistedHosts bool             `json:"allow_unlisted_hosts"` // true for open-scope tasks (still enforces BlockedCIDRs & exclusions)
}

// DefaultBlockedCIDRs returns essential protective exclusions.
func DefaultBlockedCIDRs() []*net.IPNet {
	cidrs := []string{
		"169.254.169.254/32", // AWS/GCP/Azure Cloud Metadata Endpoint
		"169.254.0.0/16",     // Link-Local IPv4
		"fe80::/10",          // Link-Local IPv6
		"224.0.0.0/4",        // Multicast
		"ff00::/8",           // IPv6 Multicast
	}
	var out []*net.IPNet
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(c)
		if err == nil {
			out = append(out, ipnet)
		}
	}
	return out
}

// ScopeEngine provides high-performance, deterministic RoE evaluation.
type ScopeEngine struct {
	mu          sync.RWMutex
	policy      ScopePolicy
	resolver    *net.Resolver
	resolveTimeout time.Duration
}

// NewScopeEngine initializes an engine with given boundaries.
func NewScopeEngine(policy ScopePolicy) *ScopeEngine {
	if len(policy.BlockedCIDRs) == 0 {
		policy.BlockedCIDRs = DefaultBlockedCIDRs()
	}
	return &ScopeEngine{
		policy:         policy,
		resolver:       net.DefaultResolver,
		resolveTimeout: 2 * time.Second,
	}
}

// SetPolicy updates the active policy dynamically.
func (e *ScopeEngine) SetPolicy(policy ScopePolicy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(policy.BlockedCIDRs) == 0 {
		policy.BlockedCIDRs = DefaultBlockedCIDRs()
	}
	e.policy = policy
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
	e.mu.RUnlock()

	// 1. Port verification
	if len(policy.AllowedPorts) > 0 && dest.Port > 0 {
		portAllowed := false
		for _, p := range policy.AllowedPorts {
			if p == dest.Port {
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

	// 4. DNS Resolution & Rebinding Check
	resolveCtx, cancel := context.WithTimeout(ctx, e.resolveTimeout)
	defer cancel()

	ips, err := e.resolver.LookupIPAddr(resolveCtx, dest.Host)
	if err != nil || len(ips) == 0 {
		if domainAllowed && !policy.StrictDNS {
			// Domain is whitelisted, resolution failed (e.g. offline/internal test)
			return nil
		}
		return fmt.Errorf("%w: %s (%v)", ErrDNSResolutionFailed, dest.Host, err)
	}

	// Validate every resolved IP against blocked CIDRs and allowed boundaries
	for _, ipAddr := range ips {
		ip := ipAddr.IP
		// Check blocked list first (e.g. DNS rebinding to metadata)
		for _, blocked := range policy.BlockedCIDRs {
			if blocked.Contains(ip) {
				return fmt.Errorf("%w: domain %s resolved to blocked IP %s", ErrBlockedCIDR, dest.Host, ip.String())
			}
		}

		if policy.StrictDNS {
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

	if !domainAllowed && policy.StrictDNS {
		// StrictDNS passed all IPs
		return nil
	}

	if !domainAllowed {
		return fmt.Errorf("%w: domain %s not allowed", ErrOutOfScope, dest.Host)
	}

	return nil
}

func (e *ScopeEngine) checkIP(ip net.IP, policy ScopePolicy) error {
	// First check explicit blocklist (e.g. 169.254.169.254 metadata)
	for _, blocked := range policy.BlockedCIDRs {
		if blocked.Contains(ip) {
			return fmt.Errorf("%w: IP %s in blocked CIDR %s", ErrBlockedCIDR, ip.String(), blocked.String())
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
		if err == nil && u.Host != "" {
			host = u.Hostname()
			pStr := u.Port()
			if pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil {
					port = p
				}
			} else {
				switch u.Scheme {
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

	// Normalize host (remove brackets from IPv6, lower case)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	// Try normalized IP decoding (handles hex, octal, decimal representations)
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

// NormalizeIP parses standard and obfuscated IP representations (hex, octal, dword).
func NormalizeIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	// Standard parse
	if ip := net.ParseIP(raw); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
		return ip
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

	// Check for dotted format with hex/octal parts (e.g. 0x7f.0.0.1 or 0177.0.0.1)
	parts := strings.Split(raw, ".")
	if len(parts) == 4 {
		var bytes [4]byte
		for i, part := range parts {
			part = strings.TrimSpace(part)
			var val uint64
			var err error
			if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
				val, err = strconv.ParseUint(part[2:], 16, 8)
			} else if strings.HasPrefix(part, "0") && len(part) > 1 {
				val, err = strconv.ParseUint(part[1:], 8, 8)
			} else {
				val, err = strconv.ParseUint(part, 10, 8)
			}
			if err != nil || val > 255 {
				return nil
			}
			bytes[i] = byte(val)
		}
		return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3])
	}

	return nil
}
