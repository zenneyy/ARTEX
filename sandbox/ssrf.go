package sandbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"golang.org/x/sync/singleflight"
)

var (
	ssrfLinkLocalV4   = netip.MustParsePrefix("169.254.0.0/16")
	ssrfLinkLocalV6   = netip.MustParsePrefix("fe80::/10")
	ssrfCGNAT         = netip.MustParsePrefix("100.64.0.0/10")
	ssrfThisNetV4     = netip.MustParsePrefix("0.0.0.0/8")
	ssrfNAT64Prefix   = netip.MustParsePrefix("64:ff9b::/96")
	ssrf6to4Prefix    = netip.MustParsePrefix("2002::/16")
	ssrfAWSIMDSv6     = netip.MustParseAddr("fd00:ec2::254")
	ssrfAlibabaIMDSv4 = netip.MustParseAddr("100.100.100.200")
)

const ssrfDNSCacheTTL = 5 * time.Second

type ssrfDNSCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

var (
	ssrfDNSGroup singleflight.Group
	ssrfDNSMu    sync.RWMutex
	ssrfDNSCache = make(map[string]ssrfDNSCacheEntry, 128)
)

// SSRFOptions configures SSRF validation and dialing behavior.
type SSRFOptions struct {
	AllowAboutBlank              bool
	BlockPrivate                 bool
	RespectInternalTargetsConfig bool
	FailClosedDNS                bool
	BlockedPorts                 []int
	DNSCacheTTL                  time.Duration
}

// DefaultSSRFOptions returns SSRFOptions honoring explicit blockPrivate,
// blockedPorts, and config.Snapshot().Config.Sandbox.FailClosedDNS.
func DefaultSSRFOptions(blockPrivate bool, blockedPorts ...int) SSRFOptions {
	return SSRFOptions{
		BlockPrivate:  blockPrivate,
		FailClosedDNS: config.Snapshot().Config.Sandbox.FailClosedDNS,
		BlockedPorts:  blockedPorts,
		DNSCacheTTL:   ssrfDNSCacheTTL,
	}
}

func normalizeSSRFAddr(addr netip.Addr) netip.Addr {
	if !addr.IsValid() {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if ssrfNAT64Prefix.Contains(addr) {
			b := addr.As16()
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		}
		if ssrf6to4Prefix.Contains(addr) {
			b := addr.As16()
			return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		}
	}
	return addr
}

func parseCanonicalSSRFAddr(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '[' && raw[len(raw)-1] == ']' {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" {
		return netip.Addr{}, false
	}
	if zIdx := strings.IndexByte(raw, '%'); zIdx > 0 && strings.IndexByte(raw, ':') >= 0 {
		raw = raw[:zIdx]
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return normalizeSSRFAddr(addr), true
	}

	parseOctet := func(part string, maxVal uint64) (uint64, bool) {
		p := strings.TrimSpace(part)
		if p == "" {
			return 0, false
		}
		var val uint64
		var err error
		if len(p) > 2 && (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
			val, err = strconv.ParseUint(p[2:], 16, 32)
		} else if len(p) > 1 && p[0] == '0' {
			val, err = strconv.ParseUint(p[1:], 8, 32)
		} else {
			val, err = strconv.ParseUint(p, 10, 32)
		}
		if err != nil || val > maxVal {
			return 0, false
		}
		return val, true
	}

	if strings.IndexByte(raw, '.') < 0 && strings.IndexByte(raw, ':') < 0 {
		var val uint64
		var err error
		if len(raw) > 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X') {
			val, err = strconv.ParseUint(raw[2:], 16, 32)
		} else if len(raw) > 1 && raw[0] == '0' {
			val, err = strconv.ParseUint(raw[1:], 8, 32)
		} else {
			val, err = strconv.ParseUint(raw, 10, 32)
		}
		if err == nil && val <= 0xFFFFFFFF {
			v := uint32(val)
			return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
		}
		return netip.Addr{}, false
	}

	if strings.IndexByte(raw, ':') >= 0 {
		return netip.Addr{}, false
	}
	parts := strings.Split(raw, ".")
	switch len(parts) {
	case 4:
		var b [4]byte
		for i, part := range parts {
			val, ok := parseOctet(part, 255)
			if !ok {
				return netip.Addr{}, false
			}
			b[i] = byte(val)
		}
		return netip.AddrFrom4(b), true
	case 3:
		a, okA := parseOctet(parts[0], 255)
		b, okB := parseOctet(parts[1], 255)
		c, okC := parseOctet(parts[2], 0xFFFF)
		if okA && okB && okC {
			return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c >> 8), byte(c)}), true
		}
	case 2:
		a, okA := parseOctet(parts[0], 255)
		b, okB := parseOctet(parts[1], 0xFFFFFF)
		if okA && okB {
			return netip.AddrFrom4([4]byte{byte(a), byte(b >> 16), byte(b >> 8), byte(b)}), true
		}
	}
	return netip.Addr{}, false
}

func parseCanonicalSSRFIP(raw string) net.IP {
	addr, ok := parseCanonicalSSRFAddr(raw)
	if !ok {
		return nil
	}
	s := addr.AsSlice()
	return net.IP(s)
}

func checkSSRFAddr(addr netip.Addr, port int, blockPrivate bool, blockedPorts ...int) error {
	if !addr.IsValid() {
		return fmt.Errorf("empty IP address")
	}
	addr = normalizeSSRFAddr(addr)
	if addr.IsUnspecified() || (addr.Is4() && ssrfThisNetV4.Contains(addr)) {
		return fmt.Errorf("unspecified IP %s is blocked", addr.String())
	}
	if addr.IsMulticast() {
		return fmt.Errorf("multicast IP %s is blocked", addr.String())
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		ssrfLinkLocalV4.Contains(addr) || ssrfLinkLocalV6.Contains(addr) ||
		addr == ssrfAWSIMDSv6 || addr == ssrfAlibabaIMDSv4 {
		return fmt.Errorf("link-local / cloud metadata IP %s is blocked", addr.String())
	}
	if addr.IsLoopback() {
		for _, bp := range blockedPorts {
			if bp > 0 && port == bp {
				return fmt.Errorf("loopback control-plane port %d is blocked", port)
			}
		}
		if blockPrivate {
			return fmt.Errorf("loopback IP %s is blocked under strict external policy", addr.String())
		}
		return nil
	}
	if blockPrivate && (addr.IsPrivate() || ssrfCGNAT.Contains(addr)) {
		return fmt.Errorf("private network IP %s is blocked", addr.String())
	}
	return nil
}

// CheckIPSSRF verifies an IP and optional port do not target metadata, link-local,
// multicast, unspecified addresses, protected local control ports, NAT64/6to4-wrapped
// internal addresses, or (when blockPrivate is true) private RFC1918/ULA networks.
func CheckIPSSRF(ip net.IP, port int, blockPrivate bool, blockedPorts ...int) error {
	if ip == nil {
		return fmt.Errorf("empty IP address")
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("invalid IP address")
	}
	return checkSSRFAddr(addr, port, blockPrivate, blockedPorts...)
}

func resolveSSRFAddrsCached(ctx context.Context, host string, ttl time.Duration) ([]netip.Addr, error) {
	if ttl <= 0 {
		ttl = ssrfDNSCacheTTL
	}
	key := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	now := time.Now()

	ssrfDNSMu.RLock()
	if ent, ok := ssrfDNSCache[key]; ok && now.Before(ent.expiresAt) {
		out := ent.addrs
		ssrfDNSMu.RUnlock()
		return out, nil
	}
	ssrfDNSMu.RUnlock()

	v, err, _ := ssrfDNSGroup.Do(key, func() (any, error) {
		resolveCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			resolveCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
		} else {
			resolveCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
		}
		defer cancel()

		ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, key)
		if err != nil {
			return nil, err
		}
		addrs := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if addr, ok := netip.AddrFromSlice(ip.IP); ok {
				addrs = append(addrs, normalizeSSRFAddr(addr))
			}
		}
		ssrfDNSMu.Lock()
		if len(ssrfDNSCache) >= 4096 {
			for k, e := range ssrfDNSCache {
				if now.After(e.expiresAt) {
					delete(ssrfDNSCache, k)
				}
			}
			if len(ssrfDNSCache) >= 4096 {
				ssrfDNSCache = make(map[string]ssrfDNSCacheEntry, 128)
			}
		}
		ssrfDNSCache[key] = ssrfDNSCacheEntry{
			addrs:     addrs,
			expiresAt: time.Now().Add(ttl),
		}
		ssrfDNSMu.Unlock()
		return addrs, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]netip.Addr), nil
}

func effectiveBlockPrivate(opts SSRFOptions) bool {
	if opts.RespectInternalTargetsConfig && config.AllowInternalTargets() {
		return false
	}
	return opts.BlockPrivate
}

func effectiveFailClosedDNS(opts SSRFOptions) bool {
	return opts.FailClosedDNS || config.Snapshot().Config.Sandbox.FailClosedDNS
}

// ValidateExternalURL enforces HTTP/HTTPS (or optional about:blank) schemes and validates
// destination host IPs against SSRF rules including metadata and control ports.
func ValidateExternalURL(ctx context.Context, rawURL string, allowAboutBlank, blockPrivate bool, blockedPorts ...int) error {
	opts := DefaultSSRFOptions(blockPrivate, blockedPorts...)
	opts.AllowAboutBlank = allowAboutBlank
	return ValidateExternalURLWithOptions(ctx, rawURL, opts)
}

// ValidateExternalURLWithOptions validates rawURL with explicit SSRF policy options.
func ValidateExternalURLWithOptions(ctx context.Context, rawURL string, opts SSRFOptions) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("empty URL")
	}
	if opts.AllowAboutBlank && strings.EqualFold(trimmed, "about:blank") {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", trimmed, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("disallowed URL scheme %q (only http/https permitted)", u.Scheme)
	}
	host := strings.TrimRight(u.Hostname(), ".")
	if host == "" {
		return fmt.Errorf("URL %q missing host", trimmed)
	}
	port := defaultSchemePort(scheme, u.Port())
	blockPrivate := effectiveBlockPrivate(opts)

	if addr, ok := parseCanonicalSSRFAddr(host); ok {
		return checkSSRFAddr(addr, port, blockPrivate, opts.BlockedPorts...)
	}

	if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
		return fmt.Errorf("cloud metadata hostname %q is blocked", host)
	}

	addrs, err := resolveSSRFAddrsCached(ctx, host, opts.DNSCacheTTL)
	if err != nil {
		if strings.EqualFold(host, "localhost") {
			return checkSSRFAddr(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port, blockPrivate, opts.BlockedPorts...)
		}
		if effectiveFailClosedDNS(opts) {
			return fmt.Errorf("fail-closed DNS resolution failed for %q: %w", host, err)
		}
		// Unresolvable host at pre-check time will still be verified at dial time if DialContext is wrapped.
		return nil
	}
	for _, addr := range addrs {
		if err := checkSSRFAddr(addr, port, blockPrivate, opts.BlockedPorts...); err != nil {
			return err
		}
	}
	return nil
}

// CheckHostPortSSRF validates a host:port pair (used by HTTP proxies and CONNECT tunnels).
func CheckHostPortSSRF(ctx context.Context, hostport string, defaultPort int, blockPrivate bool, blockedPorts ...int) error {
	return CheckHostPortSSRFWithOptions(ctx, hostport, defaultPort, DefaultSSRFOptions(blockPrivate, blockedPorts...))
}

// CheckHostPortSSRFWithOptions validates a host:port pair using explicit SSRFOptions.
func CheckHostPortSSRFWithOptions(ctx context.Context, hostport string, defaultPort int, opts SSRFOptions) error {
	host := strings.TrimRight(strings.TrimSpace(hostport), ".")
	port := defaultPort
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = strings.TrimRight(strings.Trim(h, "[]"), ".")
		if parsed, perr := strconv.Atoi(p); perr == nil {
			port = parsed
		}
	} else {
		host = strings.Trim(host, "[]")
	}
	if host == "" {
		return fmt.Errorf("empty target host")
	}
	blockPrivate := effectiveBlockPrivate(opts)
	if addr, ok := parseCanonicalSSRFAddr(host); ok {
		return checkSSRFAddr(addr, port, blockPrivate, opts.BlockedPorts...)
	}
	if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
		return fmt.Errorf("cloud metadata hostname %q is blocked", host)
	}
	if strings.EqualFold(host, "localhost") {
		return checkSSRFAddr(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port, blockPrivate, opts.BlockedPorts...)
	}

	addrs, err := resolveSSRFAddrsCached(ctx, host, opts.DNSCacheTTL)
	if err != nil {
		if effectiveFailClosedDNS(opts) {
			return fmt.Errorf("fail-closed DNS resolution failed for %q: %w", host, err)
		}
		return nil
	}
	for _, addr := range addrs {
		if err := checkSSRFAddr(addr, port, blockPrivate, opts.BlockedPorts...); err != nil {
			return err
		}
	}
	return nil
}

// SSRFProtectedDialContext returns a DialContext function verifying every resolved IP
// against CheckIPSSRF at TCP connection time (defeating DNS rebinding / TOCTOU).
func SSRFProtectedDialContext(blockPrivate bool, blockedPorts ...int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SSRFProtectedDialContextWithOptions(DefaultSSRFOptions(blockPrivate, blockedPorts...))
}

// SSRFProtectedDialContextWithOptions returns a DialContext function honoring explicit SSRFOptions.
func SSRFProtectedDialContextWithOptions(opts SSRFOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		port, _ := strconv.Atoi(portStr)
		blockPrivate := effectiveBlockPrivate(opts)

		if parsedAddr, ok := parseCanonicalSSRFAddr(host); ok {
			if err := checkSSRFAddr(parsedAddr, port, blockPrivate, opts.BlockedPorts...); err != nil {
				return nil, fmt.Errorf("SSRF blocked dial to %s: %w", addr, err)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.String(), portStr))
		}
		if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
			return nil, fmt.Errorf("SSRF blocked dial to metadata hostname %q", host)
		}
		addrs, err := resolveSSRFAddrsCached(ctx, host, opts.DNSCacheTTL)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("no addresses resolved for %s", host)
		}
		for _, cand := range addrs {
			if err := checkSSRFAddr(cand, port, blockPrivate, opts.BlockedPorts...); err != nil {
				return nil, fmt.Errorf("SSRF blocked dial to %s (%s): %w", host, cand.String(), err)
			}
		}
		var lastErr error
		for _, cand := range addrs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(cand.String(), portStr))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

func defaultSchemePort(scheme, rawPort string) int {
	if rawPort != "" {
		if p, err := strconv.Atoi(rawPort); err == nil {
			return p
		}
	}
	if scheme == "https" {
		return 443
	}
	return 80
}
