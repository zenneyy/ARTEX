package sandbox

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	ssrfLinkLocalV4   = mustCIDR("169.254.0.0/16")
	ssrfLinkLocalV6   = mustCIDR("fe80::/10")
	ssrfCGNAT         = mustCIDR("100.64.0.0/10")
	ssrfThisNetV4     = mustCIDR("0.0.0.0/8")
	ssrfAWSIMDSv6     = net.ParseIP("fd00:ec2::254")
	ssrfAlibabaIMDSv4 = net.ParseIP("100.100.100.200")
)

func mustCIDR(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

func parseCanonicalSSRFIP(raw string) net.IP {
	raw = strings.TrimSpace(strings.Trim(raw, "[]"))
	if raw == "" {
		return nil
	}
	if zIdx := strings.Index(raw, "%"); zIdx > 0 && strings.Contains(raw, ":") {
		raw = raw[:zIdx]
	}
	if ip := net.ParseIP(raw); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4
		}
		return ip
	}
	parseOctet := func(part string, maxVal uint64) (uint64, bool) {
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
	parts := strings.Split(raw, ".")
	switch len(parts) {
	case 4:
		var b [4]byte
		for i, part := range parts {
			val, ok := parseOctet(part, 255)
			if !ok {
				return nil
			}
			b[i] = byte(val)
		}
		return net.IPv4(b[0], b[1], b[2], b[3])
	case 3:
		a, okA := parseOctet(parts[0], 255)
		b, okB := parseOctet(parts[1], 255)
		c, okC := parseOctet(parts[2], 0xFFFF)
		if okA && okB && okC {
			return net.IPv4(byte(a), byte(b), byte(c>>8), byte(c))
		}
	case 2:
		a, okA := parseOctet(parts[0], 255)
		b, okB := parseOctet(parts[1], 0xFFFFFF)
		if okA && okB {
			return net.IPv4(byte(a), byte(b>>16), byte(b>>8), byte(b))
		}
	}
	return nil
}

// CheckIPSSRF verifies an IP and optional port do not target metadata, link-local,
// multicast, unspecified addresses, protected local control ports, or (when
// blockPrivate is true) private RFC1918/ULA networks.
func CheckIPSSRF(ip net.IP, port int, blockPrivate bool, blockedPorts ...int) error {
	if ip == nil {
		return fmt.Errorf("empty IP address")
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsUnspecified() || (ip.To4() != nil && ssrfThisNetV4.Contains(ip)) {
		return fmt.Errorf("unspecified IP %s is blocked", ip.String())
	}
	if ip.IsMulticast() {
		return fmt.Errorf("multicast IP %s is blocked", ip.String())
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ssrfLinkLocalV4.Contains(ip) || ssrfLinkLocalV6.Contains(ip) ||
		ip.Equal(ssrfAWSIMDSv6) || ip.Equal(ssrfAlibabaIMDSv4) {
		return fmt.Errorf("link-local / cloud metadata IP %s is blocked", ip.String())
	}
	if ip.IsLoopback() {
		for _, bp := range blockedPorts {
			if bp > 0 && port == bp {
				return fmt.Errorf("loopback control-plane port %d is blocked", port)
			}
		}
		if blockPrivate {
			return fmt.Errorf("loopback IP %s is blocked under strict external policy", ip.String())
		}
		return nil
	}
	if blockPrivate && (ip.IsPrivate() || ssrfCGNAT.Contains(ip)) {
		return fmt.Errorf("private network IP %s is blocked", ip.String())
	}
	return nil
}

// ValidateExternalURL enforces HTTP/HTTPS (or optional about:blank) schemes and validates
// destination host IPs against SSRF rules including metadata and control ports.
func ValidateExternalURL(ctx context.Context, rawURL string, allowAboutBlank, blockPrivate bool, blockedPorts ...int) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("empty URL")
	}
	if allowAboutBlank && strings.EqualFold(trimmed, "about:blank") {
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

	if ip := parseCanonicalSSRFIP(host); ip != nil {
		return CheckIPSSRF(ip, port, blockPrivate, blockedPorts...)
	}

	if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
		return fmt.Errorf("cloud metadata hostname %q is blocked", host)
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		if strings.EqualFold(host, "localhost") {
			return CheckIPSSRF(net.ParseIP("127.0.0.1"), port, blockPrivate, blockedPorts...)
		}
		// Unresolvable host at pre-check time will still be verified at dial time if DialContext is wrapped.
		return nil
	}
	for _, addr := range addrs {
		if err := CheckIPSSRF(addr.IP, port, blockPrivate, blockedPorts...); err != nil {
			return err
		}
	}
	return nil
}

// CheckHostPortSSRF validates a host:port pair (used by HTTP proxies and CONNECT tunnels).
func CheckHostPortSSRF(ctx context.Context, hostport string, defaultPort int, blockPrivate bool, blockedPorts ...int) error {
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
	if ip := parseCanonicalSSRFIP(host); ip != nil {
		return CheckIPSSRF(ip, port, blockPrivate, blockedPorts...)
	}
	if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
		return fmt.Errorf("cloud metadata hostname %q is blocked", host)
	}
	if strings.EqualFold(host, "localhost") {
		return CheckIPSSRF(net.ParseIP("127.0.0.1"), port, blockPrivate, blockedPorts...)
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		if err := CheckIPSSRF(addr.IP, port, blockPrivate, blockedPorts...); err != nil {
			return err
		}
	}
	return nil
}

// SSRFProtectedDialContext returns a DialContext function verifying every resolved IP
// against CheckIPSSRF at TCP connection time (defeating DNS rebinding / TOCTOU).
func SSRFProtectedDialContext(blockPrivate bool, blockedPorts ...int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		port, _ := strconv.Atoi(portStr)
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if err := CheckIPSSRF(ip, port, blockPrivate, blockedPorts...); err != nil {
				return nil, fmt.Errorf("SSRF blocked dial to %s: %w", addr, err)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		if strings.EqualFold(host, "metadata.google.internal") || strings.EqualFold(host, "metadata") {
			return nil, fmt.Errorf("SSRF blocked dial to metadata hostname %q", host)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var safeIP string
		for _, cand := range ips {
			if err := CheckIPSSRF(cand.IP, port, blockPrivate, blockedPorts...); err != nil {
				return nil, fmt.Errorf("SSRF blocked dial to %s (%s): %w", host, cand.IP.String(), err)
			}
			if safeIP == "" {
				safeIP = cand.IP.String()
			}
		}
		if safeIP == "" {
			return nil, fmt.Errorf("no addresses resolved for %s", host)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP, portStr))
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
