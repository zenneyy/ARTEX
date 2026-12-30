// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in docs/资产模型与自动关联设计.md §5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/vulnintel"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind jobKind
	id   int64  // asset id (domain for DNS, site for HTTP)
	arg  string // host (DNS) or url (HTTP)
	gate func(rawURL string) bool
}

type gateAuthorizedCtxKey struct{}

func withGateAuthorized(ctx context.Context, ok bool) context.Context {
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, gateAuthorizedCtxKey{}, true)
}

func isGateAuthorized(ctx context.Context) bool {
	v, _ := ctx.Value(gateAuthorizedCtxKey{}).(bool)
	return v
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as        *db.AssetStore
	resolv    *dnsx.DNSX
	client    *http.Client
	proxyFn   func() string
	verifyTLS bool
	timeout   time.Duration
	gateMu    sync.RWMutex
	gate      func(rawURL string) bool

	vulnMu       sync.RWMutex
	vulnStore    *vulnintel.Store
	templatesDir string
	onEnrichedMu sync.RWMutex
	onEnriched   func(EnrichedEvent)

	jobs   chan job
	cool   *cooldownCache
	aux    *cooldownCache
	wcMu   sync.Mutex
	wcMap  map[string]wildcardEntry
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	closed chan struct{}
}

type wildcardEntry struct {
	ips     map[string]struct{}
	expires time.Time
}

type cooldownCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	lastSweep  time.Time
	entries    map[string]time.Time
}

func newCooldownCache(ttl time.Duration, maxEntries int) *cooldownCache {
	if ttl <= 0 {
		ttl = defaultCooldown
	}
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	return &cooldownCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		lastSweep:  time.Now(),
		entries:    make(map[string]time.Time),
	}
}

func (c *cooldownCache) acquire(key string) bool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[key]; ok && now.Sub(exp) < c.ttl {
		return false
	}
	if len(c.entries) >= c.maxEntries || now.Sub(c.lastSweep) >= c.ttl {
		c.sweepLocked(now)
	}
	if len(c.entries) >= c.maxEntries {
		// Evict one oldest entry when full of active entries.
		var oldestKey string
		var oldestTime time.Time
		for k, t := range c.entries {
			if oldestKey == "" || t.Before(oldestTime) {
				oldestKey, oldestTime = k, t
			}
		}
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = now
	return true
}

func (c *cooldownCache) release(key string) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

func (c *cooldownCache) sweepLocked(now time.Time) {
	for k, t := range c.entries {
		if now.Sub(t) >= c.ttl {
			delete(c.entries, k)
		}
	}
	c.lastSweep = now
}

const (
	defaultCooldown    = 5 * time.Minute
	defaultHTTPTimeout = 12 * time.Second
	queueSize          = 1024
	maxAuxBodyBytes    = 256 << 10
	maxDiscoveredURLs  = 48
)

var (
	prefixCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNetV4 = netip.MustParsePrefix("0.0.0.0/8")
	prefixIMDSv4    = netip.MustParsePrefix("169.254.0.0/16")
	prefixLinkLocV6 = netip.MustParsePrefix("fe80::/10")
	addrAWSIMDSv6   = netip.MustParseAddr("fd00:ec2::254")
	addrAliIMDSv4   = netip.MustParseAddr("100.100.100.200")
)

func adaptiveDefaultWorkers() int {
	w := runtime.NumCPU() * 2
	if w < 4 {
		return 4
	}
	if w > 16 {
		return 16
	}
	return w
}

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	cfg := config.Snapshot().Config.Enrich
	if workers <= 0 {
		if cfg.Workers > 0 {
			workers = cfg.Workers
		} else {
			workers = adaptiveDefaultWorkers()
		}
	}
	verifyTLS := false
	if cfg.VerifyTLS != nil {
		verifyTLS = *cfg.VerifyTLS
	}
	coolTTL := defaultCooldown
	if cfg.CooldownTTLSec > 0 {
		coolTTL = time.Duration(cfg.CooldownTTLSec) * time.Second
	}
	timeout := defaultHTTPTimeout
	if cfg.TimeoutSec > 0 {
		timeout = time.Duration(cfg.TimeoutSec) * time.Second
	}

	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx 初始化失败，DNS 解析停用：%v", err)
		resolv = nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		as:        as,
		resolv:    resolv,
		proxyFn:   proxy,
		verifyTLS: verifyTLS,
		timeout:   timeout,
		jobs:      make(chan job, queueSize),
		cool:      newCooldownCache(coolTTL, 16384),
		aux:       newCooldownCache(coolTTL, 8192),
		wcMap:     make(map[string]wildcardEntry),
		ctx:       ctx,
		cancel:    cancel,
		closed:    make(chan struct{}),
	}
	e.client = buildClientWithConfig(proxy, verifyTLS, timeout)
	for i := 0; i < workers; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// SetGate installs a RoE / Scope / SSRF validation predicate called before every outbound probe.
func (e *Engine) SetGate(fn func(rawURL string) bool) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.gate = fn
	e.gateMu.Unlock()
}

// SetVulnIntel optionally attaches a vulnintel.Store and Nuclei templates dir so
// discovered HTTP technologies are correlated to KEV/EPSS-ranked CVEs, templates, and PoCs.
func (e *Engine) SetVulnIntel(st *vulnintel.Store, templatesDir string) {
	if e == nil {
		return
	}
	e.vulnMu.Lock()
	e.vulnStore = st
	e.templatesDir = strings.TrimSpace(templatesDir)
	e.vulnMu.Unlock()
}

// EnrichedEndpoint describes an HTTP endpoint discovered during passive/HTML/JS/OpenAPI enrichment.
type EnrichedEndpoint struct {
	URL    string `json:"url"`
	Method string `json:"method"`
}

// EnrichedEvent carries discovered technologies and endpoints from a completed HTTP enrichment probe.
type EnrichedEvent struct {
	AssetID      int64              `json:"asset_id"`
	URL          string             `json:"url"`
	Host         string             `json:"host"`
	Technologies []string           `json:"technologies,omitempty"`
	Endpoints    []EnrichedEndpoint `json:"endpoints,omitempty"`
}

// SetOnEnriched registers a callback invoked after an HTTP probe discovers technologies or endpoints.
func (e *Engine) SetOnEnriched(fn func(EnrichedEvent)) {
	if e == nil {
		return
	}
	e.onEnrichedMu.Lock()
	e.onEnriched = fn
	e.onEnrichedMu.Unlock()
}

func (e *Engine) hasOnEnriched() bool {
	if e == nil {
		return false
	}
	e.onEnrichedMu.RLock()
	has := e.onEnriched != nil
	e.onEnrichedMu.RUnlock()
	return has
}

// SetVerifyTLS updates TLS certificate verification behavior for subsequent HTTP enrichment requests.
func (e *Engine) SetVerifyTLS(verify bool) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.verifyTLS = verify
	oldClient := e.client
	e.client = buildClientWithConfig(e.proxyFn, verify, e.timeout)
	e.gateMu.Unlock()
	if oldClient != nil {
		oldClient.CloseIdleConnections()
	}
}

func (e *Engine) allowsURLWithJobGate(rawURL string, jobGate func(string) bool) (allowed bool, gateAuthorized bool) {
	if e == nil {
		return false, false
	}
	e.gateMu.RLock()
	engineGate := e.gate
	e.gateMu.RUnlock()
	if engineGate != nil {
		if !engineGate(rawURL) {
			return false, false
		}
		gateAuthorized = true
	}
	if jobGate != nil {
		if !jobGate(rawURL) {
			return false, false
		}
		gateAuthorized = true
	}
	if gateAuthorized {
		return true, true
	}
	return isSafePublicURL(rawURL), false
}

func (e *Engine) allowsURL(rawURL string) bool {
	ok, _ := e.allowsURLWithJobGate(rawURL, nil)
	return ok
}

func allowInternalTargets() bool {
	return config.AllowInternalTargets()
}

func isSafePublicURL(rawURL string) bool {
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	if allowInternalTargets() {
		return !isMetadataHostname(h)
	}
	low := strings.ToLower(strings.TrimRight(h, "."))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || isMetadataHostname(low) {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return !isDisallowedIP(ip)
	}
	// Do not leak direct unproxied OS net.LookupIP calls here when gate == nil;
	// hostname IP SSRF enforcement runs inside DialContext at connection time
	// (or is delegated to the configured proxy).
	return true
}

func isMetadataHostname(h string) bool {
	low := strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "."))
	return low == "metadata.google.internal" || low == "metadata"
}

func isDisallowedIP(ip net.IP) bool {
	return isDisallowedIPForPolicy(ip, false)
}

func isDisallowedIPForPolicy(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || prefixThisNetV4.Contains(addr) || addr.IsMulticast() {
		return true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		prefixIMDSv4.Contains(addr) || prefixLinkLocV6.Contains(addr) ||
		addr == addrAWSIMDSv6 || addr == addrAliIMDSv4 {
		return true
	}
	if allowPrivate {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || prefixCGNAT.Contains(addr)
}

func ssrfDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("enrich: invalid dial address %q: %w", addr, err)
		}
		cleanHost := strings.TrimRight(strings.Trim(host, "[]"), ".")
		allowPrivate := allowInternalTargets() || isGateAuthorized(ctx)
		if ip := net.ParseIP(cleanHost); ip != nil {
			if isDisallowedIPForPolicy(ip, allowPrivate) {
				return nil, fmt.Errorf("enrich: SSRF blocked dial to %s", addr)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		low := strings.ToLower(cleanHost)
		if isMetadataHostname(low) || (!allowPrivate && (low == "localhost" || strings.HasSuffix(low, ".localhost"))) {
			return nil, fmt.Errorf("enrich: SSRF blocked dial to %s", host)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		var safeIP string
		for _, cand := range ips {
			if isDisallowedIPForPolicy(cand.IP, allowPrivate) {
				return nil, fmt.Errorf("enrich: SSRF blocked dial to %s (%s)", host, cand.IP.String())
			}
			if safeIP == "" {
				safeIP = cand.IP.String()
			}
		}
		if safeIP == "" {
			return nil, fmt.Errorf("enrich: no addresses resolved for %s", host)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP, portStr))
	}
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live).
func buildClient(proxy func() string, verifyTLS bool) *http.Client {
	return buildClientWithConfig(proxy, verifyTLS, defaultHTTPTimeout)
}

func buildClientWithConfig(proxy func() string, verifyTLS bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	prof := opsec.ActiveProfileForTarget(0, "")
	tlsCfg := opsec.TLSConfigForProfile(prof, !verifyTLS)
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DisableKeepAlives:   false,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: timeout,
		DialContext:         ssrfDialContext(timeout),
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) {
	e.enqueue(job{kind: jobDNS, id: id, arg: host})
}

// ResolveDomainWithGate enqueues DNS resolution bounded by an additional per-task scope/policy gate.
func (e *Engine) ResolveDomainWithGate(id int64, host string, gate func(rawURL string) bool) {
	e.enqueue(job{kind: jobDNS, id: id, arg: host, gate: gate})
}

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) {
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL})
}

// ProbeSiteWithGate enqueues an HTTP probe bounded by a per-task scope, ProgramProfile, and Stealth gate.
func (e *Engine) ProbeSiteWithGate(id int64, rawURL string, gate func(rawURL string) bool) {
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL, gate: gate})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case <-e.closed:
		return
	default:
	}
	select {
	case e.jobs <- j:
	case <-e.closed:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] 队列已满，丢弃任务 kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent), cancels in-flight probes, closes idle connections, and waits for workers to exit.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() {
		if e.cancel != nil {
			e.cancel()
		}
		close(e.closed)
		e.gateMu.RLock()
		cli := e.client
		e.gateMu.RUnlock()
		if cli != nil {
			cli.CloseIdleConnections()
		}
		e.wg.Wait()
	})
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			key := cooldownKey(j)
			if !e.cool.acquire(key) {
				continue
			}
			var err error
			switch j.kind {
			case jobDNS:
				err = e.doDNSWithGateErr(j.id, j.arg, j.gate)
			case jobHTTP:
				err = e.doHTTPWithGateErr(j.id, j.arg, j.gate)
			}
			if err != nil {
				log.Printf("[enrich] 任务执行失败 kind=%d id=%d arg=%s: %v", j.kind, j.id, j.arg, err)
			}
		}
	}
}

func cooldownKey(j job) string {
	return strconv.Itoa(int(j.kind)) + ":" + itoa(j.id) + ":" + j.arg
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	return !e.cool.acquire(cooldownKey(j))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	e.doDNSWithGate(id, host, nil)
}

func (e *Engine) doDNSWithGate(id int64, host string, gate func(rawURL string) bool) {
	_ = e.doDNSWithGateErr(id, host, gate)
}

func (e *Engine) doDNSWithGateErr(id int64, host string, gate func(rawURL string) bool) error {
	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" || e.resolv == nil {
		return nil
	}
	target := "https://" + cleanHost
	e.gateMu.RLock()
	engineGate := e.gate
	e.gateMu.RUnlock()
	if engineGate != nil && !engineGate(target) {
		e.cool.release(cooldownKey(job{kind: jobDNS, id: id, arg: host}))
		return nil
	}
	if gate != nil && !gate(target) {
		e.cool.release(cooldownKey(job{kind: jobDNS, id: id, arg: host}))
		return nil
	}
	if isMetadataHostname(cleanHost) {
		e.cool.release(cooldownKey(job{kind: jobDNS, id: id, arg: host}))
		return nil
	}

	data, err := e.resolv.QueryMultiple(cleanHost)
	if err != nil || data == nil {
		return err
	}

	allowPriv := allowInternalTargets() || engineGate != nil || gate != nil
	var filteredA, filteredAAAA []string
	for _, a := range data.A {
		if ip := net.ParseIP(a); ip != nil && !isDisallowedIPForPolicy(ip, allowPriv) {
			filteredA = append(filteredA, a)
		}
	}
	for _, aaaa := range data.AAAA {
		if ip := net.ParseIP(aaaa); ip != nil && !isDisallowedIPForPolicy(ip, allowPriv) {
			filteredAAAA = append(filteredAAAA, aaaa)
		}
	}

	ips := uniq(append(append([]string{}, filteredA...), filteredAAAA...))
	if len(ips) > 0 && e.isWildcardMatch(cleanHost, ips, data.CNAME) {
		return nil
	}
	if e.as == nil {
		return nil
	}
	var firstErr error
	recordErr := func(uerr error) {
		if uerr != nil && firstErr == nil {
			firstErr = uerr
		}
	}
	for _, ip := range ips {
		_, uerr := e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{cleanHost},
		})
		recordErr(uerr)
	}
	for _, a := range filteredA {
		_, uerr := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      cleanHost,
			RecordType:  "A",
			RecordValue: []string{a},
		})
		recordErr(uerr)
	}
	for _, aaaa := range filteredAAAA {
		_, uerr := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      cleanHost,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
		recordErr(uerr)
	}
	for _, cname := range data.CNAME {
		_, uerr := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      cleanHost,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
		recordErr(uerr)
	}
	return firstErr
}

func parentDomain(host string) string {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	i := strings.IndexByte(h, '.')
	if i <= 0 || i+1 >= len(h) {
		return ""
	}
	return h[i+1:]
}

func randomLabel() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return "artex-wc-" + hex.EncodeToString(b[:])
}

func (e *Engine) wildcardIPs(parent string) map[string]struct{} {
	if parent == "" || !strings.Contains(parent, ".") || e.resolv == nil {
		return nil
	}
	now := time.Now()
	e.wcMu.Lock()
	if ent, ok := e.wcMap[parent]; ok && now.Before(ent.expires) {
		e.wcMu.Unlock()
		return ent.ips
	}
	e.wcMu.Unlock()

	probe := func() map[string]struct{} {
		d, err := e.resolv.QueryMultiple(randomLabel() + "." + parent)
		if err != nil || d == nil {
			return nil
		}
		set := make(map[string]struct{}, len(d.A)+len(d.AAAA))
		for _, ip := range d.A {
			set[ip] = struct{}{}
		}
		for _, ip := range d.AAAA {
			set[ip] = struct{}{}
		}
		return set
	}

	s1 := probe()
	var wc map[string]struct{}
	if len(s1) > 0 {
		s2 := probe()
		for ip := range s1 {
			if _, ok := s2[ip]; ok {
				if wc == nil {
					wc = make(map[string]struct{})
				}
				wc[ip] = struct{}{}
			}
		}
	}

	e.wcMu.Lock()
	if len(e.wcMap) >= 2048 {
		for k, v := range e.wcMap {
			if now.After(v.expires) {
				delete(e.wcMap, k)
			}
		}
	}
	e.wcMap[parent] = wildcardEntry{ips: wc, expires: now.Add(10 * time.Minute)}
	e.wcMu.Unlock()
	return wc
}

func (e *Engine) isWildcardMatch(host string, ips, cnames []string) bool {
	if len(ips) == 0 || len(cnames) > 0 {
		return false
	}
	parent := parentDomain(host)
	if parent == "" {
		return false
	}
	wc := e.wildcardIPs(parent)
	if len(wc) == 0 {
		return false
	}
	for _, ip := range ips {
		if _, ok := wc[ip]; !ok {
			return false
		}
	}
	return true
}

// ---- HTTP probe ----

var (
	reTitle    = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reMetaGenA = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,120})["']`)
	reMetaGenB = regexp.MustCompile(`(?is)<meta[^>]+content=["']([^"']{1,120})["'][^>]+name=["']generator["']`)
	reScript   = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']{1,300})["']`)
	reOpenAPI  = regexp.MustCompile(`(?i)["']([^"'\s]{1,240}(?:openapi|swagger|api-docs)[^"'\s]{0,60}\.(?:json|ya?ml))["']`)
	reJSRoute  = regexp.MustCompile(`["'](/(?:api|v[1-9]|graphql|admin|auth|oauth|internal)[a-zA-Z0-9_./{}-]{1,120})["']`)
	reXMLLoc   = regexp.MustCompile(`(?is)<loc>\s*([^<\s]{1,512})\s*</loc>`)
)

func (e *Engine) doHTTP(id int64, rawURL string) {
	e.doHTTPWithGate(id, rawURL, nil)
}

func (e *Engine) doHTTPWithGate(id int64, rawURL string, gate func(rawURL string) bool) {
	_ = e.doHTTPWithGateErr(id, rawURL, gate)
}

func (e *Engine) doHTTPWithGateErr(id int64, rawURL string, gate func(rawURL string) bool) error {
	host := hostOf(rawURL)
	if host == "" {
		return nil
	}
	allowed, gateAuth := e.allowsURLWithJobGate(rawURL, gate)
	if !allowed {
		e.cool.release(cooldownKey(job{kind: jobHTTP, id: id, arg: rawURL}))
		log.Printf("[enrich] RoE/SSRF 闸门拦截 HTTP 探测: %s", rawURL)
		return nil
	}
	baseCtx := e.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(withGateAuthorized(baseCtx, gateAuth), e.effectiveTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	applyOpsecHeaders(req, host)

	e.gateMu.RLock()
	cli := e.client
	e.gateMu.RUnlock()
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	if rerr != nil {
		return rerr
	}
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)

	// Extract structured HTTP response headers & tech hints + TLS cert SANs
	var techs []string
	seenTech := map[string]bool{}
	addTech := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seenTech[s] {
			seenTech[s] = true
			techs = append(techs, s)
		}
	}
	if srv := resp.Header.Get("Server"); srv != "" {
		addTech(srv)
	}
	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		addTech(xpb)
	}
	if gen := extractMetaGenerator(body); gen != "" {
		addTech(gen)
	}

	var firstErr error
	recordErr := func(uerr error) {
		if uerr != nil && firstErr == nil {
			firstErr = uerr
		}
	}

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		if cert.Subject.CommonName != "" {
			addTech("TLS-CN:" + cert.Subject.CommonName)
		}
		for _, san := range cert.DNSNames {
			cleanSAN := strings.TrimPrefix(strings.TrimSpace(san), "*.")
			if cleanSAN == "" || len(cleanSAN) > 128 || strings.ContainsAny(cleanSAN, "* \t\r\n/") {
				continue
			}
			sanTarget := "https://" + cleanSAN
			sanAllowed, _ := e.allowsURLWithJobGate(sanTarget, gate)
			if !sanAllowed {
				continue
			}
			if e.as != nil {
				_, uerr := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
					Domain:      cleanSAN,
					RecordType:  "TLS_SAN",
					RecordValue: []string{cert.Issuer.CommonName},
				})
				recordErr(uerr)
			}
		}
	}

	var extra map[string]any
	e.vulnMu.RLock()
	vst := e.vulnStore
	tplDir := e.templatesDir
	e.vulnMu.RUnlock()
	if vst != nil && len(techs) > 0 {
		if corr, cerr := vst.CorrelateTechs(reqCtx, tplDir, techs, 5); cerr == nil && len(corr) > 0 {
			extra = map[string]any{"vulnintel": corr}
		}
	}

	if e.as != nil {
		_, uerr := e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           rawURL,
			Technologies:  techs,
			StatusCode:    &statusCode,
			ContentLength: &bodyLen,
			PageTitle:     title,
			Extra:         extra,
		})
		recordErr(uerr)
	}
	hasCallback := e.hasOnEnriched()
	if e.as == nil && !hasCallback {
		return firstErr
	}
	discoveredEPs, dErr := e.discoverArtifacts(reqCtx, rawURL, resp.Header.Get("Content-Type"), body, gate)
	recordErr(dErr)
	if len(techs) > 0 || len(discoveredEPs) > 0 {
		e.onEnrichedMu.RLock()
		cb := e.onEnriched
		e.onEnrichedMu.RUnlock()
		if cb != nil {
			cb(EnrichedEvent{
				AssetID:      id,
				URL:          rawURL,
				Host:         host,
				Technologies: append([]string(nil), techs...),
				Endpoints:    discoveredEPs,
			})
		}
	}
	return firstErr
}

func (e *Engine) effectiveTimeout() time.Duration {
	if e != nil && e.timeout > 0 {
		return e.timeout
	}
	return defaultHTTPTimeout
}

func applyOpsecHeaders(req *http.Request, host string) {
	prof := opsec.ActiveProfileForTarget(0, host)
	hdrs := opsec.BrowserHeadersForProfile(prof)
	for k, vals := range hdrs {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", opsec.DefaultUserAgent)
	}
}

func (e *Engine) discoverArtifacts(ctx context.Context, baseRawURL, contentType string, body []byte, gate func(string) bool) ([]EnrichedEndpoint, error) {
	baseU, err := url.Parse(baseRawURL)
	if err != nil || baseU.Scheme == "" || baseU.Host == "" {
		return nil, nil
	}
	var firstErr error
	var discoveredList []EnrichedEndpoint
	recordedEP := map[string]bool{}
	recordEndpoint := func(epURL, method string) {
		if epURL == "" || method == "" {
			return
		}
		k := method + " " + epURL
		if !recordedEP[k] {
			recordedEP[k] = true
			discoveredList = append(discoveredList, EnrichedEndpoint{URL: epURL, Method: method})
		}
		if e.as == nil {
			return
		}
		_, uerr := e.as.UpsertEndpoint(db.UpsertEndpointReq{
			URL:    epURL,
			Method: method,
		})
		if uerr != nil && firstErr == nil {
			firstErr = uerr
		}
	}

	// If this response itself is an OpenAPI/Swagger JSON document, extract its paths directly.
	if strings.Contains(strings.ToLower(contentType), "json") || bytesLookLikeOpenAPI(body) {
		for _, ep := range extractOpenAPIEndpoints(baseU, body) {
			recordEndpoint(ep.url, ep.method)
		}
	}

	// Extract JS chunk URLs, OpenAPI spec links, and inline API routes from HTML/JS.
	discovered := 0
	seen := map[string]bool{}
	addEndpoint := func(rawRef, method string) {
		if discovered >= maxDiscoveredURLs {
			return
		}
		refU, perr := baseU.Parse(strings.TrimSpace(rawRef))
		if perr != nil || (refU.Scheme != "http" && refU.Scheme != "https") {
			return
		}
		if !strings.EqualFold(refU.Host, baseU.Host) {
			return
		}
		refU.Fragment = ""
		full := refU.String()
		k := method + " " + full
		if seen[k] {
			return
		}
		seen[k] = true
		discovered++
		recordEndpoint(full, method)
	}

	var jsURLs []string
	for _, m := range reScript.FindAllSubmatch(body, 24) {
		src := strings.TrimSpace(string(m[1]))
		if src == "" {
			continue
		}
		addEndpoint(src, http.MethodGet)
		if len(jsURLs) < 6 {
			if refU, perr := baseU.Parse(src); perr == nil && strings.EqualFold(refU.Host, baseU.Host) {
				jsURLs = append(jsURLs, refU.String())
			}
		}
	}
	var specURLs []string
	for _, m := range reOpenAPI.FindAllSubmatch(body, 8) {
		specRef := strings.TrimSpace(string(m[1]))
		if specRef == "" {
			continue
		}
		addEndpoint(specRef, http.MethodGet)
		if len(specURLs) < 3 {
			if refU, perr := baseU.Parse(specRef); perr == nil && strings.EqualFold(refU.Host, baseU.Host) {
				specURLs = append(specURLs, refU.String())
			}
		}
	}
	for _, m := range reJSRoute.FindAllSubmatch(body, 32) {
		addEndpoint(string(m[1]), http.MethodGet)
	}

	// On root/landing URLs, fetch robots.txt & sitemap.xml once per host cooldown.
	if baseU.Path == "" || baseU.Path == "/" {
		origin := baseU.Scheme + "://" + baseU.Host
		if e.aux.acquire("robots:" + origin) {
			if rb := e.fetchAux(ctx, origin+"/robots.txt", gate); len(rb) > 0 {
				paths, sitemaps := parseRobotsTxt(rb)
				for _, p := range paths {
					addEndpoint(p, http.MethodGet)
				}
				for i, sm := range sitemaps {
					if i >= 2 {
						break
					}
					if smBody := e.fetchAux(ctx, sm, gate); len(smBody) > 0 {
						for _, loc := range parseSitemapXML(smBody) {
							addEndpoint(loc, http.MethodGet)
						}
					}
				}
			}
		}
		if e.aux.acquire("sitemap:" + origin) {
			if smBody := e.fetchAux(ctx, origin+"/sitemap.xml", gate); len(smBody) > 0 {
				for _, loc := range parseSitemapXML(smBody) {
					addEndpoint(loc, http.MethodGet)
				}
			}
		}
	}

	// Fetch discovered JS chunks / OpenAPI specs (bounded, same-origin, aux-cooled).
	for _, jsURL := range jsURLs {
		if !e.aux.acquire("js:" + jsURL) {
			continue
		}
		if jb := e.fetchAux(ctx, jsURL, gate); len(jb) > 0 {
			for _, m := range reJSRoute.FindAllSubmatch(jb, 24) {
				addEndpoint(string(m[1]), http.MethodGet)
			}
			for _, m := range reOpenAPI.FindAllSubmatch(jb, 4) {
				addEndpoint(string(m[1]), http.MethodGet)
			}
		}
	}
	for _, specURL := range specURLs {
		if !e.aux.acquire("openapi:" + specURL) {
			continue
		}
		if sb := e.fetchAux(ctx, specURL, gate); len(sb) > 0 {
			for _, ep := range extractOpenAPIEndpoints(baseU, sb) {
				recordEndpoint(ep.url, ep.method)
			}
		}
	}
	return discoveredList, firstErr
}

func (e *Engine) fetchAux(ctx context.Context, targetURL string, gate func(string) bool) []byte {
	allowed, gateAuth := e.allowsURLWithJobGate(targetURL, gate)
	if !allowed {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(withGateAuthorized(ctx, gateAuth), e.effectiveTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil
	}
	applyOpsecHeaders(req, hostOf(targetURL))
	e.gateMu.RLock()
	cli := e.client
	e.gateMu.RUnlock()
	if cli == nil {
		return nil
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAuxBodyBytes))
	if err != nil {
		return nil
	}
	return b
}

func parseRobotsTxt(body []byte) (paths, sitemaps []string) {
	for _, line := range strings.Split(string(body), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		switch {
		case strings.HasPrefix(low, "disallow:"):
			p := strings.TrimSpace(line[len("disallow:"):])
			if strings.HasPrefix(p, "/") && len(p) > 1 {
				paths = append(paths, strings.TrimSuffix(p, "*"))
			}
		case strings.HasPrefix(low, "allow:"):
			p := strings.TrimSpace(line[len("allow:"):])
			if strings.HasPrefix(p, "/") && len(p) > 1 {
				paths = append(paths, strings.TrimSuffix(p, "*"))
			}
		case strings.HasPrefix(low, "sitemap:"):
			u := strings.TrimSpace(line[len("sitemap:"):])
			if strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://") {
				sitemaps = append(sitemaps, u)
			}
		}
	}
	return paths, sitemaps
}

func parseSitemapXML(body []byte) []string {
	var out []string
	for _, m := range reXMLLoc.FindAllSubmatch(body, maxDiscoveredURLs) {
		loc := strings.TrimSpace(html.UnescapeString(string(m[1])))
		if loc != "" {
			out = append(out, loc)
		}
	}
	return out
}

type discoveredEP struct {
	url    string
	method string
}

func bytesLookLikeOpenAPI(b []byte) bool {
	s := string(b)
	return (strings.Contains(s, `"openapi"`) || strings.Contains(s, `"swagger"`)) && strings.Contains(s, `"paths"`)
}

func extractOpenAPIEndpoints(baseU *url.URL, body []byte) []discoveredEP {
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if json.Unmarshal(body, &doc) != nil || len(doc.Paths) == 0 {
		return nil
	}
	var out []discoveredEP
	for p, methods := range doc.Paths {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		refU, err := baseU.Parse(p)
		if err != nil {
			continue
		}
		for m := range methods {
			up := strings.ToUpper(strings.TrimSpace(m))
			switch up {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				out = append(out, discoveredEP{url: refU.String(), method: up})
				if len(out) >= maxDiscoveredURLs {
					return out
				}
			}
		}
	}
	return out
}

func extractMetaGenerator(body []byte) string {
	if m := reMetaGenA.FindSubmatch(body); m != nil {
		return strings.TrimSpace(html.UnescapeString(string(m[1])))
	}
	if m := reMetaGenB.FindSubmatch(body); m != nil {
		return strings.TrimSpace(html.UnescapeString(string(m[1])))
	}
	return ""
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func isBlank(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case float64:
		return x == 0
	case int:
		return x == 0
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
