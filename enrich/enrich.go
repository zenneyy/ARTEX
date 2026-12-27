// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in docs/资产模型与自动关联设计.md §5: an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2).
package enrich

import (
	"crypto/tls"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"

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

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as        *db.AssetStore
	resolv    *dnsx.DNSX
	client    *http.Client
	proxyFn   func() string
	verifyTLS bool
	gateMu    sync.RWMutex
	gate      func(rawURL string) bool

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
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
	e := &Engine{
		as:      as,
		resolv:  resolv,
		proxyFn: proxy,
		client:  buildClient(proxy, false),
		jobs:    make(chan job, queueSize),
		closed:  make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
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

// SetVerifyTLS updates TLS certificate verification behavior for subsequent HTTP enrichment requests.
func (e *Engine) SetVerifyTLS(verify bool) {
	if e == nil {
		return
	}
	e.gateMu.Lock()
	e.verifyTLS = verify
	e.client = buildClient(e.proxyFn, verify)
	e.gateMu.Unlock()
}

func (e *Engine) allowsURL(rawURL string) bool {
	if e == nil {
		return false
	}
	e.gateMu.RLock()
	fn := e.gate
	e.gateMu.RUnlock()
	if fn != nil {
		return fn(rawURL)
	}
	return isSafePublicURL(rawURL)
}

func isSafePublicURL(rawURL string) bool {
	if os.Getenv("ARTEX_ALLOW_PRIVATE_LAB") == "1" {
		return true
	}
	h := hostOf(rawURL)
	if h == "" {
		return false
	}
	low := strings.ToLower(h)
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || low == "metadata.google.internal" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return !isDisallowedIP(ip)
	}
	ips, err := net.LookupIP(h)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if isDisallowedIP(ip) {
			return false
		}
	}
	return true
}

func isDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live).
func buildClient(proxy func() string, verifyTLS bool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !verifyTLS},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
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
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{kind: jobDNS, id: id, arg: host}) }

// ResolveDomainWithGate enqueues DNS resolution bounded by an additional per-task scope/policy gate.
func (e *Engine) ResolveDomainWithGate(id int64, host string, gate func(rawURL string) bool) {
	e.enqueue(job{kind: jobDNS, id: id, arg: host, gate: gate})
}

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
func (e *Engine) ProbeSite(id int64, rawURL string) { e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL}) }

// ProbeSiteWithGate enqueues an HTTP probe bounded by a per-task scope, ProgramProfile, and Stealth gate.
func (e *Engine) ProbeSiteWithGate(id int64, rawURL string, gate func(rawURL string) bool) {
	e.enqueue(job{kind: jobHTTP, id: id, arg: rawURL, gate: gate})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] 队列已满，丢弃任务 kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNSWithGate(j.id, j.arg, j.gate)
			case jobHTTP:
				e.doHTTPWithGate(j.id, j.arg, j.gate)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	e.doDNSWithGate(id, host, nil)
}

func (e *Engine) doDNSWithGate(id int64, host string, gate func(rawURL string) bool) {
	target := "https://" + strings.TrimSpace(host)
	if e.resolv == nil || !e.allowsURL(target) || (gate != nil && !gate(target)) {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	if e.as == nil {
		return
	}
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(id int64, rawURL string) {
	e.doHTTPWithGate(id, rawURL, nil)
}

func (e *Engine) doHTTPWithGate(id int64, rawURL string, gate func(rawURL string) bool) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	if !e.allowsURL(rawURL) || (gate != nil && !gate(rawURL)) {
		log.Printf("[enrich] RoE/SSRF 闸门拦截 HTTP 探测: %s", rawURL)
		return
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", opsec.DefaultUserAgent)
	e.gateMu.RLock()
	cli := e.client
	e.gateMu.RUnlock()
	resp, err := cli.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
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
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		if cert.Subject.CommonName != "" {
			addTech("TLS-CN:" + cert.Subject.CommonName)
		}
		for _, san := range cert.DNSNames {
			if san != "" && len(san) <= 128 && e.as != nil {
				_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
					Domain:      san,
					RecordType:  "TLS_SAN",
					RecordValue: []string{cert.Issuer.CommonName},
				})
			}
		}
	}

	if e.as != nil {
		_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           rawURL,
			Technologies:  techs,
			StatusCode:    &statusCode,
			ContentLength: &bodyLen,
			PageTitle:     title,
		})
	}
}

var reMetaGen = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,120})["']`)

func extractMetaGenerator(body []byte) string {
	m := reMetaGen.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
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
