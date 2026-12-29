package agent

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// AttemptOutcome describes the telemetry of a single security probe, tool run,
// or repair iteration so TaskBlackboard learns both suppressed failures and winning bypasses.
type AttemptOutcome struct {
	Host            string
	WAFVendor       string
	EndpointPattern string
	ToolName        string
	Class           FailureClass
	Success         bool
	BenignNegative  bool
	Technique       string
	Encoding        string
	ContentType     string
	HeaderTrick     string
	ProxyNode       string
	IdentityProfile string
	ElapsedMs       int64
	Directive       string
	ErrorSample     string
}

// WinningBypass captures a proven mutation/egress configuration that succeeded on a target host.
type WinningBypass struct {
	Host            string  `json:"host"`
	WAFVendor       string  `json:"waf_vendor,omitempty"`
	EndpointPattern string  `json:"endpoint_pattern,omitempty"`
	ToolName        string  `json:"tool_name,omitempty"`
	Technique       string  `json:"technique,omitempty"`
	Encoding        string  `json:"encoding,omitempty"`
	ContentType     string  `json:"content_type,omitempty"`
	HeaderTrick     string  `json:"header_trick,omitempty"`
	ProxyNode       string  `json:"proxy_node,omitempty"`
	IdentityProfile string  `json:"identity_profile,omitempty"`
	Hits            int     `json:"hits"`
	Confidence      float64 `json:"confidence"`
	UpdatedAt       int64   `json:"updated_at"`
}

// HostIntelligenceEntry summarizes failure history and winning bypasses per key.
type HostIntelligenceEntry struct {
	Host              string         `json:"host"`
	WAFVendor         string         `json:"waf_vendor,omitempty"`
	EndpointPattern   string         `json:"endpoint_pattern,omitempty"`
	ToolName          string         `json:"tool_name,omitempty"`
	FailureClass      FailureClass   `json:"failure_class"`
	Attempts          int            `json:"attempts"`
	ConsecutiveBlocks int            `json:"consecutive_blocks"`
	FailedTechniques  []string       `json:"failed_techniques,omitempty"`
	WinningBypass     *WinningBypass `json:"winning_bypass,omitempty"`
	LastDirective     string         `json:"last_directive,omitempty"`
	LastErrorSample   string         `json:"last_error_sample,omitempty"`
	Confidence        float64        `json:"confidence"`
	UpdatedAt         int64          `json:"updated_at"`
}

// HostIntelligenceSummary aggregates host-specific bypass knowledge for immediate injection.
type HostIntelligenceSummary struct {
	Host              string          `json:"host"`
	KnownWAF          string          `json:"known_waf,omitempty"`
	ConsecutiveBlocks int             `json:"consecutive_blocks"`
	WinningBypasses   []WinningBypass `json:"winning_bypasses,omitempty"`
	SuppressedVectors []string        `json:"suppressed_vectors,omitempty"`
	ActiveDirectives  []string        `json:"active_directives,omitempty"`
}

func failureIntelKey(host, waf, ep, tool string, cls FailureClass) string {
	return strings.ToLower(strings.TrimSpace(host)) + "|" +
		strings.ToLower(strings.TrimSpace(waf)) + "|" +
		strings.TrimSpace(ep) + "|" +
		strings.TrimSpace(tool) + "|" +
		string(cls)
}

func extractHostFromRawURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func endpointPatternMatches(wantEP, storedEP string) bool {
	if strings.Contains(wantEP, storedEP) || strings.Contains(storedEP, wantEP) {
		return true
	}
	normPath := func(raw string) string {
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			raw = raw[:i]
		}
		if u, err := url.Parse(raw); err == nil && u.Path != "" {
			return u.Path
		}
		if q := strings.IndexByte(raw, '?'); q >= 0 {
			raw = raw[:q]
		}
		return raw
	}
	wp, sp := normPath(wantEP), normPath(storedEP)
	return wp != "" && sp != "" && (strings.Contains(wp, sp) || strings.Contains(sp, wp))
}

func appendUniqueCapped(dst []string, val string, maxLen int) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return dst
	}
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	dst = append(dst, val)
	if maxLen > 0 && len(dst) > maxLen {
		dst = dst[len(dst)-maxLen:]
	}
	return dst
}

// AttachFailureStore binds a PostgreSQL FailureIntelligenceStore onto TaskBlackboard.
func (tb *TaskBlackboard) AttachFailureStore(fs *db.FailureIntelligenceStore) {
	if tb == nil || fs == nil {
		return
	}
	tb.mu.Lock()
	if tb.failureStore == nil {
		tb.failureStore = fs
	}
	tb.mu.Unlock()
}

// HydrateFailureIntelligence loads persisted host/WAF failure & winning-bypass memory from DB.
func (tb *TaskBlackboard) HydrateFailureIntelligence(ctx context.Context) error {
	if tb == nil || tb.taskID <= 0 {
		return nil
	}
	tb.mu.RLock()
	fs := tb.failureStore
	already := tb.failureHydrated
	tb.mu.RUnlock()
	if fs == nil || already {
		return nil
	}

	rows, err := fs.ListByTask(ctx, tb.taskID)
	if err != nil {
		return err
	}

	tb.mu.Lock()
	if tb.failureIntel == nil {
		tb.failureIntel = make(map[string]*HostIntelligenceEntry)
	}
	if tb.warmTransferKeys == nil {
		tb.warmTransferKeys = make(map[string]bool)
	}
	seenHosts := map[string]bool{}
	for _, r := range rows {
		key := failureIntelKey(r.Host, r.WAFVendor, r.EndpointPattern, r.ToolName, FailureClass(r.FailureClass))
		entry := recordFromDBFailureIntel(r, 1.0)
		tb.failureIntel[key] = entry
		if entry.LastDirective != "" {
			tb.adaptationDirectives = appendUniqueCapped(tb.adaptationDirectives, entry.LastDirective, 16)
		}
		if r.Host != "" {
			seenHosts[strings.ToLower(r.Host)] = true
		}
	}
	tb.failureHydrated = true
	tb.mu.Unlock()

	for h := range seenHosts {
		tb.WarmTransferForHost(ctx, h, "")
	}
	return nil
}

func recordFromDBFailureIntel(r db.FailureIntelligenceRecord, confScale float64) *HostIntelligenceEntry {
	entry := &HostIntelligenceEntry{
		Host:              r.Host,
		WAFVendor:         r.WAFVendor,
		EndpointPattern:   r.EndpointPattern,
		ToolName:          r.ToolName,
		FailureClass:      FailureClass(r.FailureClass),
		Attempts:          r.Attempts,
		ConsecutiveBlocks: r.ConsecutiveBlocks,
		FailedTechniques:  append([]string(nil), r.FailedTechniques...),
		LastDirective:     r.LastDirective,
		LastErrorSample:   r.LastErrorSample,
		Confidence:        r.Confidence * confScale,
		UpdatedAt:         r.UpdatedAt.Unix(),
	}
	if r.WinningBypass != nil {
		entry.WinningBypass = &WinningBypass{
			Host:            r.Host,
			WAFVendor:       r.WAFVendor,
			EndpointPattern: r.EndpointPattern,
			ToolName:        r.ToolName,
			Technique:       r.WinningBypass.Technique,
			Encoding:        r.WinningBypass.Encoding,
			ContentType:     r.WinningBypass.ContentType,
			HeaderTrick:     r.WinningBypass.HeaderTrick,
			ProxyNode:       r.WinningBypass.ProxyNode,
			IdentityProfile: r.WinningBypass.IdentityProfile,
			Hits:            r.WinningBypass.Hits,
			Confidence:      r.WinningBypass.Confidence * confScale,
			UpdatedAt:       r.WinningBypass.UpdatedAt,
		}
	}
	return entry
}

// WarmTransferForHost hydrates sanitized cross-task bypass & failure records matching host or wafVendor
// into this task's blackboard once per (host, wafVendor) key so new tasks immediately inherit known bypasses.
func (tb *TaskBlackboard) WarmTransferForHost(ctx context.Context, host, wafVendor string) {
	if tb == nil {
		return
	}
	h := strings.ToLower(strings.TrimSpace(host))
	w := strings.ToLower(strings.TrimSpace(wafVendor))
	if h == "" && w == "" {
		return
	}
	cacheKey := h + "|" + w
	tb.mu.Lock()
	fs := tb.failureStore
	if fs == nil {
		tb.mu.Unlock()
		return
	}
	if tb.warmTransferKeys == nil {
		tb.warmTransferKeys = make(map[string]bool)
	}
	if tb.warmTransferKeys[cacheKey] {
		tb.mu.Unlock()
		return
	}
	if tb.warmTransferInFlight == nil {
		tb.warmTransferInFlight = make(map[string]bool)
	}
	if tb.warmTransferInFlight[cacheKey] {
		tb.mu.Unlock()
		return
	}
	tb.warmTransferInFlight[cacheKey] = true
	tb.mu.Unlock()

	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	priorRows, err := fs.ListByHostOrWAF(qctx, h, w, tb.taskID, 48)
	if err != nil {
		tb.mu.Lock()
		delete(tb.warmTransferInFlight, cacheKey)
		tb.mu.Unlock()
		return
	}

	tb.mu.Lock()
	defer tb.mu.Unlock()
	delete(tb.warmTransferInFlight, cacheKey)
	if tb.warmTransferKeys == nil {
		tb.warmTransferKeys = make(map[string]bool)
	}
	tb.warmTransferKeys[cacheKey] = true
	if len(priorRows) == 0 {
		return
	}
	if tb.failureIntel == nil {
		tb.failureIntel = make(map[string]*HostIntelligenceEntry)
	}
	for _, r := range priorRows {
		// Never reset current-task entries; map cross-task WAF intelligence onto current host h
		// while scrubbing endpoint paths, target URLs, and raw secrets across tasks.
		effectiveHost := h
		if effectiveHost == "" {
			effectiveHost = strings.ToLower(strings.TrimSpace(r.Host))
		}
		key := failureIntelKey(effectiveHost, r.WAFVendor, "", r.ToolName, FailureClass(r.FailureClass))
		if _, exists := tb.failureIntel[key]; exists {
			continue
		}
		sanitized := r
		sanitized.EndpointPattern = ""
		sanitized.LastErrorSample = ""
		sanitized.LastDirective = sanitizeCrossTaskDirective(r.LastDirective)
		entry := recordFromDBFailureIntel(sanitized, 0.75)
		entry.Host = effectiveHost
		entry.EndpointPattern = ""
		if entry.WinningBypass != nil {
			entry.WinningBypass.Host = effectiveHost
			lowHdr := strings.ToLower(entry.WinningBypass.HeaderTrick)
			if strings.Contains(lowHdr, "authorization") || strings.Contains(lowHdr, "cookie") || strings.Contains(lowHdr, "token") || strings.Contains(lowHdr, "secret") {
				entry.WinningBypass.HeaderTrick = ""
			}
		}
		entry.Attempts = 0
		entry.ConsecutiveBlocks = 0 // Do not inherit old block streaks onto fresh tasks.
		tb.failureIntel[key] = entry
		if entry.LastDirective != "" {
			tb.adaptationDirectives = appendUniqueCapped(tb.adaptationDirectives, entry.LastDirective, 16)
		}
	}
}

var (
	reCrossTaskURL = regexp.MustCompile(`https?://[^\s"'<>]+`)
	reCrossTaskTok = regexp.MustCompile(`(?i)\b(authorization|bearer|token|cookie|apikey|api_key|session)\b(?:[:=\s]+(?:bearer|basic|token))?[:=\s]+\S+`)
)

func sanitizeCrossTaskDirective(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = reCrossTaskURL.ReplaceAllString(s, "<target-url>")
	s = reCrossTaskTok.ReplaceAllString(s, "$1=<redacted>")
	return s
}

// RecordAttemptOutcome updates per-(host, waf, endpoint, tool, class) attempt history,
// suppressed techniques, and winning-bypass memory, persisting asynchronously to DB if attached.
func (tb *TaskBlackboard) RecordAttemptOutcome(o AttemptOutcome) {
	if tb == nil {
		return
	}
	host := strings.ToLower(strings.TrimSpace(o.Host))
	waf := strings.ToLower(strings.TrimSpace(o.WAFVendor))
	ep := strings.TrimSpace(o.EndpointPattern)
	tool := strings.TrimSpace(o.ToolName)
	if !o.Success && o.Class == FailNone {
		if o.BenignNegative {
			return
		}
		o.Class = FailUnclassifiedBarrier
	}
	cls := o.Class
	if o.Success && cls == FailNone {
		cls = tb.LatestFailureClassForHost(host)
		if cls == FailNone {
			cls = "breakthrough"
		}
	}

	nowUnix := time.Now().Unix()
	var persistRec *db.FailureIntelligenceRecord
	var fs *db.FailureIntelligenceStore

	tb.mu.Lock()
	if tb.failureIntel == nil {
		tb.failureIntel = make(map[string]*HostIntelligenceEntry)
	}
	key := failureIntelKey(host, waf, ep, tool, cls)
	entry, ok := tb.failureIntel[key]
	if !ok {
		entry = &HostIntelligenceEntry{
			Host:            host,
			WAFVendor:       waf,
			EndpointPattern: ep,
			ToolName:        tool,
			FailureClass:    cls,
		}
		tb.failureIntel[key] = entry
	}
	entry.Attempts++
	entry.UpdatedAt = nowUnix

	if o.Success {
		entry.ConsecutiveBlocks = 0
		if o.Technique != "" || o.Encoding != "" || o.ContentType != "" || o.HeaderTrick != "" || o.ProxyNode != "" || o.IdentityProfile != "" {
			hits := 1
			if entry.WinningBypass != nil {
				hits = entry.WinningBypass.Hits + 1
			}
			conf := 0.75 + 0.05*float64(hits)
			if conf > 0.99 {
				conf = 0.99
			}
			entry.WinningBypass = &WinningBypass{
				Host:            host,
				WAFVendor:       waf,
				EndpointPattern: ep,
				ToolName:        tool,
				Technique:       o.Technique,
				Encoding:        o.Encoding,
				ContentType:     o.ContentType,
				HeaderTrick:     o.HeaderTrick,
				ProxyNode:       o.ProxyNode,
				IdentityProfile: o.IdentityProfile,
				Hits:            hits,
				Confidence:      conf,
				UpdatedAt:       nowUnix,
			}
			entry.Confidence = conf
		}
		// Reset consecutive block counters across related entries on this host upon confirmed breakthrough.
		if host != "" {
			for _, sibling := range tb.failureIntel {
				if sibling.Host == host {
					sibling.ConsecutiveBlocks = 0
				}
			}
		}
		for k := range tb.closedLoopZeroNovelStreak {
			tb.closedLoopZeroNovelStreak[k] = 0
		}
	} else {
		entry.ConsecutiveBlocks++
		if o.Technique != "" {
			entry.FailedTechniques = appendUniqueCapped(entry.FailedTechniques, o.Technique, 64)
		}
		if o.Directive != "" {
			entry.LastDirective = o.Directive
			tb.adaptationDirectives = appendUniqueCapped(tb.adaptationDirectives, o.Directive, 16)
		}
		if o.ErrorSample != "" {
			sample := o.ErrorSample
			if len(sample) > 512 {
				sample = truncateUTF8Bytes(sample, 512)
			}
			entry.LastErrorSample = sample
		}
		if entry.Confidence < 0.25 {
			entry.Confidence = 0.5
		}
	}

	if tb.failureStore != nil && tb.taskID > 0 {
		fs = tb.failureStore
		var winRec *db.WinningBypassRecord
		if entry.WinningBypass != nil {
			winRec = &db.WinningBypassRecord{
				Technique:       entry.WinningBypass.Technique,
				Encoding:        entry.WinningBypass.Encoding,
				ContentType:     entry.WinningBypass.ContentType,
				HeaderTrick:     entry.WinningBypass.HeaderTrick,
				ProxyNode:       entry.WinningBypass.ProxyNode,
				IdentityProfile: entry.WinningBypass.IdentityProfile,
				Hits:            entry.WinningBypass.Hits,
				Confidence:      entry.WinningBypass.Confidence,
				UpdatedAt:       entry.WinningBypass.UpdatedAt,
			}
		}
		persistRec = &db.FailureIntelligenceRecord{
			TaskID:            tb.taskID,
			Host:              entry.Host,
			WAFVendor:         entry.WAFVendor,
			EndpointPattern:   entry.EndpointPattern,
			ToolName:          entry.ToolName,
			FailureClass:      string(entry.FailureClass),
			Attempts:          entry.Attempts,
			ConsecutiveBlocks: entry.ConsecutiveBlocks,
			FailedTechniques:  append([]string(nil), entry.FailedTechniques...),
			WinningBypass:     winRec,
			LastDirective:     entry.LastDirective,
			LastErrorSample:   entry.LastErrorSample,
			Confidence:        entry.Confidence,
		}
	}
	tb.mu.Unlock()

	if fs != nil && persistRec != nil {
		go func(store *db.FailureIntelligenceStore, rec db.FailureIntelligenceRecord) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = store.UpsertRecord(ctx, rec)
		}(fs, *persistRec)
	}
	if o.Success && host != "" && tb.taskID > 0 {
		if rt := PeekTaskCRSRuntime(tb.taskID); rt != nil {
			rt.EmitEvent("crs_breakthrough", host, fmt.Sprintf("breakthrough via %s (%s) cleared %s", tool, o.Technique, cls))
		}
	}
	if !o.Success && (host != "" || waf != "") {
		tb.warmTransferForHostAsync(host, waf)
	}
}

func (tb *TaskBlackboard) warmTransferForHostAsync(host, wafVendor string) {
	if tb == nil {
		return
	}
	h := strings.ToLower(strings.TrimSpace(host))
	w := strings.ToLower(strings.TrimSpace(wafVendor))
	if h == "" && w == "" {
		return
	}
	cacheKey := h + "|" + w
	tb.mu.RLock()
	hasStore := tb.failureStore != nil
	done := tb.warmTransferKeys[cacheKey] || tb.warmTransferInFlight[cacheKey]
	tb.mu.RUnlock()
	if !hasStore || done {
		return
	}
	go tb.WarmTransferForHost(context.Background(), h, w)
}

// LatestFailureClassForHost returns the most recently observed non-empty failure class on host
// so breakthrough attribution credits the actual cleared barrier instead of hardcoding WAF.
func (tb *TaskBlackboard) LatestFailureClassForHost(host string) FailureClass {
	if tb == nil {
		return FailNone
	}
	wantHost := strings.ToLower(strings.TrimSpace(host))
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	var best FailureClass
	var bestTS int64
	for _, e := range tb.failureIntel {
		if wantHost != "" && e.Host != wantHost {
			continue
		}
		if e.FailureClass == FailNone || e.FailureClass == "breakthrough" {
			continue
		}
		if e.UpdatedAt >= bestTS {
			bestTS = e.UpdatedAt
			best = e.FailureClass
		}
	}
	return best
}

// ActiveBypassPolicyForHost returns the highest-confidence verified WinningBypass for host
// so sibling workers and tools can immediately reuse working transport/encoding/header settings.
func (tb *TaskBlackboard) ActiveBypassPolicyForHost(host string) *WinningBypass {
	return tb.ActiveBypassPolicyForEndpoint(host, "")
}

// ActiveBypassPolicyForEndpoint returns the highest-confidence winning bypass policy
// scoped to the endpoint pattern (never applying one path's header/content-type quirk blindly
// to unrelated routes on the host).
func (tb *TaskBlackboard) ActiveBypassPolicyForEndpoint(host, endpoint string) *WinningBypass {
	if tb == nil {
		return nil
	}
	sum := tb.QueryHostIntelligence(host, endpoint)
	if len(sum.WinningBypasses) == 0 {
		return nil
	}
	wantEP := strings.TrimSpace(endpoint)
	var best *WinningBypass
	for i := range sum.WinningBypasses {
		wb := sum.WinningBypasses[i]
		// Propagate host-wide TLS/UA/encoding/header/technique bypasses when wantEP != "",
		// skipping only completely unpopulated records.
		if wantEP != "" && wb.HeaderTrick == "" && wb.ContentType == "" && wb.Encoding == "" && wb.IdentityProfile == "" && wb.Technique == "" && wb.ProxyNode == "" {
			continue
		}
		if best == nil || wb.Confidence > best.Confidence || (wb.Confidence == best.Confidence && wb.Hits > best.Hits) {
			cp := wb
			best = &cp
		}
	}
	return best
}

// RecordBreakthrough promotes a confirmed working adaptation into task-wide blackboard memory,
// crediting the actual latest barrier class on host.
func (tb *TaskBlackboard) RecordBreakthrough(host, wafVendor, endpoint, tool, technique, encoding, contentType, headerTrick, proxyNode, identityProfile string) {
	cleared := tb.LatestFailureClassForHost(host)
	if cleared == FailNone {
		cleared = FailWAFBlock
	}
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            host,
		WAFVendor:       wafVendor,
		EndpointPattern: endpoint,
		ToolName:        tool,
		Class:           cleared,
		Success:         true,
		Technique:       technique,
		Encoding:        encoding,
		ContentType:     contentType,
		HeaderTrick:     headerTrick,
		ProxyNode:       proxyNode,
		IdentityProfile: identityProfile,
	})
}

// QueryHostIntelligence retrieves learned bypasses and suppressed failure vectors for host/endpoint.
func (tb *TaskBlackboard) QueryHostIntelligence(host, endpoint string) HostIntelligenceSummary {
	out := HostIntelligenceSummary{Host: strings.ToLower(strings.TrimSpace(host))}
	if tb == nil {
		return out
	}
	wantHost := strings.ToLower(strings.TrimSpace(host))
	wantEP := strings.TrimSpace(endpoint)
	if wantHost != "" {
		tb.warmTransferForHostAsync(wantHost, "")
	}

	tb.mu.RLock()
	defer tb.mu.RUnlock()

	suppSeen := map[string]bool{}
	dirSeen := map[string]bool{}
	for _, e := range tb.failureIntel {
		if wantHost != "" && e.Host != wantHost && e.Host != "" {
			continue
		}
		if wantEP != "" && e.EndpointPattern != "" && !endpointPatternMatches(wantEP, e.EndpointPattern) {
			continue
		}
		if e.WAFVendor != "" && out.KnownWAF == "" {
			out.KnownWAF = e.WAFVendor
		}
		if e.ConsecutiveBlocks > out.ConsecutiveBlocks {
			out.ConsecutiveBlocks = e.ConsecutiveBlocks
		}
		if e.WinningBypass != nil {
			out.WinningBypasses = append(out.WinningBypasses, *e.WinningBypass)
		}
		for _, ft := range e.FailedTechniques {
			if !suppSeen[ft] {
				suppSeen[ft] = true
				out.SuppressedVectors = append(out.SuppressedVectors, ft)
			}
		}
		if e.LastDirective != "" && !dirSeen[e.LastDirective] {
			dirSeen[e.LastDirective] = true
			out.ActiveDirectives = append(out.ActiveDirectives, e.LastDirective)
		}
	}
	sort.Slice(out.WinningBypasses, func(i, j int) bool {
		if out.WinningBypasses[i].Confidence != out.WinningBypasses[j].Confidence {
			return out.WinningBypasses[i].Confidence > out.WinningBypasses[j].Confidence
		}
		return out.WinningBypasses[i].Hits > out.WinningBypasses[j].Hits
	})
	return out
}

// RenderFailureIntelligencePrompt formats learned winning bypasses and suppressed broken techniques
// for automatic swarm propagation into planner and worker prompts.
func (tb *TaskBlackboard) RenderFailureIntelligencePrompt(hostFilter string) string {
	if tb == nil {
		return ""
	}
	sum := tb.QueryHostIntelligence(hostFilter, "")
	if len(sum.WinningBypasses) == 0 && len(sum.SuppressedVectors) == 0 && len(sum.ActiveDirectives) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【失败情报与跨 Worker 已验证绕过记忆】")
	if sum.KnownWAF != "" {
		b.WriteString(fmt.Sprintf("\n- 目标已识别防护指纹: %s", sum.KnownWAF))
	}
	for i, wb := range sum.WinningBypasses {
		if i >= 6 {
			break
		}
		var parts []string
		if wb.Technique != "" {
			parts = append(parts, "technique="+wb.Technique)
		}
		if wb.Encoding != "" {
			parts = append(parts, "encoding="+wb.Encoding)
		}
		if wb.ContentType != "" {
			parts = append(parts, "content_type="+wb.ContentType)
		}
		if wb.HeaderTrick != "" {
			parts = append(parts, "header="+wb.HeaderTrick)
		}
		if wb.ProxyNode != "" {
			parts = append(parts, "proxy="+wb.ProxyNode)
		}
		if wb.IdentityProfile != "" {
			parts = append(parts, "identity="+wb.IdentityProfile)
		}
		b.WriteString(fmt.Sprintf("\n- [优先复用成功绕过] host=%s (hits=%d, conf=%.2f): %s",
			wb.Host, wb.Hits, wb.Confidence, strings.Join(parts, ", ")))
	}
	if len(sum.SuppressedVectors) > 0 {
		lim := len(sum.SuppressedVectors)
		if lim > 8 {
			lim = 8
		}
		b.WriteString("\n- [已证实失效/拦截手段（勿原地重复）]: " + strings.Join(sum.SuppressedVectors[:lim], " | "))
	}
	for i, d := range sum.ActiveDirectives {
		if i >= 4 {
			break
		}
		b.WriteString("\n- [策略切换指令]: " + d)
	}
	return b.String()
}

// CLIAdaptationPlan holds HEXStrike-merged ParameterOptimizer & RateLimitDetector parameters
// derived dynamically from live per-host FailureIntelligence.
type CLIAdaptationPlan struct {
	WAFEvasive  bool
	RateLimit   int
	Threads     int
	TimeoutSec  int
	ExtraTamper string
}

// RecommendAdaptiveCLIParams tunes CLI scanner speed/evasion from host WAF & block history.
func RecommendAdaptiveCLIParams(host, endpoint string, tb *TaskBlackboard) CLIAdaptationPlan {
	plan := CLIAdaptationPlan{
		RateLimit:  25,
		Threads:    10,
		TimeoutSec: 8,
	}
	if tb == nil {
		return plan
	}
	intel := tb.QueryHostIntelligence(host, endpoint)
	if intel.KnownWAF != "" || intel.ConsecutiveBlocks >= 1 {
		plan.WAFEvasive = true
		plan.RateLimit = 5
		plan.Threads = 3
		plan.TimeoutSec = 12
		switch strings.ToLower(intel.KnownWAF) {
		case "cloudflare":
			plan.ExtraTamper = "space2comment,charencode,randomcase"
		case "modsecurity":
			plan.ExtraTamper = "space2mssqlblank,between,equaltolike"
		case "aws_waf":
			plan.ExtraTamper = "space2hash,between"
		default:
			plan.ExtraTamper = "space2comment,between"
		}
	}
	if intel.ConsecutiveBlocks >= 3 {
		plan.RateLimit = 2
		plan.Threads = 1
		plan.TimeoutSec = 15
	}
	// Apply learned winning strategy from ActiveBypassPolicy when available.
	if len(intel.WinningBypasses) > 0 {
		best := intel.WinningBypasses[0]
		if best.Encoding != "" && plan.ExtraTamper == "" {
			plan.ExtraTamper = best.Encoding
		}
		if best.Hits >= 2 && intel.ConsecutiveBlocks == 0 && plan.RateLimit < 10 {
			plan.RateLimit = 10
		}
	}
	return plan
}
