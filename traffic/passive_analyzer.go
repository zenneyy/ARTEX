package traffic

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
)

// PassiveFinding represents an offensive signal extracted asynchronously from a
// committed HTTP exchange without blocking SQLite writes or the proxy fast path.
type PassiveFinding struct {
	ExchangeID string   `json:"exchange_id"`
	TaskID     int64    `json:"task_id,omitempty"`
	Host       string   `json:"host"`
	URL        string   `json:"url"`
	Method     string   `json:"method"`
	Category   string   `json:"category"` // jwt | secret | cors | csp | security_header | openapi | graphql | idor_id | reflected_input | banner
	Severity   string   `json:"severity"` // info | low | medium | high
	Title      string   `json:"title"`
	Evidence   string   `json:"evidence"`
	Tokens     []string `json:"tokens,omitempty"`
}

// PassiveHook receives passive offensive findings off-thread.
type PassiveHook func(PassiveFinding)

// PassiveInput holds a bounded snapshot of one HTTP exchange for passive analysis.
type PassiveInput struct {
	ExchangeID  string
	TaskID      int64
	Host        string
	URL         string
	Method      string
	Status      int
	ContentType string
	ReqHead     string
	ReqBody     []byte
	RespHead    string
	RespBody    []byte
}

// PassiveAnalyzerStats reports async queue counters.
type PassiveAnalyzerStats struct {
	Enqueued  int64 `json:"enqueued"`
	Processed int64 `json:"processed"`
	Dropped   int64 `json:"dropped"`
	Findings  int64 `json:"findings"`
}

const (
	passiveQueueCap     = 1024
	maxPassiveBodyBytes = 256 * 1024
)

var (
	rePassiveJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.(?:[A-Za-z0-9_-]{4,}\b)?`)
	rePassiveAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	rePassiveGitHubTok  = regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`)
	rePassiveSlackTok   = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	rePassiveStripeKey  = regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{16,}\b`)
	rePassiveGoogleKey  = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	rePassivePEMKey     = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	rePassiveJSONSecret = regexp.MustCompile(`(?i)"(?:api_?key|client_?secret|secret_?key|access_?token|private_?key)"\s*:\s*"([^"\r\n]{8,128})"`)
	rePassiveUUID       = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	rePassivePathNumID  = regexp.MustCompile(`/([0-9]{1,12})(?:[/?#]|$)`)
	rePassiveStackTrace = regexp.MustCompile(`(?i)(?:Traceback \(most recent call last\)|java\.lang\.\w+Exception|SQLSTATE\[[0-9A-Z]+\]|Fatal error:\s+Uncaught|System\.\w+Exception)`)
)

// AddPassiveHook registers an async callback notified for passive offensive findings.
// It never acquires t.wmu and runs on a background goroutine.
func (t *Traffic) AddPassiveHook(fn PassiveHook) {
	if t == nil || fn == nil {
		return
	}
	t.ensurePassiveWorker()
	for {
		cur := t.passiveHooks.Load()
		var next []PassiveHook
		if cur != nil {
			next = make([]PassiveHook, len(*cur)+1)
			copy(next, *cur)
			next[len(*cur)] = fn
		} else {
			next = []PassiveHook{fn}
		}
		if t.passiveHooks.CompareAndSwap(cur, &next) {
			t.hasPassive.Store(true)
			return
		}
	}
}

// SetPassiveHook replaces registered passive hooks with a single hook (or clears when nil).
func (t *Traffic) SetPassiveHook(fn PassiveHook) {
	if t == nil {
		return
	}
	if fn == nil {
		empty := []PassiveHook(nil)
		t.passiveHooks.Store(&empty)
		t.hasPassive.Store(false)
		return
	}
	t.ensurePassiveWorker()
	next := []PassiveHook{fn}
	t.passiveHooks.Store(&next)
	t.hasPassive.Store(true)
}

// PassiveStats returns async passive analyzer counters.
func (t *Traffic) PassiveStats() PassiveAnalyzerStats {
	if t == nil {
		return PassiveAnalyzerStats{}
	}
	return PassiveAnalyzerStats{
		Enqueued:  t.passiveEnqueued.Load(),
		Processed: t.passiveProcessed.Load(),
		Dropped:   t.passiveDropped.Load(),
		Findings:  t.passiveFindings.Load(),
	}
}

func (t *Traffic) ensurePassiveWorker() {
	if t == nil {
		return
	}
	t.passiveOnce.Do(func() {
		ch := make(chan PassiveInput, passiveQueueCap)
		stop := make(chan struct{})
		t.passiveCh = ch
		t.passiveStop = stop
		t.passiveWG.Add(1)
		go func() {
			defer t.passiveWG.Done()
			for {
				select {
				case job := <-ch:
					t.processPassiveJob(job)
				case <-stop:
					for {
						select {
						case job := <-ch:
							t.processPassiveJob(job)
						default:
							return
						}
					}
				}
			}
		}()
	})
}

func (t *Traffic) stopPassiveWorker() {
	if t == nil || t.passiveStop == nil {
		return
	}
	t.passiveStopOnce.Do(func() {
		close(t.passiveStop)
	})
	t.passiveWG.Wait()
}

func (t *Traffic) enqueuePassive(in PassiveInput) {
	if t == nil || !t.hasPassive.Load() || t.stopping() {
		return
	}
	ch := t.passiveCh
	if ch == nil {
		return
	}
	// Copy bounded slices so caller buffers can never alias or retain multi-MB blobs.
	if len(in.ReqBody) > maxPassiveBodyBytes {
		in.ReqBody = append([]byte(nil), in.ReqBody[:maxPassiveBodyBytes]...)
	} else if len(in.ReqBody) > 0 {
		in.ReqBody = append([]byte(nil), in.ReqBody...)
	}
	if len(in.RespBody) > maxPassiveBodyBytes {
		in.RespBody = append([]byte(nil), in.RespBody[:maxPassiveBodyBytes]...)
	} else if len(in.RespBody) > 0 {
		in.RespBody = append([]byte(nil), in.RespBody...)
	}
	select {
	case ch <- in:
		t.passiveEnqueued.Add(1)
	default:
		t.passiveDropped.Add(1)
	}
}

func (t *Traffic) processPassiveJob(job PassiveInput) {
	t.passiveProcessed.Add(1)
	hooksPtr := t.passiveHooks.Load()
	if hooksPtr == nil || len(*hooksPtr) == 0 {
		return
	}
	findings := AnalyzeExchangePassive(job)
	if len(findings) == 0 {
		return
	}
	t.passiveFindings.Add(int64(len(findings)))
	hooks := *hooksPtr
	for _, f := range findings {
		for _, fn := range hooks {
			if fn != nil {
				fn(f)
			}
		}
	}
}

// AnalyzeExchangePassive extracts JWTs, secrets/API keys, CORS/CSP/security-header
// flaws, OpenAPI/GraphQL schemas, IDOR numeric/UUID IDs, reflected inputs, and banners.
func AnalyzeExchangePassive(in PassiveInput) []PassiveFinding {
	var out []PassiveFinding
	emit := func(cat, sev, title, evidence string, tokens ...string) {
		out = append(out, PassiveFinding{
			ExchangeID: in.ExchangeID,
			TaskID:     in.TaskID,
			Host:       in.Host,
			URL:        in.URL,
			Method:     in.Method,
			Category:   cat,
			Severity:   sev,
			Title:      title,
			Evidence:   clip(evidence, 512),
			Tokens:     tokens,
		})
	}

	reqBodyStr := ""
	if len(in.ReqBody) > 0 && !isBinaryBody("", in.ReqBody) {
		reqBodyStr = string(in.ReqBody)
	}
	respBodyStr := ""
	if len(in.RespBody) > 0 && !isBinaryBody(in.ContentType, in.RespBody) {
		respBodyStr = string(in.RespBody)
	}

	// 1. JWTs (including alg=none check)
	jwtSeen := map[string]struct{}{}
	for _, src := range []string{in.ReqHead, reqBodyStr, in.RespHead, respBodyStr} {
		if !strings.Contains(src, "eyJ") {
			continue
		}
		for _, tok := range rePassiveJWT.FindAllString(src, 8) {
			if _, ok := jwtSeen[tok]; ok {
				continue
			}
			jwtSeen[tok] = struct{}{}
			sev := "info"
			title := "JWT token observed"
			if jwtHasAlgNone(tok) {
				sev = "high"
				title = "JWT with alg=none observed"
			}
			emit("jwt", sev, title, tok, tok)
		}
	}

	// 2. API keys & secrets
	secretSeen := map[string]struct{}{}
	checkSecret := func(re *regexp.Regexp, label, sev string, src string) {
		for _, m := range re.FindAllString(src, 4) {
			if _, ok := secretSeen[m]; ok {
				continue
			}
			secretSeen[m] = struct{}{}
			emit("secret", sev, label, m, m)
		}
	}
	for _, src := range []string{in.RespHead, respBodyStr, in.ReqHead, reqBodyStr} {
		if src == "" {
			continue
		}
		checkSecret(rePassiveAWSKey, "AWS Access Key exposed", "high", src)
		checkSecret(rePassiveGitHubTok, "GitHub Token exposed", "high", src)
		checkSecret(rePassiveSlackTok, "Slack Token exposed", "high", src)
		checkSecret(rePassiveStripeKey, "Stripe Live Secret Key exposed", "high", src)
		checkSecret(rePassiveGoogleKey, "Google API Key exposed", "medium", src)
		checkSecret(rePassivePEMKey, "Private Key PEM material exposed", "high", src)
	}
	if respBodyStr != "" && strings.Contains(respBodyStr, ":") {
		for _, m := range rePassiveJSONSecret.FindAllStringSubmatch(respBodyStr, 4) {
			if len(m) == 2 {
				if _, ok := secretSeen[m[1]]; !ok {
					secretSeen[m[1]] = struct{}{}
					emit("secret", "medium", "Secret/API key field in JSON response", m[0], m[1])
				}
			}
		}
	}

	// 3. CORS / CSP / Security Headers
	reqHdr := parseHeaderMap(in.ReqHead)
	respHdr := parseHeaderMap(in.RespHead)
	acao := respHdr["access-control-allow-origin"]
	acac := respHdr["access-control-allow-credentials"]
	reqOrigin := reqHdr["origin"]
	if acao != "" {
		if strings.EqualFold(acao, "*") && strings.EqualFold(acac, "true") {
			emit("cors", "high", "Wildcard CORS with Allow-Credentials: true", "Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true")
		} else if reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && strings.EqualFold(acac, "true") {
			emit("cors", "medium", "CORS reflects request Origin with Allow-Credentials", "Origin: "+reqOrigin+" -> ACAO: "+acao)
		} else if strings.EqualFold(acao, "*") {
			emit("cors", "low", "Wildcard CORS Access-Control-Allow-Origin: *", "Access-Control-Allow-Origin: *")
		}
	}

	lowCT := strings.ToLower(in.ContentType)
	isHTML := strings.Contains(lowCT, "text/html")
	if isHTML && in.Status >= 200 && in.Status < 400 {
		csp := respHdr["content-security-policy"]
		if csp == "" {
			emit("csp", "low", "Missing Content-Security-Policy on HTML response", in.URL)
		} else {
			lowCSP := strings.ToLower(csp)
			if strings.Contains(lowCSP, "unsafe-inline") || strings.Contains(lowCSP, "unsafe-eval") {
				emit("csp", "low", "Weak Content-Security-Policy allows unsafe-inline/unsafe-eval", csp)
			}
		}
		if respHdr["x-frame-options"] == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			emit("security_header", "low", "Missing X-Frame-Options / CSP frame-ancestors", in.URL)
		}
		if respHdr["x-content-type-options"] == "" {
			emit("security_header", "info", "Missing X-Content-Type-Options: nosniff", in.URL)
		}
		if strings.HasPrefix(strings.ToLower(in.URL), "https://") && respHdr["strict-transport-security"] == "" {
			emit("security_header", "low", "Missing Strict-Transport-Security on HTTPS response", in.URL)
		}
	}

	// 4. OpenAPI / GraphQL schemas
	lowURL := strings.ToLower(in.URL)
	if strings.Contains(lowURL, "swagger") || strings.Contains(lowURL, "openapi") || strings.Contains(lowURL, "/api-docs") ||
		strings.Contains(respBodyStr, `"openapi":`) || strings.Contains(respBodyStr, `"swagger":`) {
		emit("openapi", "info", "OpenAPI/Swagger schema surface detected", in.URL)
	}
	if strings.Contains(lowURL, "graphql") || strings.Contains(lowCT, "application/graphql") ||
		strings.Contains(respBodyStr, `"__schema"`) || strings.Contains(respBodyStr, `"__type"`) ||
		strings.Contains(reqBodyStr, `"__schema"`) {
		emit("graphql", "info", "GraphQL schema/endpoint surface detected", in.URL)
	}

	// 5. IDOR numeric / UUID IDs
	idorTokens := collectIDORTokens(in.URL, respBodyStr)
	if len(idorTokens) > 0 {
		emit("idor_id", "info", "IDOR candidate numeric/UUID identifiers", strings.Join(idorTokens, ", "), idorTokens...)
	}

	// 6. Reflected inputs (XSS / SSTI pre-screen)
	if isHTML && respBodyStr != "" {
		if reflected := findReflectedInputs(in.URL, reqBodyStr, respBodyStr); len(reflected) > 0 {
			emit("reflected_input", "medium", "User input reflected unencoded in HTML response", strings.Join(reflected, ", "), reflected...)
		}
	}

	// 7. Server / Framework banners & stack traces
	var banners []string
	for _, h := range []string{"server", "x-powered-by", "x-aspnet-version", "x-generator", "via"} {
		if v := respHdr[h]; v != "" {
			banners = append(banners, h+": "+v)
		}
	}
	if len(banners) > 0 {
		emit("banner", "info", "Server/Framework banner disclosed", strings.Join(banners, "; "), banners...)
	}
	if respBodyStr != "" {
		if m := rePassiveStackTrace.FindString(respBodyStr); m != "" {
			emit("banner", "medium", "Application stack trace / error banner exposed", m, m)
		}
	}

	return out
}

func jwtHasAlgNone(tok string) bool {
	parts := strings.SplitN(tok, ".", 3)
	if len(parts) < 2 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw, &hdr) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(hdr.Alg), "none")
}

func parseHeaderMap(head string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimRight(line, "\r")
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:i]))
		v := strings.TrimSpace(line[i+1:])
		if k != "" && v != "" {
			if prev, exists := out[k]; exists {
				out[k] = prev + ", " + v
			} else {
				out[k] = v
			}
		}
	}
	return out
}

func collectIDORTokens(rawURL, respBody string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(tok string) {
		if tok == "" || len(out) >= 12 {
			return
		}
		if _, ok := seen[tok]; !ok {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		for _, m := range rePassivePathNumID.FindAllStringSubmatch(u.Path, 6) {
			if len(m) == 2 {
				add(m[1])
			}
		}
		for _, m := range rePassiveUUID.FindAllString(u.Path, 4) {
			add(m)
		}
		for k, vals := range u.Query() {
			lk := strings.ToLower(k)
			if lk == "id" || strings.HasSuffix(lk, "_id") || strings.HasSuffix(lk, "id") {
				for _, v := range vals {
					if isNumericOrUUID(v) {
						add(k + "=" + v)
					}
				}
			}
		}
	}
	if respBody != "" {
		for _, m := range rePassiveUUID.FindAllString(respBody, 4) {
			add(m)
		}
	}
	return out
}

func isNumericOrUUID(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	if rePassiveUUID.MatchString(v) {
		return true
	}
	if len(v) > 12 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func findReflectedInputs(rawURL, reqBody, respBody string) []string {
	seen := map[string]struct{}{}
	var out []string
	check := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 4 || len(v) > 128 || len(out) >= 6 {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		if strings.Contains(respBody, v) {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		for _, vals := range u.Query() {
			for _, v := range vals {
				check(v)
			}
		}
	}
	if reqBody != "" && strings.Contains(reqBody, "=") && !strings.HasPrefix(strings.TrimSpace(reqBody), "{") {
		if vals, err := url.ParseQuery(reqBody); err == nil {
			for _, vs := range vals {
				for _, v := range vs {
					check(v)
				}
			}
		}
	}
	return out
}

var _ = atomic.Bool{} // keeps atomic import documented if needed
