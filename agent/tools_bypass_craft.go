package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/payload"
	actool "github.com/Autumn-27/norma/tool"
)

func shortProbeNonce() string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "ax" + hex.EncodeToString(b[:])
	}
	return "ax9k2f"
}

func (t *ToolSet) bypassProbeOracle() actool.CoreTool {
	return writeTool(
		"bypass_probe_oracle",
		"Run a controlled token-isolating differential probe grid (or analyze captured responses) against a WAF, sanitizer, method guard, or cloud/API filter to determine the exact blocked vs surviving tokens, transport/encoding bypasses, and tailored adaptive payloads. Automatically records confirmed bypasses to TaskBlackboard WinningBypasses.",
		obj(map[string]any{
			"url":                str("Target authorized HTTP/HTTPS URL (required for live differential probing)"),
			"param_name":         str("Target query/form/JSON parameter name to test"),
			"param_in":           str("Parameter placement hint: query|form|json|header (default auto from probe grid)"),
			"base_value":         str("Benign baseline value for the parameter (default '1')"),
			"domain":             str("Target plane: web|api|cloud|android (default web)"),
			"vuln_class":         str("Target class: xss|sqli|ssti|ssrf|cloud_metadata|auth_bypass|api (default xss)"),
			"csp_header":         str("Observed Content-Security-Policy header value for CSP bypass synthesis"),
			"session":            str("Authenticated session name from session_login (default default)"),
			"route_through_burp": boolp("Route probes through Burp proxy when configured (default true)"),
			"observed_responses": map[string]any{
				"type":        "array",
				"description": "Optional pre-captured responses [{label,method,status_code,body,token_tested,layer,content_type}] for offline differential analysis",
				"items":       map[string]any{"type": "object"},
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL               string `json:"url"`
				ParamName         string `json:"param_name"`
				ParamIn           string `json:"param_in"`
				BaseValue         string `json:"base_value"`
				Domain            string `json:"domain"`
				VulnClass         string `json:"vuln_class"`
				CSPHeader         string `json:"csp_header"`
				Session           string `json:"session"`
				RouteThroughBurp  *bool  `json:"route_through_burp"`
				ObservedResponses []struct {
					Label       string `json:"label"`
					Method      string `json:"method"`
					StatusCode  int    `json:"status_code"`
					Body        string `json:"body"`
					TokenTested string `json:"token_tested"`
					Layer       string `json:"layer"`
					ContentType string `json:"content_type"`
					Payload     string `json:"payload"`
				} `json:"observed_responses"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			cls := strings.ToLower(strings.TrimSpace(args.VulnClass))
			if cls == "" {
				cls = "xss"
			}
			domain := strings.ToLower(strings.TrimSpace(args.Domain))
			if domain == "" {
				domain = "web"
			}

			var probeResults []payload.ProbeResult
			var baseline payload.ProbeResult
			var skippedWrites []string

			if len(args.ObservedResponses) > 0 {
				for i, obs := range args.ObservedResponses {
					clsRes := ClassifyFailure(obs.StatusCode, nil, obs.Body)
					pr := payload.ProbeResult{
						Probe: payload.DifferentialProbe{
							ID:          fmt.Sprintf("obs_%d", i),
							Label:       obs.Label,
							Layer:       obs.Layer,
							Method:      obs.Method,
							Payload:     obs.Payload,
							ContentType: obs.ContentType,
							TokenTested: obs.TokenTested,
						},
						StatusCode:   obs.StatusCode,
						BodyLen:      len(obs.Body),
						BlockedByWAF: clsRes.Class == FailWAFBlock || clsRes.Class == FailFingerprintBlock || payload.IsLikelyWAFBlock(obs.StatusCode, obs.Body),
						WAFVendor:    clsRes.WAFVendor,
						BodySnippet:  truncateOracleSnippet(obs.Body, 400),
					}
					if i == 0 || obs.Layer == "baseline" {
						baseline = pr
					}
					probeResults = append(probeResults, pr)
				}
			} else {
				targetURL := strings.TrimSpace(args.URL)
				if targetURL == "" {
					return toolError("either url (for live probing) or observed_responses (for offline analysis) is required"), nil
				}
				if allowed, reason := t.authorizeWebTarget(ctx, targetURL); !allowed {
					return toolError("【范围安全拦截】" + reason), nil
				}
				proxyURL := resolveSessionProxyURL(args.RouteThroughBurp)
				if proxyURL != "" {
					if err := verifyProxiedTargetIPs(ctx, t.taskID, targetURL); err != nil {
						return toolError("【代理目标 SSRF 拦截】" + err.Error()), nil
					}
				}
				state := getTaskSessionClientWithProxy(t.taskID, args.Session, 12*time.Second, proxyURL)
				nonce := shortProbeNonce()
				probes := payload.BuildDifferentialProbeSet(domain, cls, args.BaseValue, nonce)
				mode := t.EffectiveExploitationMode()
				capProf := EffectiveCapabilityProfile(t.taskID)
				paramName := strings.TrimSpace(args.ParamName)
				if paramName == "" {
					paramName = "q"
				}
				runProbe := func(p payload.DifferentialProbe) (payload.ProbeResult, bool) {
					m := strings.ToUpper(strings.TrimSpace(p.Method))
					if m == "" {
						m = http.MethodGet
					}
					if (t.dryRun || mode == db.ExploitationModeDryRun) && !isSafeHTTPMethod(m) {
						skippedWrites = append(skippedWrites, p.ID)
						return payload.ProbeResult{}, false
					}
					relSlot, pErr := t.preflightProgramHTTP(ctx, m, targetURL)
					if pErr != nil {
						skippedWrites = append(skippedWrites, p.ID+": "+pErr.Error())
						return payload.ProbeResult{}, false
					}
					req, reqErr := buildOracleHTTPRequest(m, targetURL, paramName, args.ParamIn, p)
					if reqErr != nil {
						relSlot()
						return payload.ProbeResult{}, false
					}
					prepareSessionHTTPRequest(req, state, nil, false)
					resp, err := state.client.Do(req)
					relSlot()
					if err != nil {
						return payload.ProbeResult{}, false
					}
					bodyBytes, _, _ := readBoundedHTTPBody(resp, 64*1024, 2*time.Second)
					hdrMap := map[string]string{}
					for k := range resp.Header {
						hdrMap[strings.ToLower(k)] = resp.Header.Get(k)
					}
					csp := resp.Header.Get("Content-Security-Policy")
					if csp != "" && args.CSPHeader == "" {
						args.CSPHeader = csp
					}
					resp.Body.Close()

					bodyStr := string(bodyBytes)
					fc := ClassifyFailure(resp.StatusCode, hdrMap, bodyStr)
					if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 429 || resp.StatusCode == 503 || fc.Class == FailRateLimited || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock {
						RecordTargetGuardSignal(t.taskID, targetURL, resp.StatusCode, fc.Class, fc.RetryAfterSec, bodyStr)
					} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						RecordTargetGuardSuccess(t.taskID, targetURL)
					}
					refRaw := p.Payload != "" && strings.Contains(bodyStr, p.Payload)
					pr := payload.ProbeResult{
						Probe:         p,
						StatusCode:    resp.StatusCode,
						BodyLen:       len(bodyBytes),
						ReflectedRaw:  refRaw,
						ReflectedHTML: refRaw && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html"),
						BlockedByWAF:  fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock || payload.IsLikelyWAFBlock(resp.StatusCode, bodyStr),
						WAFVendor:     fc.WAFVendor,
						BodySnippet:   truncateOracleSnippet(bodyStr, 360),
					}
					if p.Layer == "baseline" {
						baseline = pr
					}
					return pr, true
				}

				seenPayloads := make(map[string]bool, len(probes))
				for _, p := range probes {
					seenPayloads[p.Method+"|"+p.ParamIn+"|"+p.Payload] = true
					if pr, ok := runProbe(p); ok {
						probeResults = append(probeResults, pr)
					}
				}

				// Multi-wave Bypass Probe Escalation governed by BypassProbeWaves (0 = Unlimited convergence)
				unlimitedWaves := capProf.IsKnobUnlimited(capProf.BypassProbeWaves)
				maxWaves := capProf.BypassProbeWaves
				if !unlimitedWaves && maxWaves <= 0 {
					maxWaves = 1
				}
				stallCutoff := capProf.Protection.UnlimitedStallCutoff
				if stallCutoff <= 0 {
					stallCutoff = 4
				}
				waveEncoders := [][]string{
					{"double_url"},
					{"html_entity_dec"},
					{"json_unicode"},
					{"url", "case_alt"},
					{"unicode_fullwidth"},
					{"tab_split"},
					{"sql_versioned"},
				}
				prevRepSig := ""
				zeroProgressStreak := 0
				for wave := 1; (unlimitedWaves || wave < maxWaves) && wave < 16; wave++ {
					if ctx.Err() != nil || IsHostAuthLocked(t.taskID, targetURL) {
						break
					}
					curRep := payload.AnalyzeBypassResponses(domain, cls, baseline, probeResults, args.CSPHeader)
					if curRep.BypassDiscovered {
						break
					}
					repSig := fmt.Sprintf("%d:%d:%s", len(probeResults), len(curRep.RecommendedPayloads), curRep.DetectedWAF)
					if repSig == prevRepSig {
						zeroProgressStreak++
					} else {
						prevRepSig = repSig
						zeroProgressStreak = 0
					}
					if unlimitedWaves && zeroProgressStreak >= stallCutoff {
						break
					}
					_ = WaitTargetGuard(ctx, t.taskID, targetURL)
					if t.taskID > 0 {
						_ = triggerEgressRotate(t.taskID, extractHostFromRawURL(targetURL), "bypass_probe_wave")
					}
					wafHint := curRep.DetectedWAF
					if wave > 2 && wafHint == "" {
						wafHint = "generic"
					}
					cands := payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
						VulnClass: cls,
						WAFVendor: wafHint,
						CSPHeader: args.CSPHeader,
						BaseValue: args.BaseValue,
						Nonce:     shortProbeNonce(),
					})
					encSet := waveEncoders[(wave-1)%len(waveEncoders)]
					addedWave := 0
					for idx, c := range cands {
						if idx >= 8 && !unlimitedWaves {
							break
						}
						mut := payload.TransformWebPayload(c.Payload, encSet...)
						if mut == "" {
							mut = c.Payload
						}
						key := "GET|" + args.ParamIn + "|" + mut
						if seenPayloads[key] {
							continue
						}
						seenPayloads[key] = true
						dp := payload.DifferentialProbe{
							ID:          fmt.Sprintf("wave%d_%d", wave, idx),
							Label:       fmt.Sprintf("adaptive_wave_%d_%s", wave, c.Technique),
							Layer:       "adaptive_bypass",
							Method:      http.MethodGet,
							ParamIn:     args.ParamIn,
							Payload:     mut,
							TokenTested: c.Technique,
						}
						if wave >= 2 && strings.TrimSpace(args.ParamIn) == "" {
							dp.ParamIn = "json"
							dp.Method = http.MethodPost
							dp.ContentType = "application/json"
						}
						if pr, ok := runProbe(dp); ok {
							probeResults = append(probeResults, pr)
							addedWave++
						}
					}
					if addedWave == 0 {
						break
					}
				}
			}

			report := payload.AnalyzeBypassResponses(domain, cls, baseline, probeResults, args.CSPHeader)
			host := extractHostFromRawURL(args.URL)
			if t.taskID > 0 && host != "" && report.BypassDiscovered {
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host:            host,
					WAFVendor:       report.DetectedWAF,
					EndpointPattern: args.URL,
					ToolName:        "bypass_probe_oracle",
					Class:           FailWAFBlock,
					Success:         true,
					Technique:       report.WinningTechnique,
					Encoding:        report.WinningEncoding,
					ContentType:     report.WinningContentType,
					HeaderTrick:     report.WinningHeaderTrick,
					IdentityProfile: args.Session,
					Directive:       report.Summary,
				})
			}

			return jsonResult(map[string]any{
				"report":                   report,
				"probes_executed":          len(probeResults),
				"probe_results":            probeResults,
				"skipped_probes_dry_run":   skippedWrites,
				"exploitation_mode":        t.EffectiveExploitationMode(),
				"mode_guidance":            payloadModeGuidance(t.EffectiveExploitationMode()),
			})
		},
	)
}

func buildOracleHTTPRequest(method, targetURL, paramName, overrideIn string, p payload.DifferentialProbe) (*http.Request, error) {
	inLoc := strings.ToLower(strings.TrimSpace(p.ParamIn))
	if overrideIn != "" && p.Layer == "baseline" {
		inLoc = strings.ToLower(strings.TrimSpace(overrideIn))
	}
	var req *http.Request
	var err error
	switch inLoc {
	case "json":
		doc := map[string]any{paramName: p.Payload}
		jb, _ := json.Marshal(doc)
		req, err = http.NewRequest(method, targetURL, bytes.NewReader(jb))
		if req != nil {
			ct := p.ContentType
			if ct == "" {
				ct = "application/json"
			}
			req.Header.Set("Content-Type", ct)
		}
	case "form":
		fv := url.Values{}
		fv.Set(paramName, p.Payload)
		req, err = http.NewRequest(method, targetURL, strings.NewReader(fv.Encode()))
		if req != nil {
			ct := p.ContentType
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", ct)
		}
	case "header":
		req, err = http.NewRequest(method, targetURL, nil)
		if req != nil {
			req.Header.Set(paramName, p.Payload)
		}
	default:
		u, uerr := url.Parse(targetURL)
		if uerr != nil {
			return nil, uerr
		}
		q := u.Query()
		q.Set(paramName, p.Payload)
		u.RawQuery = q.Encode()
		req, err = http.NewRequest(method, u.String(), nil)
	}
	if err != nil || req == nil {
		return nil, err
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

func truncateOracleSnippet(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}

func (t *ToolSet) payloadCraftAdaptive() actool.CoreTool {
	return readTool(
		"payload_craft_adaptive",
		"Synthesize context-aware, WAF-adapted, stack-tuned, and Blackboard-informed exploit/verification payloads across web, api, cloud, and android. Automatically detects reflection context when reflection_body+marker are provided, pulls relevant PayloadsAllTheThings techniques, applies active host WinningBypasses encodings, and honors exploitation_mode.",
		obj(map[string]any{
			"domain":          str("Target domain: web|api|cloud|android (default web)"),
			"vuln_class":      str("Vulnerability class: xss|sqli|rce|ssti|traversal|ssrf|deserialization|xxe|prototype_pollution|crlf|auth_bypass|redirect|cors|graphql|jwt|grpc|websocket|smuggling|cloud_metadata|k8s_rbac|cicd|firebase_baas|android_intent|android_provider|android_webview|android_frida"),
			"target_url":      str("Target URL or host (used to look up TaskBlackboard KnownWAF and WinningBypasses)"),
			"reflection_body": str("Optional observed HTML/HTTP response body to auto-detect XSS reflection context and surviving characters"),
			"marker":          str("Canary marker inside reflection_body"),
			"context":         str("Explicit context if known (html_text|html_attr_dq|css_style|js_string|uri_attr|sql_int|cmd_posix|template|graphql|jwt|cloud|adb|frida)"),
			"waf_vendor":      str("Detected WAF vendor if known (e.g. cloudflare, modsecurity, aws_waf, revproxy_gw, generic)"),
			"stack_hint":      str("Backend/target stack hint (e.g. liferay, spring, postgres, mysql, node, jinja2, flutter)"),
			"csp_header":      str("Observed Content-Security-Policy header"),
			"base_value":      str("Benign baseline value (default '1')"),
			"callback_url":    str("OAST / controlled callback URL for OOB verification"),
			"surviving_chars": str("Observed surviving metacharacters"),
			"encoders":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional encoder chain (url|double_url|json_unicode|js_unicode|html_entity|sql_versioned|case_alt|tab_split|utf16be_bom|overlong_utf8)"},
			"patt_query":      str("Optional PayloadsAllTheThings query override"),
			"limit":           intp("Maximum adaptive payloads to return (default 20)"),
		}, "vuln_class"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain         string   `json:"domain"`
				VulnClass      string   `json:"vuln_class"`
				TargetURL      string   `json:"target_url"`
				ReflectionBody string   `json:"reflection_body"`
				Marker         string   `json:"marker"`
				Context        string   `json:"context"`
				WAFVendor      string   `json:"waf_vendor"`
				StackHint      string   `json:"stack_hint"`
				CSPHeader      string   `json:"csp_header"`
				BaseValue      string   `json:"base_value"`
				CallbackURL    string   `json:"callback_url"`
				SurvivingChars string   `json:"surviving_chars"`
				Encoders       []string `json:"encoders"`
				PATTQuery      string   `json:"patt_query"`
				Limit          int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}

			detectedCtx := strings.TrimSpace(a.Context)
			surv := a.SurvivingChars
			if a.ReflectionBody != "" && a.Marker != "" {
				dc, ds := payload.DetectXSSContext(a.ReflectionBody, a.Marker)
				if detectedCtx == "" && dc != "none" {
					detectedCtx = dc
				}
				if surv == "" {
					surv = ds
				}
			}

			waf := strings.TrimSpace(a.WAFVendor)
			var hostBypasses []WinningBypass
			if t.taskID > 0 && strings.TrimSpace(a.TargetURL) != "" {
				intel := GetTaskBlackboard(t.taskID).QueryHostIntelligence(extractHostFromRawURL(a.TargetURL), a.TargetURL)
				if waf == "" {
					waf = intel.KnownWAF
				}
				hostBypasses = intel.WinningBypasses
			}

			cands := payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
				VulnClass:      a.VulnClass,
				Context:        detectedCtx,
				WAFVendor:      waf,
				StackHint:      a.StackHint,
				CSPHeader:      a.CSPHeader,
				BaseValue:      a.BaseValue,
				Nonce:          shortProbeNonce(),
				TargetHost:     extractHostFromRawURL(a.TargetURL),
				CallbackURL:    a.CallbackURL,
				SurvivingChars: surv,
			})

			type craftedPayload struct {
				Payload     string `json:"payload"`
				Technique   string `json:"technique"`
				Context     string `json:"context,omitempty"`
				Transformed string `json:"transformed,omitempty"`
				EncoderUsed string `json:"encoder_used,omitempty"`
			}
			capProf := EffectiveCapabilityProfile(t.taskID)
			limit := a.Limit
			unlimitedCraft := a.Limit <= 0 && capProf.IsKnobUnlimited(capProf.PayloadCraftMaxLimit)
			if limit <= 0 && !unlimitedCraft {
				limit = capProf.PayloadCraftMaxLimit
				if limit <= 0 {
					limit = 20
				}
			}
			outList := make([]craftedPayload, 0, len(cands))
			var activeEncs []string
			if len(a.Encoders) > 0 {
				activeEncs = a.Encoders
			} else {
				for _, wb := range hostBypasses {
					if wb.Encoding != "" {
						activeEncs = append(activeEncs, wb.Encoding)
					}
				}
			}

			for _, c := range cands {
				if !unlimitedCraft && len(outList) >= limit {
					break
				}
				cp := craftedPayload{
					Payload:   c.Payload,
					Technique: c.Technique,
					Context:   c.Context,
				}
				if len(activeEncs) > 0 {
					cp.Transformed = payload.TransformWebPayload(c.Payload, activeEncs...)
					cp.EncoderUsed = strings.Join(activeEncs, "->")
				}
				outList = append(outList, cp)
			}

			var pattHits []payload.PATTHit
			if pattDir := PATTRepoDir(); pattDir != "" {
				pq := strings.TrimSpace(a.PATTQuery)
				if pq == "" {
					pq = strings.TrimSpace(a.VulnClass + " " + a.WAFVendor + " " + a.StackHint)
				}
				pattLimit := capProf.PATTSearchLimit
				if capProf.IsKnobUnlimited(pattLimit) {
					pattLimit = 200
				} else if pattLimit <= 0 {
					pattLimit = 5
				}
				if hits, err := payload.SearchPATT(pattDir, pq, "", false, pattLimit); err == nil {
					pattHits = hits
				}
			}

			mode := t.EffectiveExploitationMode()
			return jsonResult(map[string]any{
				"domain":              a.Domain,
				"vuln_class":          a.VulnClass,
				"detected_context":    detectedCtx,
				"surviving_chars":     surv,
				"waf_vendor":          waf,
				"host_bypasses_used":  hostBypasses,
				"crafted_count":       len(outList),
				"payloads":            outList,
				"patt_corpus_matches": pattHits,
				"exploitation_mode":   mode,
				"mode_guidance":       payloadModeGuidance(mode),
			})
		},
	)
}

func (t *ToolSet) payloadTransformPipeline() actool.CoreTool {
	return readTool(
		"payload_transform_pipeline",
		"Transform an input payload or token through one or more ordered encoding/framing pipelines (url, double_url, json_unicode, js_unicode, html_entity, html_entity_dec, unicode_fullwidth, sql_versioned, case_alt, tab_split, utf16be_bom, overlong_utf8, base64, hex) and optional protocol framing (multipart_form, xml_utf16be, jwt_alg_none).",
		obj(map[string]any{
			"payload":    str("Raw input payload string (or JSON claims for jwt_alg_none)"),
			"encoders":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Ordered encoder chain"},
			"wrap_mode":  str("Optional framing wrapper: raw|json_field|multipart_form|xml_utf16be|jwt_alg_none (default raw)"),
			"field_name": str("Parameter/field name used for json_field or multipart_form wrapping"),
		}, "payload"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Payload   string   `json:"payload"`
				Encoders  []string `json:"encoders"`
				WrapMode  string   `json:"wrap_mode"`
				FieldName string   `json:"field_name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			transformed := payload.TransformWebPayload(a.Payload, a.Encoders...)
			wrapped := transformed
			field := strings.TrimSpace(a.FieldName)
			if field == "" {
				field = "q"
			}
			switch strings.ToLower(strings.TrimSpace(a.WrapMode)) {
			case "json_field":
				b, _ := json.Marshal(map[string]string{field: transformed})
				wrapped = string(b)
			case "multipart_form":
				boundary := "----ArtexBoundary9x2k"
				wrapped = fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n--%s--\r\n", boundary, field, transformed, boundary)
			case "xml_utf16be":
				wrapped = payload.TransformWebPayload(transformed, "utf16be_bom")
			case "jwt_alg_none":
				hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
				pld := base64.RawURLEncoding.EncodeToString([]byte(a.Payload))
				wrapped = hdr + "." + pld + "."
			}
			return jsonResult(map[string]any{
				"raw":         a.Payload,
				"encoders":    a.Encoders,
				"transformed": transformed,
				"wrap_mode":   a.WrapMode,
				"wrapped":     wrapped,
				"safety_scan": payload.Scan(transformed),
			})
		},
	)
}

func (t *ToolSet) bypassRecordWinning() actool.CoreTool {
	return writeTool(
		"bypass_record_winning",
		"Persist a verified WAF/filter/auth/mobile bypass strategy onto TaskBlackboard WinningBypasses so all sibling specialists and fuzzers immediately inherit the working transport, encoding, header trick, or identity profile for this target host.",
		obj(map[string]any{
			"target_url":       str("Target URL or host name"),
			"waf_vendor":       str("Detected WAF or barrier vendor (e.g. cloudflare, modsecurity, revproxy_gw, okhttp_pinning)"),
			"technique":        str("Short identifier of the working bypass technique (e.g. details_ontoggle_attr_close, post_form_param_move, frida_okhttp_bypass)"),
			"encoding":         str("Effective encoding transform if applicable (e.g. json_unicode, double_url)"),
			"content_type":     str("Effective Content-Type if swapped"),
			"header_trick":     str("Effective header override (e.g. X-HTTP-Method-Override: PUT)"),
			"identity_profile": str("Session/account profile name if auth matrix"),
			"proof_summary":    str("Concise observed evidence (HTTP status/marker) proving the bypass succeeded"),
		}, "target_url", "technique"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetURL       string `json:"target_url"`
				WAFVendor       string `json:"waf_vendor"`
				Technique       string `json:"technique"`
				Encoding        string `json:"encoding"`
				ContentType     string `json:"content_type"`
				HeaderTrick     string `json:"header_trick"`
				IdentityProfile string `json:"identity_profile"`
				ProofSummary    string `json:"proof_summary"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			host := extractHostFromRawURL(a.TargetURL)
			if host == "" {
				host = strings.ToLower(strings.TrimSpace(a.TargetURL))
			}
			tb := GetTaskBlackboard(t.taskID)
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				WAFVendor:       a.WAFVendor,
				EndpointPattern: a.TargetURL,
				ToolName:        "bypass_record_winning",
				Class:           FailWAFBlock,
				Success:         true,
				Technique:       a.Technique,
				Encoding:        a.Encoding,
				ContentType:     a.ContentType,
				HeaderTrick:     a.HeaderTrick,
				IdentityProfile: a.IdentityProfile,
				Directive:       a.ProofSummary,
			})
			intel := tb.QueryHostIntelligence(host, a.TargetURL)
			return jsonResult(map[string]any{
				"recorded":    true,
				"host":        host,
				"host_intel":  intel,
			})
		},
	)
}
