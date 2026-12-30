package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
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
		"Run a controlled token/character/transport differential probe grid — or execute caller-authored custom_probes across any protocol/vulnerability class — against a WAF, sanitizer, method guard, or cloud/API filter. Determines exact blocked vs surviving delimiters, HTTP transport framings (query/form/json/multipart/hpp/cookie/path_param/xml), and dynamic transforms without relying on static attack tables or PayloadsAllTheThings. Automatically records confirmed bypasses & blocked tokens to TaskBlackboard.",
		obj(map[string]any{
			"url":                str("Target authorized HTTP/HTTPS URL (required for live differential probing)"),
			"method":             str("HTTP method to preserve across baseline, probes, and adaptive waves (e.g. GET, POST, PUT, PATCH, DELETE; defaults from param_in or GET)"),
			"param_name":         str("Target query/form/JSON parameter name to test"),
			"param_in":           str("Parameter placement hint: query|form|json|multipart|hpp|cookie|path_param|xml|header (default auto from probe grid)"),
			"probe_mode":         str("Probing mode: differential (default) | atomic_profile (measures surviving chars & HTTP framings cleanly) | custom (runs caller-authored custom_probes only)"),
			"base_value":         str("Benign baseline value for the parameter (default '1')"),
			"domain":             str("Target plane: web|api|cloud|android (default web)"),
			"vuln_class":         str("Target class or custom label (e.g. xss|sqli|ssti|traversal|cmdi|graphql|jwt|ssrf|cloud_metadata|auth_bypass|<custom>)"),
			"csp_header":         str("Observed Content-Security-Policy header value for CSP bypass synthesis"),
			"session":            str("Authenticated session name from session_login (default default)"),
			"route_through_burp": boolp("Route probes through Burp proxy when configured (default true)"),
			"custom_probes": map[string]any{
				"type":        "array",
				"description": "Optional LLM-authored differential probes [{id,label,layer,method,param_in,framing,payload,content_type,headers,token_tested,replay_hint}] to test any custom protocol, parser, or filter hypothesis",
				"items":       map[string]any{"type": "object"},
			},
			"observed_responses": map[string]any{
				"type":        "array",
				"description": "Optional pre-captured responses [{label,method,status_code,body,token_tested,layer,content_type}] for offline differential analysis",
				"items":       map[string]any{"type": "object"},
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL               string                      `json:"url"`
				Method            string                      `json:"method"`
				ParamName         string                      `json:"param_name"`
				ParamIn           string                      `json:"param_in"`
				ProbeMode         string                      `json:"probe_mode"`
				BaseValue         string                      `json:"base_value"`
				Domain            string                      `json:"domain"`
				VulnClass         string                      `json:"vuln_class"`
				CSPHeader         string                      `json:"csp_header"`
				Session           string                      `json:"session"`
				RouteThroughBurp  *bool                       `json:"route_through_burp"`
				CustomProbes      []payload.DifferentialProbe `json:"custom_probes"`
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
				if proxyURL != "" || envProxyActive(nil) {
					if err := verifyProxiedTargetIPs(ctx, t.taskID, targetURL); err != nil {
						return toolError("【代理目标 SSRF 拦截】" + err.Error()), nil
					}
				}
				state := getTaskSessionClientWithProxy(t.taskID, args.Session, 12*time.Second, proxyURL)
				nonce := shortProbeNonce()
				callerMethod := strings.ToUpper(strings.TrimSpace(args.Method))
				defaultMethod := callerMethod
				if defaultMethod == "" {
					switch strings.ToLower(strings.TrimSpace(args.ParamIn)) {
					case "json", "form", "xml", "multipart":
						defaultMethod = http.MethodPost
					default:
						defaultMethod = http.MethodGet
					}
				}
				probeMode := strings.ToLower(strings.TrimSpace(args.ProbeMode))
				var probes []payload.DifferentialProbe
				switch probeMode {
				case "custom":
					if len(args.CustomProbes) == 0 {
						return toolError("custom_probes is required when probe_mode='custom'"), nil
					}
					probes = append(probes, payload.DifferentialProbe{
						ID: "base", Label: "Baseline clean canary", Layer: "baseline",
						Method: defaultMethod, ParamIn: "query", Payload: "axbase_" + nonce, TokenTested: "baseline",
					})
				case "atomic_profile":
					probes = payload.BuildAtomicConstraintProbes(args.BaseValue, nonce)
				default:
					probes = payload.BuildDifferentialProbeSet(domain, cls, args.BaseValue, nonce)
				}
				if callerMethod != "" {
					for i := range probes {
						if probes[i].Layer == "baseline" || (probes[i].Layer != "transport" && probes[i].Layer != "header_override") {
							probes[i].Method = callerMethod
						}
					}
				}
				for i, cp := range args.CustomProbes {
					if cp.ID == "" {
						cp.ID = fmt.Sprintf("custom_%d", i)
					}
					if cp.Layer == "" {
						cp.Layer = "custom"
					}
					if cp.TokenTested == "" {
						cp.TokenTested = cp.ID
					}
					if cp.Method == "" {
						cp.Method = defaultMethod
					}
					probes = append(probes, cp)
				}
				suppressedSet := map[string]bool{}
				if t.taskID > 0 {
					intel := GetTaskBlackboard(t.taskID).QueryHostIntelligence(extractHostFromRawURL(targetURL), targetURL)
					for _, sv := range intel.SuppressedVectors {
						suppressedSet[strings.ToLower(strings.TrimSpace(sv))] = true
					}
				}
				mode := t.EffectiveExploitationMode()
				capProf := EffectiveCapabilityProfile(t.taskID)
				paramName := strings.TrimSpace(args.ParamName)
				if paramName == "" {
					paramName = "q"
				}
				oracleBodyCap := int64(64 * 1024)
				if fb := int64(EffectiveMaxFieldBytes()); fb > oracleBodyCap {
					oracleBodyCap = fb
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
					if mode == db.ExploitationModeNonDestructive && !isSafeHTTPMethod(m) && reDestructivePath.MatchString(targetURL) {
						skippedWrites = append(skippedWrites, p.ID+": non_destructive")
						return payload.ProbeResult{}, false
					}
					relSlot, pErr := t.preflightProgramHTTP(ctx, m, targetURL)
					if pErr != nil {
						skippedWrites = append(skippedWrites, p.ID+": "+pErr.Error())
						return payload.ProbeResult{}, false
					}
					req, reqErr := buildOracleHTTPRequest(ctx, m, targetURL, paramName, args.ParamIn, p)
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
					bodyBytes, _, _ := readBoundedHTTPBody(resp, oracleBodyCap, 2*time.Second)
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
					if fc.Class == FailHumanChallenge {
						if clr := t.maybeTriggerHumanClearance(ctx, targetURL, resp.StatusCode, fc, true); clr != nil && clr.Resolved {
							state = getTaskSessionClientForRun(t.taskID, t.runDir, args.Session, 12*time.Second, proxyURL)
							if retryReq, rErr := buildOracleHTTPRequest(ctx, m, targetURL, paramName, args.ParamIn, p); rErr == nil {
								prepareSessionHTTPRequest(retryReq, state, nil, false)
								if rt := t.CRSRuntime(); rt != nil {
									for _, art := range rt.PeekAuthArtifacts() {
										if strings.TrimSpace(art.Value) == "" {
											continue
										}
										hk := strings.TrimSpace(art.Header)
										if hk == "" && art.Kind == "cookie" {
											hk = "Cookie"
										}
										if hk != "" && retryReq.Header.Get(hk) == "" {
											retryReq.Header.Set(hk, art.Value)
										}
									}
								}
								if retryResp, dErr := state.client.Do(retryReq); dErr == nil && retryResp != nil {
									if rb, _, _ := readBoundedHTTPBody(retryResp, oracleBodyCap, 2*time.Second); len(rb) > 0 || retryResp.StatusCode > 0 {
										resp.StatusCode = retryResp.StatusCode
										bodyBytes = rb
										bodyStr = string(rb)
										hdrMap = map[string]string{}
										for k := range retryResp.Header {
											hdrMap[strings.ToLower(k)] = retryResp.Header.Get(k)
										}
										fc = ClassifyFailure(resp.StatusCode, hdrMap, bodyStr)
									}
									_ = retryResp.Body.Close()
								}
							}
						}
					}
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
				prevRepSig := ""
				zeroProgressStreak := 0
				for wave := 1; unlimitedWaves || wave < maxWaves; wave++ {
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
					if zeroProgressStreak >= stallCutoff {
						break
					}
					hitRateOrFP := false
					for _, pr := range probeResults {
						if pr.StatusCode == 429 || pr.WAFVendor == "cloudflare" {
							hitRateOrFP = true
							break
						}
					}
					if hitRateOrFP {
						_ = WaitTargetGuard(ctx, t.taskID, targetURL)
						if t.taskID > 0 {
							_ = triggerEgressRotate(t.taskID, extractHostFromRawURL(targetURL), "bypass_probe_wave")
						}
					}
					wafHint := curRep.DetectedWAF
					if wave > 2 && wafHint == "" {
						wafHint = "generic"
					}
					survJoined := strings.Join(curRep.SurvivingTokens, "")
					spec := payload.AdaptiveSpec{
						VulnClass:      cls,
						WAFVendor:      wafHint,
						CSPHeader:      args.CSPHeader,
						BaseValue:      args.BaseValue,
						Nonce:          shortProbeNonce(),
						TargetHost:     extractHostFromRawURL(targetURL),
						SurvivingChars: survJoined,
						BlockedTokens:  curRep.BlockedTokens,
					}
					// 1. Standalone procedural + constraint-checked synthesis (works with zero external corpus)
					cands := payload.SynthesizeAdaptivePayloads(spec)
					// 2. If user passed custom probes or procedural wave > 1 needs mutation, mutate non-baseline inputs
					if wave >= 2 {
						var customRaw []string
						for _, cp := range args.CustomProbes {
							customRaw = append(customRaw, cp.Payload)
						}
						if len(customRaw) > 0 {
							cands = append(cands, payload.MutateForConstraints(customRaw, spec)...)
						}
					}
					// 3. Optional PATT RAM enrichment (only if synced, zero dependency)
					if wave >= 2 && len(cands) < 12 {
						if pattDir := PATTRepoDir(); pattDir != "" {
							if hits, herr := payload.SearchPATT(pattDir, cls+" bypass "+wafHint, "", false, 4); herr == nil && len(hits) > 0 {
								cands = append(cands, payload.ExtractInlinePayloadsFromPATT(hits, 3)...)
							}
						}
					}
					tracks := payload.SelectAdaptiveTransformTracks(curRep.BlockedTokens, survJoined, cls)
					if len(tracks) == 0 {
						tracks = [][]string{{"double_url"}}
					}
					encSet := tracks[(wave-1)%len(tracks)]
					addedWave := 0
					for idx, c := range cands {
						if ctx.Err() != nil || IsHostAuthLocked(t.taskID, targetURL) {
							break
						}
						if !c.ConstraintsMet && idx >= 4 {
							continue
						}
						if idx >= 8 && !unlimitedWaves {
							break
						}
						if suppressedSet["blocked_token:"+strings.ToLower(strings.TrimSpace(c.Technique))] {
							continue
						}
						mut := payload.TransformWebPayload(c.Payload, encSet...)
						if mut == "" {
							mut = c.Payload
						}
						method := defaultMethod
						paramIn := args.ParamIn
						contentType := ""
						headers := map[string]string(nil)
						if wave >= 2 && strings.TrimSpace(paramIn) == "" {
							switch wave % 4 {
							case 0:
								paramIn = "json"
								if callerMethod == "" {
									method = http.MethodPost
								}
								contentType = "application/json"
							case 1:
								paramIn = "multipart"
								if callerMethod == "" {
									method = http.MethodPost
								}
								contentType = "multipart/form-data"
							case 2:
								paramIn = "form"
								if callerMethod == "" {
									method = http.MethodPost
								}
								contentType = "application/x-www-form-urlencoded"
								headers = map[string]string{"X-HTTP-Method-Override": "PUT"}
							default:
								paramIn = "hpp"
								method = defaultMethod
							}
						}
						key := method + "|" + paramIn + "|" + mut
						if seenPayloads[key] {
							continue
						}
						seenPayloads[key] = true
						dp := payload.DifferentialProbe{
							ID:          fmt.Sprintf("wave%d_%d", wave, idx),
							Label:       fmt.Sprintf("adaptive_wave_%d_%s", wave, c.Technique),
							Layer:       "adaptive_bypass",
							Method:      method,
							ParamIn:     paramIn,
							Framing:     paramIn,
							Payload:     mut,
							ContentType: contentType,
							Headers:     headers,
							TokenTested: c.Technique,
							ReplayHint:  strings.Join(encSet, "->"),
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
			if t.taskID > 0 && host != "" {
				tb := GetTaskBlackboard(t.taskID)
				for _, bt := range report.BlockedTokens {
					tok := strings.TrimSpace(bt)
					if tok == "" || tok == "baseline" {
						continue
					}
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						WAFVendor:       report.DetectedWAF,
						EndpointPattern: args.URL,
						ToolName:        "bypass_probe_oracle",
						Class:           FailWAFBlock,
						Success:         false,
						Technique:       "blocked_token:" + tok,
						Directive:       report.Summary,
					})
				}
				if report.BypassDiscovered {
					if len(report.WinningBypasses) > 0 {
						for idx, wb := range report.WinningBypasses {
							if idx >= 4 {
								break
							}
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            host,
								WAFVendor:       report.DetectedWAF,
								EndpointPattern: args.URL,
								ToolName:        "bypass_probe_oracle:" + wb.Technique,
								Class:           FailWAFBlock,
								Success:         true,
								Technique:       wb.Technique,
								Encoding:        wb.Encoding,
								ContentType:     wb.ContentType,
								HeaderTrick:     wb.HeaderTrick,
								IdentityProfile: args.Session,
								Directive:       report.Summary,
							})
						}
					} else {
						tb.RecordAttemptOutcome(AttemptOutcome{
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
				}
			}

			return jsonResult(map[string]any{
				"report":                 report,
				"probes_executed":        len(probeResults),
				"probe_results":          probeResults,
				"skipped_probes_dry_run": skippedWrites,
				"exploitation_mode":      t.EffectiveExploitationMode(),
				"mode_guidance":          payloadModeGuidance(t.EffectiveExploitationMode()),
			})
		},
	)
}

func buildOracleHTTPRequest(ctx context.Context, method, targetURL, paramName, overrideIn string, p payload.DifferentialProbe) (*http.Request, error) {
	inLoc := strings.ToLower(strings.TrimSpace(p.ParamIn))
	if overrideIn != "" && p.Layer == "baseline" {
		inLoc = strings.ToLower(strings.TrimSpace(overrideIn))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var req *http.Request
	var err error
	switch inLoc {
	case "json":
		doc := map[string]any{paramName: p.Payload}
		jb, _ := json.Marshal(doc)
		req, err = http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(jb))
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
		req, err = http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(fv.Encode()))
		if req != nil {
			ct := p.ContentType
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", ct)
		}
	case "multipart":
		boundary := "----ArtexOracleBoundary8x3m"
		bodyStr := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=%q\r\n\r\n%s\r\n--%s--\r\n", boundary, paramName, p.Payload, boundary)
		req, err = http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(bodyStr))
		if req != nil {
			req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
		}
	case "xml":
		bodyStr := p.Payload
		if !strings.HasPrefix(strings.TrimSpace(bodyStr), "<") {
			bodyStr = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><request><%s>%s</%s></request>`, paramName, bodyStr, paramName)
		}
		req, err = http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(bodyStr))
		if req != nil {
			ct := p.ContentType
			if ct == "" {
				ct = "application/xml"
			}
			req.Header.Set("Content-Type", ct)
		}
	case "hpp":
		u, uerr := url.Parse(targetURL)
		if uerr != nil {
			return nil, uerr
		}
		q := u.Query()
		q.Add(paramName, "1")
		q.Add(paramName, p.Payload)
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	case "cookie":
		req, err = http.NewRequestWithContext(ctx, method, targetURL, nil)
		if req != nil {
			req.AddCookie(&http.Cookie{Name: paramName, Value: p.Payload})
		}
	case "path_param":
		u, uerr := url.Parse(targetURL)
		if uerr != nil {
			return nil, uerr
		}
		seg := strings.TrimSpace(p.Payload)
		if !strings.HasPrefix(seg, ";") {
			seg = ";" + paramName + "=" + url.QueryEscape(seg)
		}
		u.Path = strings.TrimRight(u.Path, "/") + seg
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	case "header":
		req, err = http.NewRequestWithContext(ctx, method, targetURL, nil)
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
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	}
	if err != nil || req == nil {
		return nil, err
	}
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

func truncateOracleSnippet(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if fb := EffectiveMaxFieldBytes(); fb > 0 && (maxBytes <= 0 || fb < maxBytes) {
		maxBytes = fb
	}
	if tLim := EffectiveTruncateLimit(); tLim > 0 && (maxBytes <= 0 || tLim < maxBytes) {
		maxBytes = tLim
	}
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return truncateUTF8Bytes(s, maxBytes) + "..."
}

func (t *ToolSet) payloadCraftAdaptive() actool.CoreTool {
	encDesc := "Optional encoder chain (" + strings.Join(payload.SupportedWebEncoders(), "|") + ")"
	return readTool(
		"payload_craft_adaptive",
		"Synthesize context-aware, constraint-enforced, procedural, and Blackboard-informed exploit/verification payloads across web, api, cloud, android, and custom protocols. Supports caller-authored custom_candidates (mutated procedurally around surviving_chars/blocked_tokens without depending on PayloadsAllTheThings), applies each independent WinningBypass cleanly, emits copy-paste http_replay recipes, and optionally enriches from PayloadsAllTheThings when present.",
		obj(map[string]any{
			"domain":            str("Target domain: web|api|cloud|android|custom (default web)"),
			"vuln_class":        str("Vulnerability class or custom label (e.g. xss|sqli|rce|ssti|traversal|ssrf|deserialization|xxe|prototype_pollution|crlf|auth_bypass|redirect|cors|graphql|jwt|grpc|websocket|smuggling|cloud_metadata|k8s_rbac|cicd|firebase_baas|android_*|<custom>)"),
			"target_url":        str("Target URL or host (used to look up TaskBlackboard KnownWAF, SuppressedVectors, WinningBypasses, and build http_replay)"),
			"method":            str("HTTP method hint for http_replay (default GET or inherited from WinningBypass)"),
			"param_name":        str("Target parameter/field name for http_replay (default q)"),
			"param_in":          str("Target placement hint: query|form|json|multipart|hpp|cookie|path_param|xml|header"),
			"reflection_body":   str("Optional observed HTML/HTTP response body to auto-detect reflection context and surviving characters"),
			"marker":            str("Canary marker inside reflection_body"),
			"context":           str("Explicit context if known (html_text|html_attr_dq|css_style|js_string|uri_attr|sql_int|cmd_posix|template|graphql|jwt|cloud|adb|frida)"),
			"waf_vendor":        str("Detected WAF vendor if known (e.g. cloudflare, modsecurity, aws_waf, revproxy_gw, generic)"),
			"stack_hint":        str("Backend/target stack hint (e.g. liferay, spring, postgres, mysql, node, jinja2, flutter)"),
			"csp_header":        str("Observed Content-Security-Policy header"),
			"base_value":        str("Benign baseline value (default '1')"),
			"callback_url":      str("OAST / controlled callback URL for OOB verification"),
			"surviving_chars":   str("Observed surviving metacharacters"),
			"blocked_tokens":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Blocked tokens/delimiters observed on target (combined with TaskBlackboard SuppressedVectors)"},
			"custom_candidates": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Caller/LLM-authored raw payloads or templates to procedurally mutate against surviving_chars/blocked_tokens and pair with WinningBypasses"},
			"encoders":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": encDesc},
			"include_patt":      boolp("Optionally enrich candidates from local PayloadsAllTheThings index if available (default true; works cleanly if false or uncloned)"),
			"patt_query":        str("Optional PayloadsAllTheThings query override"),
			"limit":             intp("Maximum adaptive payloads to return (default 20)"),
		}, "vuln_class"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain           string   `json:"domain"`
				VulnClass        string   `json:"vuln_class"`
				TargetURL        string   `json:"target_url"`
				Method           string   `json:"method"`
				ParamName        string   `json:"param_name"`
				ParamIn          string   `json:"param_in"`
				ReflectionBody   string   `json:"reflection_body"`
				Marker           string   `json:"marker"`
				Context          string   `json:"context"`
				WAFVendor        string   `json:"waf_vendor"`
				StackHint        string   `json:"stack_hint"`
				CSPHeader        string   `json:"csp_header"`
				BaseValue        string   `json:"base_value"`
				CallbackURL      string   `json:"callback_url"`
				SurvivingChars   string   `json:"surviving_chars"`
				BlockedTokens    []string `json:"blocked_tokens"`
				CustomCandidates []string `json:"custom_candidates"`
				Encoders         []string `json:"encoders"`
				IncludePATT      *bool    `json:"include_patt"`
				PATTQuery        string   `json:"patt_query"`
				Limit            int      `json:"limit"`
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
			var hostSuppressed []string
			if t.taskID > 0 && strings.TrimSpace(a.TargetURL) != "" {
				intel := GetTaskBlackboard(t.taskID).QueryHostIntelligence(extractHostFromRawURL(a.TargetURL), a.TargetURL)
				if waf == "" {
					waf = intel.KnownWAF
				}
				hostBypasses = intel.WinningBypasses
				hostSuppressed = intel.SuppressedVectors
			}

			blockedSeen := map[string]bool{}
			var mergedBlocked []string
			addBlocked := func(tok string) {
				tok = strings.TrimSpace(tok)
				low := strings.ToLower(tok)
				if low == "" || blockedSeen[low] {
					return
				}
				blockedSeen[low] = true
				mergedBlocked = append(mergedBlocked, tok)
			}
			for _, bt := range a.BlockedTokens {
				addBlocked(bt)
			}
			for _, st := range hostSuppressed {
				if strings.HasPrefix(st, "blocked_token:") {
					addBlocked(strings.TrimPrefix(st, "blocked_token:"))
				}
			}

			spec := payload.AdaptiveSpec{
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
				BlockedTokens:  mergedBlocked,
			}
			var cands []payload.AdaptiveCandidate
			if len(a.CustomCandidates) > 0 {
				cands = append(cands, payload.MutateForConstraints(a.CustomCandidates, spec)...)
			}
			cands = append(cands, payload.SynthesizeAdaptivePayloads(spec)...)

			wantPATT := a.IncludePATT == nil || *a.IncludePATT
			var pattHits []payload.PATTHit
			capProf := EffectiveCapabilityProfile(t.taskID)
			if wantPATT {
				if pattDir := PATTRepoDir(); pattDir != "" {
					pq := strings.TrimSpace(a.PATTQuery)
					if pq == "" {
						pq = strings.TrimSpace(a.VulnClass + " " + a.WAFVendor + " " + a.StackHint)
					}
					pattLimit := capProf.PATTSearchLimit
					if capProf.IsKnobUnlimited(pattLimit) {
						pattLimit = math.MaxInt32
					} else if pattLimit <= 0 {
						pattLimit = 5
					}
					if hits, err := payload.SearchPATT(pattDir, pq, "", false, pattLimit); err == nil {
						pattHits = hits
						cands = append(cands, payload.ExtractInlinePayloadsFromPATT(hits, 2)...)
					}
				}
			}

			type replaySpec struct {
				Method      string            `json:"method"`
				URL         string            `json:"url,omitempty"`
				ParamName   string            `json:"param_name"`
				ParamIn     string            `json:"param_in"`
				ContentType string            `json:"content_type,omitempty"`
				Headers     map[string]string `json:"headers,omitempty"`
				Value       string            `json:"value"`
			}
			buildReplay := func(val, ct, hdrTrick string) *replaySpec {
				if strings.TrimSpace(a.TargetURL) == "" {
					return nil
				}
				m := strings.ToUpper(strings.TrimSpace(a.Method))
				pi := strings.ToLower(strings.TrimSpace(a.ParamIn))
				if ct != "" && pi == "" {
					switch {
					case strings.Contains(strings.ToLower(ct), "json"):
						pi = "json"
					case strings.Contains(strings.ToLower(ct), "multipart"):
						pi = "multipart"
					case strings.Contains(strings.ToLower(ct), "xml"):
						pi = "xml"
					default:
						pi = "form"
					}
				}
				if pi == "" {
					pi = "query"
				}
				if m == "" {
					if pi == "query" || pi == "hpp" || pi == "cookie" || pi == "path_param" {
						m = http.MethodGet
					} else {
						m = http.MethodPost
					}
				}
				pn := strings.TrimSpace(a.ParamName)
				if pn == "" {
					pn = "q"
				}
				hdrs := map[string]string{}
				if hk, hv, ok := strings.Cut(hdrTrick, ":"); ok && strings.TrimSpace(hk) != "" {
					hdrs[strings.TrimSpace(hk)] = strings.TrimSpace(hv)
				}
				if len(hdrs) == 0 {
					hdrs = nil
				}
				return &replaySpec{
					Method:      m,
					URL:         strings.TrimSpace(a.TargetURL),
					ParamName:   pn,
					ParamIn:     pi,
					ContentType: ct,
					Headers:     hdrs,
					Value:       val,
				}
			}

			type craftedPayload struct {
				Payload        string      `json:"payload"`
				Technique      string      `json:"technique"`
				Context        string      `json:"context,omitempty"`
				Transformed    string      `json:"transformed,omitempty"`
				EncoderUsed    string      `json:"encoder_used,omitempty"`
				ConstraintsMet bool        `json:"constraints_met,omitempty"`
				HTTPReplay     *replaySpec `json:"http_replay,omitempty"`
			}
			limit := a.Limit
			unlimitedCraft := a.Limit <= 0 && capProf.IsKnobUnlimited(capProf.PayloadCraftMaxLimit)
			if limit <= 0 && !unlimitedCraft {
				limit = capProf.PayloadCraftMaxLimit
				if limit <= 0 {
					limit = 20
				}
			}

			outList := make([]craftedPayload, 0, len(cands)*(1+len(hostBypasses)))
			for _, c := range cands {
				if !unlimitedCraft && len(outList) >= limit {
					break
				}
				if len(a.Encoders) > 0 {
					tr := payload.TransformWebPayload(c.Payload, a.Encoders...)
					outList = append(outList, craftedPayload{
						Payload:        c.Payload,
						Technique:      c.Technique,
						Context:        c.Context,
						Transformed:    tr,
						EncoderUsed:    strings.Join(a.Encoders, "->"),
						ConstraintsMet: c.ConstraintsMet,
						HTTPReplay:     buildReplay(tr, "", ""),
					})
					continue
				}
				if len(hostBypasses) == 0 {
					outList = append(outList, craftedPayload{
						Payload:        c.Payload,
						Technique:      c.Technique,
						Context:        c.Context,
						ConstraintsMet: c.ConstraintsMet,
						HTTPReplay:     buildReplay(c.Payload, "", ""),
					})
					continue
				}
				// Apply each WinningBypass independently instead of stacking incompatible encodings
				// from distinct historical wins into a corrupted single chain.
				emittedRaw := false
				for _, wb := range hostBypasses {
					if !unlimitedCraft && len(outList) >= limit {
						break
					}
					cp := craftedPayload{
						Payload:        c.Payload,
						Technique:      c.Technique,
						Context:        c.Context,
						ConstraintsMet: c.ConstraintsMet,
					}
					sendVal := c.Payload
					if wb.Encoding != "" {
						cp.Transformed = payload.TransformWebPayload(c.Payload, wb.Encoding)
						cp.EncoderUsed = wb.Encoding
						sendVal = cp.Transformed
					} else {
						emittedRaw = true
					}
					noteParts := []string{}
					if wb.ContentType != "" {
						noteParts = append(noteParts, "content_type="+wb.ContentType)
					}
					if wb.HeaderTrick != "" {
						noteParts = append(noteParts, "header="+wb.HeaderTrick)
					}
					if len(noteParts) > 0 {
						cp.Technique += " [" + strings.Join(noteParts, ", ") + "]"
					}
					cp.HTTPReplay = buildReplay(sendVal, wb.ContentType, wb.HeaderTrick)
					outList = append(outList, cp)
				}
				if !emittedRaw && (!unlimitedCraft && len(outList) < limit || unlimitedCraft) {
					outList = append(outList, craftedPayload{
						Payload:        c.Payload,
						Technique:      c.Technique,
						Context:        c.Context,
						ConstraintsMet: c.ConstraintsMet,
						HTTPReplay:     buildReplay(c.Payload, "", ""),
					})
				}
			}

			mode := t.EffectiveExploitationMode()
			return jsonResult(map[string]any{
				"domain":              a.Domain,
				"vuln_class":          a.VulnClass,
				"detected_context":    detectedCtx,
				"surviving_chars":     surv,
				"blocked_tokens":      mergedBlocked,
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
	encs := strings.Join(payload.SupportedWebEncoders(), ", ")
	wraps := strings.Join(payload.SupportedWrapModes(), "|")
	return readTool(
		"payload_transform_pipeline",
		"Transform an input payload or token through one or more ordered encoding/signing pipelines ("+encs+") and optional protocol framing ("+wraps+").",
		obj(map[string]any{
			"payload":    str("Raw input payload string (or JSON claims for jwt_alg_none)"),
			"encoders":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Ordered encoder/signing chain: " + encs},
			"wrap_mode":  str("Optional framing wrapper: " + wraps + " (default raw)"),
			"field_name": str("Parameter/field name used for json_field, multipart_form, hpp, or oversize_json wrapping"),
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
			case "hpp":
				wrapped = url.QueryEscape(field) + "=1&" + url.QueryEscape(field) + "=" + url.QueryEscape(transformed)
			case "oversize_json":
				b, _ := json.Marshal(map[string]any{"_pad": strings.Repeat("a", 8200), field: transformed})
				wrapped = string(b)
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
			rawTarget := strings.TrimSpace(a.TargetURL)
			if rawTarget == "" {
				return toolError("target_url is required"), nil
			}
			scopeURL := rawTarget
			if !strings.Contains(scopeURL, "://") {
				scopeURL = "https://" + scopeURL
			}
			if allowed, reason := t.checkTaskScope(scopeURL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}
			host := extractHostFromRawURL(rawTarget)
			if host == "" {
				host = strings.ToLower(rawTarget)
			}
			proofSummary := a.ProofSummary
			if fb := EffectiveMaxFieldBytes(); fb > 0 && len(proofSummary) > fb {
				proofSummary = truncateUTF8Bytes(proofSummary, fb)
			}
			tb := GetTaskBlackboard(t.taskID)
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				WAFVendor:       a.WAFVendor,
				EndpointPattern: rawTarget,
				ToolName:        "bypass_record_winning",
				Class:           FailWAFBlock,
				Success:         true,
				Technique:       a.Technique,
				Encoding:        a.Encoding,
				ContentType:     a.ContentType,
				HeaderTrick:     a.HeaderTrick,
				IdentityProfile: a.IdentityProfile,
				Directive:       proofSummary,
			})
			intel := tb.QueryHostIntelligence(host, rawTarget)
			return jsonResult(map[string]any{
				"recorded":   true,
				"host":       host,
				"host_intel": intel,
			})
		},
	)
}
