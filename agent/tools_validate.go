package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/payload"

	actool "github.com/Autumn-27/norma/tool"
)

// validate_finding（v0.4.92 验证层冲刺）：按漏洞类别跑程序化验证探针并对响应做
// 机械断言——XBOW validators / AIxCC PoV 范式的平台落地。与 evidence_check 的
// 静态 13 项互补：这里发真实探针（走出口代理+流量录制），输出机器可判定的
// verdict 与证据标记 validate:<token>:pass，引用进 report_finding 即完成机验闭环。
//
// 作为工具（而非 server 内部钩子）是有意的：探针是对目标的主动请求，走 guard
// 的 PreToolUse 审查链（规则+Judge），探针响应进证据回验台账，全部与普通工具
// 同一纪律。v1 非阻断：validator 结果是加分证据，不影响上报路径。
func (t *ToolSet) validateFinding() actool.CoreTool {
	return writeTool("validate_finding",
		"按漏洞类别自动跑程序化验证探针（XBOW validators 范式）：注入唯一 token 变体并对响应做机械断言，输出机器可判定的 pass/warn/fail 与证据标记。"+
			"当前支持：RCE/命令注入、XSS、SSRF、SQL注入(报错/布尔/延时)、目录穿越/任意文件读、SSTI模板注入、开放重定向、JWT/Auth 绕过、XXE、反序列化(OOB/报错)、原型链污染、CRLF/HTTP走私、CORS 配置缺陷；支持 query/form/json/xml/multipart/header/cookie/path 全位置注入。"+
			"pass 时自动晋升 Verified 原语并输出证据标记 validate:<token>:pass——将其原样写进 report_finding 的 evidence，即完成机验与利用链双闭环。",
		obj(map[string]any{
			"vulnclass": map[string]any{
				"type":        "string",
				"description": "漏洞类别（RCE/XSS/SSRF/SQLi/目录穿越/SSTI/开放重定向/JWT越权/XXE/Deserialization/PrototypePollution/CRLF/CORS/CachePoisoning）",
			},
			"url":      map[string]any{"type": "string", "description": "含参数或目标路径的 URL；探针按 param_in 注入到对应位置"},
			"param":    map[string]any{"type": "string", "description": "要注入的参数/字段/Header/Cookie 名（cors/xml-body/auth 场景可省略）"},
			"param_in": map[string]any{"type": "string", "description": "可选：注入位置 query(默认)|form|json|xml|multipart|header|cookie|path"},
			"method":   map[string]any{"type": "string", "description": "可选：HTTP 方法（GET/POST/PUT/PATCH/DELETE 等；form/json/xml/multipart 缺省自动用 POST）"},
			"headers":  map[string]any{"type": "object", "description": "可选：附加 HTTP 请求头（如 Cookie / Authorization / Content-Type）"},
			"body":     map[string]any{"type": "string", "description": "可选：请求体模板（JSON/XML/Form 基线；若含 {payload} 占位符将原样替换）"},
			"payload": map[string]any{
				"type":        "string",
				"description": "可选：前置验证 payload（自动置于内建探针集之前优先检测）",
			},
			"wait_seconds": map[string]any{
				"type":        "integer",
				"description": "可选：SSRF/XXE/反序列化 OOB 回连等待秒数（默认 8，3-30）",
			},
			"insecure": map[string]any{
				"type":        "boolean",
				"description": "可选：跳过 TLS 证书校验（自签名目标用）",
			},
			"http11_fallback": map[string]any{
				"type":        "boolean",
				"description": "可选：强制回退 HTTP/1.1 传输以探测 H2/H1 解析器差异",
			},
			"baseline_url": map[string]any{
				"type":        "string",
				"description": "可选（通用差分/不变量验证）：对照组基线 URL（省略则复用 url 去除 payload 或默认基线）",
			},
			"baseline_headers": map[string]any{
				"type":        "object",
				"description": "可选（通用差分/不变量验证）：对照组请求头（如低权/匿名凭据）",
			},
			"baseline_body": map[string]any{
				"type":        "string",
				"description": "可选（通用差分/不变量验证）：对照组请求体",
			},
			"expect_status": map[string]any{
				"type":        "integer",
				"description": "可选（通用差分/不变量验证）：探针期望 HTTP 状态码（如 200）",
			},
			"expect_contains": map[string]any{
				"type":        "string",
				"description": "可选（通用差分/不变量验证）：探针响应必须包含的特征子串（基线中不应出现）",
			},
			"expect_absent": map[string]any{
				"type":        "string",
				"description": "可选（通用差分/不变量验证）：探针响应必须不包含的拒绝子串",
			},
			"expect_header": map[string]any{
				"type":        "string",
				"description": "可选（通用差分/不变量验证）：探针响应必须包含的响应头 'Key: ValueSubstring'",
			},
			"min_delta_ms": map[string]any{
				"type":        "integer",
				"description": "可选（通用差分/不变量验证）：探针相对基线的最小耗时增量（毫秒，如延时/盲注/资源不变量）",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				VulnClass       string            `json:"vulnclass"`
				URL             string            `json:"url"`
				Param           string            `json:"param"`
				ParamIn         string            `json:"param_in"`
				Method          string            `json:"method"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				Payload         string            `json:"payload"`
				WaitSeconds     int               `json:"wait_seconds"`
				Insecure        bool              `json:"insecure"`
				HTTP11Fallback  bool              `json:"http11_fallback"`
				BaselineURL     string            `json:"baseline_url"`
				BaselineHeaders map[string]string `json:"baseline_headers"`
				BaselineBody    string            `json:"baseline_body"`
				ExpectStatus    int               `json:"expect_status"`
				ExpectContains  string            `json:"expect_contains"`
				ExpectAbsent    string            `json:"expect_absent"`
				ExpectHeader    string            `json:"expect_header"`
				MinDeltaMs      int               `json:"min_delta_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
			}
			vc := db.NormalizeVulnClass(a.VulnClass)
			lowRaw := strings.ToLower(strings.TrimSpace(a.VulnClass) + " " + vc)
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url 必填"), nil
			}
			hasInvariantPred := a.ExpectStatus > 0 || a.ExpectContains != "" || a.ExpectAbsent != "" || a.ExpectHeader != "" || a.MinDeltaMs > 0 || strings.TrimSpace(a.BaselineURL) != ""
			builtInRunner := classifyBuiltInValidatorRunner(lowRaw, vc)
			var runner string
			if hasInvariantPred && builtInRunner == "" {
				runner = "generic_invariant"
			} else if builtInRunner != "" {
				if hasInvariantPred && (strings.Contains(lowRaw, "invariant") || strings.Contains(lowRaw, "logic") || strings.Contains(lowRaw, "race")) {
					runner = "generic_invariant"
				} else {
					runner = builtInRunner
				}
			} else if hasInvariantPred || strings.Contains(lowRaw, "invariant") || strings.Contains(lowRaw, "logic") || strings.Contains(lowRaw, "cache") || strings.Contains(lowRaw, "race") || strings.Contains(lowRaw, "custom") {
				runner = "generic_invariant"
			} else {
				return actool.Errorf(fmt.Sprintf("类别 %q（归一自 %q）暂无内置专有 validator；可补充 expect_status / expect_contains / expect_header / min_delta_ms 或 baseline_url 启用通用差分不变量验证（generic_invariant）", vc, a.VulnClass)), nil
			}
			paramIn := strings.ToLower(strings.TrimSpace(a.ParamIn))
			if paramIn == "" {
				paramIn = "query"
			}
			switch paramIn {
			case "query", "form", "json", "xml", "multipart", "header", "cookie", "path":
			default:
				return actool.Errorf(fmt.Sprintf("不支持的 param_in %q；支持 query|form|json|xml|multipart|header|cookie|path", a.ParamIn)), nil
			}
			if runner != "auth" && runner != "cors" && runner != "xxe" && runner != "crlf" && runner != "deserialization" && runner != "cache_poisoning" && runner != "generic_invariant" && strings.TrimSpace(a.Param) == "" {
				return actool.Errorf("param 必填（auth/cors/xxe/crlf/deserialization/cache_poisoning/generic_invariant 类别可省略）"), nil
			}
			spec := validators.TargetSpec{
				Method:         strings.ToUpper(strings.TrimSpace(a.Method)),
				ParamIn:        paramIn,
				Headers:        a.Headers,
				BaseBody:       a.Body,
				HTTP11Fallback: a.HTTP11Fallback,
				TaskID:         t.taskID,
			}
			if strings.TrimSpace(a.Payload) != "" {
				spec.HintPayloads = []string{a.Payload}
			}
			preMethod := spec.Method
			if preMethod == "" {
				if runner == "generic_invariant" && strings.TrimSpace(a.Body) != "" {
					preMethod = http.MethodPost
				} else {
					switch paramIn {
					case "form", "json", "xml", "multipart":
						preMethod = http.MethodPost
					default:
						preMethod = http.MethodGet
					}
				}
			}
			relSlot, pErr := t.preflightProgramHTTP(ctx, preMethod, a.URL)
			if pErr != nil {
				return actool.Errorf(fmt.Sprintf("target rejected by scope/program guard: %v", pErr)), nil
			}
			relSlot()
			if err := verifyProxiedTargetIPs(ctx, t.taskID, a.URL); err != nil {
				return actool.Errorf(fmt.Sprintf("target rejected by RoE/SSRF guard: %v", err)), nil
			}
			if bURLTrim := strings.TrimSpace(a.BaselineURL); bURLTrim != "" && bURLTrim != strings.TrimSpace(a.URL) {
				bRel, bErr := t.preflightProgramHTTP(ctx, preMethod, bURLTrim)
				if bErr != nil {
					return actool.Errorf(fmt.Sprintf("baseline_url rejected by scope/program guard: %v", bErr)), nil
				}
				bRel()
				if err := verifyProxiedTargetIPs(ctx, t.taskID, bURLTrim); err != nil {
					return actool.Errorf(fmt.Sprintf("baseline_url rejected by RoE/SSRF guard: %v", err)), nil
				}
			}
			client, err := t.buildValidatorHTTPClient(nil, false, a.Insecure, t.scaledExecTimeout(ctx, 30*time.Second))
			if err != nil {
				return actool.Errorf(fmt.Sprintf("构建探针客户端失败: %v", err)), nil
			}

			token := validators.NewToken()
			tb := GetTaskBlackboard(t.taskID)
			capProf := EffectiveCapabilityProfile(t.taskID)
			hostIntel := tb.QueryHostIntelligence(extractHostFromRawURL(a.URL), a.URL)
			spec.WAFVendor = hostIntel.KnownWAF
			ApplyCapabilityToTargetSpec(&spec, capProf)
			if bp := tb.ActiveBypassPolicyForEndpoint(extractHostFromRawURL(a.URL), a.URL); bp != nil {
				if spec.Headers == nil {
					spec.Headers = map[string]string{}
				}
				if bp.ContentType != "" && headerCI(spec.Headers, "Content-Type") == "" {
					spec.Headers["Content-Type"] = bp.ContentType
				}
				if bp.HeaderTrick != "" {
					if hk, hv, ok := strings.Cut(bp.HeaderTrick, ":"); ok {
						hk = strings.TrimSpace(hk)
						if headerCI(spec.Headers, hk) == "" {
							spec.Headers[hk] = strings.TrimSpace(hv)
						}
					}
				}
			}
			if hostIntel.KnownWAF != "" {
				var warm []string
				seenWarm := map[string]bool{}
				for _, c := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
					VulnClass:  runner,
					WAFVendor:  hostIntel.KnownWAF,
					Nonce:      token,
					BaseValue:  "1",
					TargetHost: extractHostFromRawURL(a.URL),
				}) {
					if !seenWarm[c.Payload] {
						seenWarm[c.Payload] = true
						warm = append(warm, c.Payload)
					}
				}
				baseWarm := append([]string(nil), warm...)
				var boosted []string
				for _, wb := range hostIntel.WinningBypasses {
					if wb.Encoding == "" {
						continue
					}
					for _, raw := range baseWarm {
						tr := payload.TransformWebPayload(raw, wb.Encoding)
						if tr != "" && !seenWarm[tr] {
							seenWarm[tr] = true
							boosted = append(boosted, tr)
						}
					}
				}
				warm = append(boosted, warm...)
				if len(warm) > 0 {
					spec.WarmPayloads = warm
				}
			}
			var res *validators.Result
			switch runner {
			case "rce":
				res = validators.RunRCE(ctx, client, a.URL, a.Param, token, spec)
			case "xss":
				oob, cleanup := t.buildValidatorOOB("xss-val-"+token, token, a.WaitSeconds)
				if cleanup != nil {
					defer cleanup()
				}
				res = validators.RunXSS(ctx, client, a.URL, a.Param, token, validators.XSSOptions{
					Browser:  true,
					ProxyURL: t.egressProxy,
					OOBURL:   oob.Base,
					Spec:     &spec,
				})
			case "ssrf":
				res = t.runSSRFValidate(ctx, client, a.URL, a.Param, token, a.WaitSeconds, &spec)
			case "sqli":
				res = validators.RunSQLi(ctx, client, a.URL, a.Param, token, spec)
			case "traversal":
				res = validators.RunTraversal(ctx, client, a.URL, a.Param, token, spec)
			case "ssti":
				res = validators.RunSSTI(ctx, client, a.URL, a.Param, token, spec)
			case "redirect":
				res = validators.RunOpenRedirect(ctx, client, a.URL, a.Param, token, spec)
			case "auth":
				res = validators.RunAuthBypass(ctx, client, a.URL, a.Param, token, spec)
			case "xxe":
				oob, cleanup := t.buildValidatorOOB("xxe-val-"+token, token, a.WaitSeconds)
				if cleanup != nil {
					defer cleanup()
				}
				res = validators.RunXXE(ctx, client, a.URL, a.Param, token, oob, spec)
			case "deserialization":
				oob, cleanup := t.buildValidatorOOB("deser-val-"+token, token, a.WaitSeconds)
				if cleanup != nil {
					defer cleanup()
				}
				res = validators.RunDeserialization(ctx, client, a.URL, a.Param, token, oob, spec)
			case "prototype_pollution":
				res = validators.RunPrototypePollution(ctx, client, a.URL, a.Param, token, spec)
			case "crlf":
				res = validators.RunHTTPDesyncCRLF(ctx, client, a.URL, a.Param, token, spec)
			case "cors":
				res = validators.RunCORS(ctx, client, a.URL, a.Param, token, spec)
			case "cache_poisoning":
				res = validators.RunCachePoisoning(ctx, client, a.URL, a.Param, token, spec)
			case "generic_invariant":
				res = runGenericInvariantDiffForTool(t, ctx, client, a.URL, a.Method, a.Headers, a.Body, a.BaselineURL, a.BaselineHeaders, a.BaselineBody, a.ExpectStatus, a.ExpectContains, a.ExpectAbsent, a.ExpectHeader, a.MinDeltaMs, token, spec)
			}

			var regPrimID string
			if res != nil {
				winTech := ""
				var firstErrSample string
				for _, pr := range res.Probes {
					if pr.Hit && winTech == "" {
						winTech = pr.Name
					}
					if !pr.Hit && firstErrSample == "" && strings.TrimSpace(pr.Detail) != "" {
						dl := strings.ToLower(pr.Detail)
						if strings.Contains(dl, "waf") || strings.Contains(pr.Detail, "模板引擎异常") ||
							strings.Contains(dl, "sql") || strings.Contains(dl, "301") || strings.Contains(dl, "302") ||
							strings.Contains(dl, "csp") || strings.Contains(dl, "redirect") || strings.Contains(dl, "429") ||
							strings.Contains(dl, "403") || strings.Contains(dl, "syntax") {
							firstErrSample = pr.Detail
						}
					}
				}
				if firstErrSample == "" && strings.TrimSpace(res.Note) != "" {
					firstErrSample = strings.TrimSpace(res.Note)
				}
				outcomeCls := FailNone
				if res.RateLimited {
					outcomeCls = FailRateLimited
				} else if res.WAFBlocked {
					outcomeCls = FailWAFBlock
				} else if res.Verdict != validators.VerdictPass && firstErrSample != "" {
					if fcDiag := ClassifyFailure(0, nil, firstErrSample); fcDiag.Class != FailNone {
						outcomeCls = fcDiag.Class
					} else if strings.Contains(strings.ToLower(firstErrSample), "csp") {
						outcomeCls = FailCSPOrSinkBlocked
					} else if strings.Contains(firstErrSample, "WAF") {
						outcomeCls = FailWAFBlock
					} else if strings.Contains(firstErrSample, "模板引擎异常") || strings.Contains(firstErrSample, "未触发数据库错误签名") && strings.Contains(strings.ToLower(res.Note), "syntax") {
						outcomeCls = FailSQLOrTemplateSyntax
					}
				}
				valHost := extractHostFromRawURL(a.URL)
				if outcomeCls != FailNone {
					if outcomeCls == FailHumanChallenge {
						_ = t.maybeTriggerHumanClearance(ctx, a.URL, 0, FailureClassification{
							Class:     FailHumanChallenge,
							Directive: firstErrSample,
						}, true)
					}
					pivots := []string{"rotate_egress", "waf_evasion_encoding"}
					directive := "Validator observed blocking (" + firstErrSample + "); rotate egress or mutate encoding/Content-Type."
					switch outcomeCls {
					case FailRateLimited:
						pivots = []string{"rotate_egress", "throttle_rps"}
					case FailCSPOrSinkBlocked:
						pivots = []string{"csp_script_gadget", "dangling_markup", "jsonp_bypass"}
						directive = "Validator observed strict CSP (" + firstErrSample + "); test JSONP/script-gadget/base-uri vectors."
					case FailRedirectAuthGate, FailRedirectMethodDrop, FailRedirectLoop:
						pivots = []string{"refresh_session_auth", "preserve_307_method"}
						directive = "Validator observed redirect barrier (" + firstErrSample + "); refresh auth or replay without auto-follow."
					case FailSQLOrTemplateSyntax:
						pivots = []string{"switch_sql_or_template_dialect", "adjust_quote_comment_balance"}
						directive = "Validator observed domain syntax traceback (" + firstErrSample + "); adapt dialect/delimiters and re-probe."
					}
					tb.RecordFailure(FailureClassification{
						Class:     outcomeCls,
						WAFVendor: hostIntel.KnownWAF,
						Pivots:    pivots,
						Directive: directive,
					})
					if outcomeCls == FailWAFBlock || outcomeCls == FailRateLimited {
						tb.RecordInnerExhaustion(valHost, string(outcomeCls))
					}
				} else if res.Verdict == validators.VerdictPass {
					tb.ClearInnerExhaustion(valHost)
				}
				tb.RecordAttemptOutcome(AttemptOutcome{
					Host:            extractHostFromRawURL(a.URL),
					WAFVendor:       hostIntel.KnownWAF,
					EndpointPattern: a.URL,
					ToolName:        "validate_finding",
					Class:           outcomeCls,
					Success:         res.Verdict == validators.VerdictPass,
					BenignNegative:  outcomeCls == FailNone && res.Verdict != validators.VerdictPass,
					Technique:       winTech,
					ErrorSample:     firstErrSample,
				})
			}
			if res != nil && res.Verdict == validators.VerdictPass {
				res.Marker = MintValidationMarkerWithNonce(t.taskID, "validate", res.Token)
				pClass := normalizePrimitiveClass(a.VulnClass)
				switch runner {
				case "ssrf":
					pClass = ClassSSRFPivot
				case "xss":
					pClass = ClassXSS
				case "auth", "cors":
					pClass = ClassAuthBypass
				case "crlf":
					pClass = ClassSmugglingDesync
				case "cache_poisoning":
					pClass = ClassCachePoisoning
				case "traversal", "redirect", "xxe", "sqli":
					pClass = ClassArbitraryRead
				case "rce", "ssti", "deserialization":
					pClass = ClassCodeExecution
				}
				yields := []Capability{
					{Type: "VALIDATED_VULN", Key: strings.ToUpper(runner), Value: res.Marker},
				}
				if rt := t.CRSRuntime(); len(res.Credentials) > 0 {
					for _, cr := range res.Credentials {
						prov := strings.ToUpper(cr.Provider)
						akHdr, skHdr, stHdr := "X-AWS-AccessKeyId", "X-AWS-SecretAccessKey", "X-AWS-SessionToken"
						akCap, skCap, stCap := "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"
						if strings.EqualFold(cr.Provider, "alibaba") {
							akHdr, skHdr, stHdr = "X-Alibaba-AccessKeyId", "X-Alibaba-SecretAccessKey", "X-Alibaba-SecurityToken"
							akCap, skCap, stCap = "ALIBABA_ACCESS_KEY_ID", "ALIBABA_SECRET_ACCESS_KEY", "ALIBABA_SECURITY_TOKEN"
						}
						if ak := cr.Fields["AccessKeyId"]; ak != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: akCap, Value: ak})
							if rt != nil {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "api_key",
									PrincipalTier: "cloud_" + cr.Provider,
									Header:        akHdr,
									Value:         ak,
									OriginURL:     a.URL,
								})
							}
						}
						if sk := cr.Fields["SecretAccessKey"]; sk != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: skCap, Value: sk})
							if rt != nil {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "api_key",
									PrincipalTier: "cloud_" + cr.Provider,
									Header:        skHdr,
									Value:         sk,
									OriginURL:     a.URL,
								})
							}
						}
						if st := cr.Fields["SessionToken"]; st != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: stCap, Value: st})
							if rt != nil {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "bearer",
									PrincipalTier: "cloud_" + cr.Provider,
									Header:        stHdr,
									Value:         st,
									OriginURL:     a.URL,
								})
							}
						}
						if tok := cr.Fields["access_token"]; tok != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: prov + "_ACCESS_TOKEN", Value: tok})
							if rt != nil {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "bearer",
									PrincipalTier: "cloud_" + cr.Provider,
									Header:        "Authorization",
									Value:         "Bearer " + tok,
									OriginURL:     a.URL,
								})
							}
							UpdateTaskSessionAuth(t.taskID, "default", map[string]string{"Authorization": "Bearer " + tok}, nil)
						}
						if saTok := cr.Fields["sa_token"]; saTok != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: "K8S_SA_TOKEN", Value: saTok})
							if rt != nil {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "bearer",
									PrincipalTier: "cloud_k8s",
									Header:        "Authorization",
									Value:         "Bearer " + saTok,
									OriginURL:     a.URL,
								})
							}
							UpdateTaskSessionAuth(t.taskID, "default", map[string]string{"Authorization": "Bearer " + saTok}, nil)
						}
						if camJSON := cr.Fields["cam_json"]; camJSON != "" {
							var camObj struct {
								TmpSecretId  string `json:"TmpSecretId"`
								TmpSecretKey string `json:"TmpSecretKey"`
								Token        string `json:"Token"`
							}
							if json.Unmarshal([]byte(camJSON), &camObj) == nil && camObj.TmpSecretId != "" {
								yields = append(yields, Capability{Type: "SECRET", Key: "TENCENT_TMP_SECRET_ID", Value: camObj.TmpSecretId})
								if rt != nil {
									rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "api_key", PrincipalTier: "cloud_tencent", Header: "X-Tencent-SecretId", Value: camObj.TmpSecretId, OriginURL: a.URL})
									if camObj.TmpSecretKey != "" {
										rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "api_key", PrincipalTier: "cloud_tencent", Header: "X-Tencent-SecretKey", Value: camObj.TmpSecretKey, OriginURL: a.URL})
									}
									if camObj.Token != "" {
										rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "bearer", PrincipalTier: "cloud_tencent", Header: "X-Tencent-Token", Value: camObj.Token, OriginURL: a.URL})
									}
								}
							}
						}
						if azJSON := cr.Fields["token_or_instance_json"]; azJSON != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: "AZURE_TOKEN_OR_INSTANCE_JSON", Value: azJSON})
							var azObj map[string]any
							if json.Unmarshal([]byte(azJSON), &azObj) == nil {
								if tok, _ := azObj["access_token"].(string); tok != "" && rt != nil {
									rt.RecordAuthArtifact(CRSAuthArtifact{
										Kind:          "bearer",
										PrincipalTier: "cloud_azure",
										Header:        "Authorization",
										Value:         "Bearer " + tok,
										OriginURL:     a.URL,
									})
									UpdateTaskSessionAuth(t.taskID, "default", map[string]string{"Authorization": "Bearer " + tok}, nil)
								}
							}
						}
						if metaJSON := cr.Fields["metadata_json"]; metaJSON != "" {
							yields = append(yields, Capability{Type: "SECRET", Key: prov + "_METADATA_SECRET", Value: cr.Provider})
						}
					}
				}
				prim := t.persistPrimitive(0, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Validated %s on %s [%s]", strings.ToUpper(runner), a.URL, a.Param),
					Confidence: "verified",
					Yields:     yields,
					Context: map[string]any{
						"url":         a.URL,
						"param":       a.Param,
						"param_in":    paramIn,
						"method":      preMethod,
						"marker":      res.Marker,
						"source_tool": "validate_finding",
					},
				}, true)
				regPrimID = prim.ID
			}

			respMap := map[string]any{
				"class":   res.Class,
				"verdict": string(res.Verdict),
				"token":   res.Token,
				"marker":  res.Marker,
				"probes":  res.Probes,
				"note":    res.Note,
				"hint":    hintFor(res),
			}
			if res.WAFBlocked {
				respMap["waf_blocked"] = true
			}
			if res.RateLimited {
				respMap["rate_limited"] = true
			}
			if res.RetryAfterMs > 0 {
				respMap["retry_after_ms"] = res.RetryAfterMs
			}
			if res.BlockingLayer != "" {
				respMap["blocking_layer"] = res.BlockingLayer
			}
			if len(res.SurvivingTokens) > 0 {
				respMap["surviving_tokens"] = res.SurvivingTokens
			}
			if regPrimID != "" {
				respMap["primitive_id"] = regPrimID
			}
			if len(res.Credentials) > 0 {
				respMap["credentials"] = res.Credentials
			}
			out, _ := json.Marshal(respMap)
			return actool.Text(string(out)), nil
		})
}

func hintFor(res *validators.Result) string {
	switch res.Verdict {
	case validators.VerdictPass:
		return "把证据标记 " + res.Marker + " 原样写进 report_finding 的 evidence（机验闭环），并把探针结果摘要并入证据描述。"
	case validators.VerdictWarn:
		return "部分信号确认但缺执行级证据：" + res.Note + " 可用浏览器 MCP/带外手段补强后再上报。"
	default:
		return "本组探针未命中（不代表漏洞不存在）：换注入上下文/编码方式重试，或用独立复现意图补人工证据。"
	}
}

// buildValidatorOOB provisions a shared OOB listener or OAST callback for SSRF, XXE, and deserialization validators.
func (t *ToolSet) buildValidatorOOB(labelPrefix, token string, waitSeconds int) (validators.SSRFOOB, func()) {
	rc := RuntimeConfigSnapshot()
	scale := 1.0
	if rc != nil && rc.TimeoutScale > 0 {
		scale = rc.TimeoutScale
	}
	wait := 8 * time.Second
	if waitSeconds > 0 {
		wait = time.Duration(min(max(waitSeconds, 3), 30)) * time.Second
	}
	if scale != 1.0 {
		wait = time.Duration(float64(wait) * scale)
		if wait < time.Second {
			wait = time.Second
		}
	}
	oastPollInterval := time.Duration(float64(500*time.Millisecond) * scale)
	if oastPollInterval < 100*time.Millisecond {
		oastPollInterval = 100 * time.Millisecond
	}
	listenerPollInterval := time.Duration(float64(250*time.Millisecond) * scale)
	if listenerPollInterval < 50*time.Millisecond {
		listenerPollInterval = 50 * time.Millisecond
	}

	if om := getOAST(); om != nil {
		mintTTL := max(2*time.Minute, wait*4)
		tok, err := om.Mint(t.taskID, labelPrefix, mintTTL)
		if err == nil {
			cbBase := strings.TrimRight(tok.CallbackURL, "/")
			var altURLs []string
			if tok.CallbackLDAP != "" {
				altURLs = append(altURLs, tok.CallbackLDAP)
			}
			if tok.CallbackRMI != "" {
				altURLs = append(altURLs, tok.CallbackRMI)
			}
			if tok.CallbackDNS != "" {
				altURLs = append(altURLs, "http://"+tok.CallbackDNS)
			}
			return validators.SSRFOOB{
				Base:     cbBase,
				AltBases: altURLs,
				Wait:     wait,
				WaitOOB: func(_ string, timeout time.Duration) bool {
					cur := getOAST()
					if cur == nil {
						return false
					}
					subCh, unsub := cur.Subscribe(t.taskID)
					defer unsub()
					if hits, herr := cur.Poll(t.taskID, tok.Token, 0, 10); herr == nil && len(hits) > 0 {
						return true
					}
					deadline := time.Now().Add(timeout)
					ticker := time.NewTicker(oastPollInterval)
					defer ticker.Stop()
					for time.Now().Before(deadline) {
						select {
						case it, ok := <-subCh:
							if ok && (it.Token == tok.Token || strings.Contains(it.Proto+it.Method+it.Host+it.Path+it.Peer+it.UserAgent+it.Body, tok.Token)) {
								return true
							}
						case <-ticker.C:
							if c2 := getOAST(); c2 != nil {
								if hits, herr := c2.Poll(t.taskID, tok.Token, 0, 10); herr == nil && len(hits) > 0 {
									return true
								}
							}
						}
					}
					return false
				},
			}, nil
		}
	}
	if listenerMgr != nil {
		name := "ssrf-val-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		for range 5 {
			probeLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				break
			}
			port := probeLn.Addr().(*net.TCPAddr).Port
			_ = probeLn.Close()
			if port < 1024 || port > 65535 {
				continue
			}
			if _, err := listenerMgr.Start(name, port); err == nil {
				cb := resolveConnectBack(port)
				host := strings.TrimSpace(cb.LHOST)
				if host == "" {
					host = "127.0.0.1"
				}
				cbBase := "http://" + net.JoinHostPort(host, strconv.Itoa(cb.LPORT))
				return validators.SSRFOOB{
					Base: cbBase,
					Note: cb.Via,
					Wait: wait,
					WaitOOB: func(tok string, timeout time.Duration) bool {
						deadline := time.Now().Add(timeout)
						ticker := time.NewTicker(listenerPollInterval)
						defer ticker.Stop()
						for {
							if sessions, ok := listenerMgr.Get(name); ok {
								for _, s := range sessions {
									if tok == "" || strings.Contains(s.Preview, tok) {
										return true
									}
								}
							}
							if !time.Now().Before(deadline) {
								return false
							}
							<-ticker.C
						}
					},
				}, func() { _, _ = listenerMgr.Stop(name) }
			}
		}
	}
	return validators.SSRFOOB{
		Note: "回连监听器与 OAST 均未启用，OOB 探针跳过，仅跑响应型探针。",
	}, nil
}

func classifyBuiltInValidatorRunner(lowRaw, vc string) string {
	switch {
	case strings.Contains(lowRaw, "xxe") || strings.Contains(lowRaw, "外部实体"):
		return "xxe"
	case strings.Contains(lowRaw, "deserial") || strings.Contains(lowRaw, "反序列化") || strings.Contains(lowRaw, "pickle") || strings.Contains(lowRaw, "gadget"):
		return "deserialization"
	case strings.Contains(lowRaw, "proto") || strings.Contains(lowRaw, "原型"):
		return "prototype_pollution"
	case strings.Contains(lowRaw, "crlf") || strings.Contains(lowRaw, "smuggl") || strings.Contains(lowRaw, "desync") || strings.Contains(lowRaw, "走私") || strings.Contains(lowRaw, "响应拆分"):
		return "crlf"
	case strings.Contains(lowRaw, "cache_poison") || strings.Contains(lowRaw, "cache-poison") || strings.Contains(lowRaw, "cache poisoning") || strings.Contains(lowRaw, "缓存投毒"):
		return "cache_poisoning"
	case strings.Contains(lowRaw, "cors") || strings.Contains(lowRaw, "跨域资源"):
		return "cors"
	case strings.Contains(lowRaw, "sql") || vc == "SQL注入":
		return "sqli"
	case strings.Contains(lowRaw, "ssti") || strings.Contains(lowRaw, "模板"):
		return "ssti"
	case strings.Contains(lowRaw, "travers") || strings.Contains(lowRaw, "lfi") || strings.Contains(lowRaw, "穿越") || strings.Contains(lowRaw, "遍历") || strings.Contains(lowRaw, "文件读取"):
		return "traversal"
	case strings.Contains(lowRaw, "redirect") || strings.Contains(lowRaw, "重定向"):
		return "redirect"
	case strings.Contains(lowRaw, "jwt") || strings.Contains(lowRaw, "auth") || strings.Contains(lowRaw, "越权") || strings.Contains(lowRaw, "未授权"):
		return "auth"
	case vc == "RCE" || vc == "注入" || vc == "命令注入" || vc == "代码注入" || strings.Contains(lowRaw, "rce") || strings.Contains(lowRaw, "command_injection") || strings.Contains(lowRaw, "cmd_inject") || strings.Contains(lowRaw, "命令执行") || strings.Contains(lowRaw, "代码执行"):
		return "rce"
	case vc == "XSS" || strings.Contains(lowRaw, "xss") || strings.Contains(lowRaw, "跨站脚本"):
		return "xss"
	case vc == "SSRF" || strings.Contains(lowRaw, "ssrf") || strings.Contains(lowRaw, "服务端请求伪造"):
		return "ssrf"
	default:
		return ""
	}
}

// runSSRFValidate 把 listener 回连通道接到 validators.RunSSRF（工具层职责：
// 起临时监听、解析回连地址、按 token 查会话 Preview，验证完即停）。
// 监听不可用时不阻断——OOB 探针跳过，响应型探针照跑。
func (t *ToolSet) runSSRFValidate(ctx context.Context, client *http.Client, targetURL, param, token string, waitSeconds int, spec *validators.TargetSpec) *validators.Result {
	oob, cleanup := t.buildValidatorOOB("ssrf-val-"+token, token, waitSeconds)
	if cleanup != nil {
		defer cleanup()
	}
	oob.Spec = spec
	return validators.RunSSRF(ctx, client, targetURL, param, token, oob)
}

// runGenericInvariantDiff executes a domain-general baseline-vs-probe differential assertion
// so any novel, business-logic, race, cache, or custom vulnerability class can obtain
// deterministic mechanical verification and HMAC evidence markers.
func runGenericInvariantDiff(
	ctx context.Context,
	client *http.Client,
	probeURL, method string,
	probeHeaders map[string]string,
	probeBody string,
	baselineURL string,
	baselineHeaders map[string]string,
	baselineBody string,
	expectStatus int,
	expectContains, expectAbsent, expectHeader string,
	minDeltaMs int,
	token string,
	opts ...validators.TargetSpec,
) *validators.Result {
	return runGenericInvariantDiffForTool(nil, ctx, client, probeURL, method, probeHeaders, probeBody, baselineURL, baselineHeaders, baselineBody, expectStatus, expectContains, expectAbsent, expectHeader, minDeltaMs, token, opts...)
}

func runGenericInvariantDiffForTool(
	t *ToolSet,
	ctx context.Context,
	client *http.Client,
	probeURL, method string,
	probeHeaders map[string]string,
	probeBody string,
	baselineURL string,
	baselineHeaders map[string]string,
	baselineBody string,
	expectStatus int,
	expectContains, expectAbsent, expectHeader string,
	minDeltaMs int,
	token string,
	opts ...validators.TargetSpec,
) *validators.Result {
	var spec validators.TargetSpec
	if len(opts) > 0 {
		spec = opts[0]
	}
	res := &validators.Result{
		Class:   "generic_invariant",
		Token:   token,
		Verdict: validators.VerdictFail,
	}
	if client == nil {
		res.Note = "HTTP client unavailable"
		return res
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		if probeBody != "" {
			m = http.MethodPost
		} else {
			m = http.MethodGet
		}
	}
	rateLimitRetries := spec.RateRetryLimit
	unlimitedRateRetries := false
	if t != nil {
		capProf := EffectiveCapabilityProfile(t.taskID)
		if spec.RateRetryLimit == 0 && capProf.IsKnobUnlimited(capProf.ValidatorRateRetries) {
			unlimitedRateRetries = true
		} else if rateLimitRetries == 0 {
			rateLimitRetries = capProf.ValidatorRateRetries
		}
		if spec.BackoffMaxMs <= 0 && capProf.ValidatorBackoffMaxMs > 0 {
			spec.BackoffMaxMs = capProf.ValidatorBackoffMaxMs
		}
	}
	if !unlimitedRateRetries {
		if rateLimitRetries < 0 {
			rateLimitRetries = 0
		} else if rateLimitRetries == 0 {
			rateLimitRetries = 2
		}
	}
	maxBackoffMs := spec.BackoffMaxMs
	if maxBackoffMs <= 0 {
		maxBackoffMs = 6000
	}
	valHost := extractHostFromRawURL(probeURL)
	var guardTaskID int64
	if t != nil {
		guardTaskID = t.taskID
	}
	doReq := func(rawURL, bodyStr string, hdrs map[string]string) (int, http.Header, string, int64, error) {
		for attempt := 0; unlimitedRateRetries || attempt <= rateLimitRetries; attempt++ {
			if ctx != nil && ctx.Err() != nil {
				return 0, nil, "", 0, ctx.Err()
			}
			var relSlot func()
			if t != nil {
				rel, pErr := t.preflightProgramHTTP(ctx, m, rawURL)
				if pErr != nil {
					return 0, nil, "", 0, pErr
				}
				relSlot = rel
				if err := verifyProxiedTargetIPs(ctx, guardTaskID, rawURL); err != nil {
					relSlot()
					return 0, nil, "", 0, err
				}
			} else if guardTaskID > 0 {
				if err := WaitTargetGuard(ctx, guardTaskID, rawURL); err != nil {
					return 0, nil, "", 0, err
				}
			}
			var rdr io.Reader
			if bodyStr != "" && m != http.MethodGet && m != http.MethodHead {
				rdr = strings.NewReader(bodyStr)
			}
			req, err := http.NewRequestWithContext(ctx, m, rawURL, rdr)
			if err != nil {
				if relSlot != nil {
					relSlot()
				}
				return 0, nil, "", 0, err
			}
			if spec.HTTP11Fallback {
				req.Proto = "HTTP/1.1"
				req.ProtoMajor = 1
				req.ProtoMinor = 1
			}
			applyHeaders := func(src map[string]string) {
				for k, v := range src {
					kt := strings.TrimSpace(k)
					if kt == "" {
						continue
					}
					if strings.EqualFold(kt, "Host") {
						if vt := strings.TrimSpace(v); vt != "" {
							req.Host = vt
						}
						continue
					}
					req.Header.Set(kt, v)
				}
			}
			applyHeaders(spec.Headers)
			applyHeaders(hdrs)
			t0 := time.Now()
			resp, err := client.Do(req)
			ms := time.Since(t0).Milliseconds()
			if err != nil {
				if relSlot != nil {
					relSlot()
				}
				return 0, nil, "", ms, err
			}
			maxRead := int64(max(EffectiveMaxFieldBytes()*8, 128*1024))
			b, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
			_ = resp.Body.Close()
			if relSlot != nil {
				relSlot()
			}
			bodyText := string(b)
			hdrFlat := make(map[string]string, len(resp.Header))
			for hk, hvals := range resp.Header {
				if len(hvals) > 0 {
					hdrFlat[hk] = strings.Join(hvals, ", ")
				}
			}
			fc := ClassifyFailureCatchAll(resp.StatusCode, hdrFlat, bodyText, resp.StatusCode >= 400)
			canRetryMore := unlimitedRateRetries || attempt < rateLimitRetries
			if t != nil && fc.Class == FailHumanChallenge {
				if clr := t.maybeTriggerHumanClearance(ctx, rawURL, resp.StatusCode, fc, true); clr != nil && clr.Resolved && canRetryMore {
					continue
				}
			}
			if resp.StatusCode == http.StatusTooManyRequests || fc.Class == FailRateLimited {
				res.RateLimited = true
				if guardTaskID > 0 {
					RecordTargetGuardSignal(guardTaskID, valHost, resp.StatusCode, FailRateLimited, fc.RetryAfterSec, bodyText)
				}
				if canRetryMore {
					shift := min(attempt, 10)
					delay := time.Duration(min(maxBackoffMs, 500*(1<<shift))) * time.Millisecond
					if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
						if sec, serr := strconv.Atoi(ra); serr == nil && sec > 0 {
							d := time.Duration(sec) * time.Second
							if d > time.Duration(maxBackoffMs)*time.Millisecond {
								d = time.Duration(maxBackoffMs) * time.Millisecond
							}
							delay = d
						}
					}
					select {
					case <-ctx.Done():
						return resp.StatusCode, resp.Header, bodyText, ms, ctx.Err()
					case <-time.After(delay):
						continue
					}
				}
			}
			if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock {
				res.WAFBlocked = true
				if guardTaskID > 0 {
					RecordTargetGuardSignal(guardTaskID, valHost, resp.StatusCode, fc.Class, fc.RetryAfterSec, bodyText)
				}
			} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if guardTaskID > 0 {
					RecordTargetGuardSuccess(guardTaskID, valHost)
				}
			}
			return resp.StatusCode, resp.Header, bodyText, ms, nil
		}
		return 0, nil, "", 0, fmt.Errorf("generic invariant retries exhausted")
	}

	bURL := strings.TrimSpace(baselineURL)
	if bURL == "" {
		bURL = probeURL
	}
	bStatus, bHdr, bBody, bMs, bErr := doReq(bURL, baselineBody, baselineHeaders)
	pStatus, pHdr, pBody, pMs, pErr := doReq(probeURL, probeBody, probeHeaders)
	if pErr != nil {
		res.Probes = append(res.Probes, validators.ProbeResult{Name: "generic_invariant_probe", Hit: false, Detail: pErr.Error()})
		res.Note = "probe request failed: " + pErr.Error()
		return res
	}
	if bErr != nil {
		res.Probes = append(res.Probes, validators.ProbeResult{Name: "generic_invariant_baseline", Hit: false, Detail: bErr.Error()})
	}

	checks := 0
	passed := 0
	var details []string

	if expectStatus > 0 {
		checks++
		headersDiffer := len(baselineHeaders) > 0 || len(probeHeaders) > 0
		isTrueDiff := bURL != probeURL || baselineBody != probeBody || headersDiffer
		bodyOrHeaderDiverged := bErr != nil || normalizeInvariantBody(pBody) != normalizeInvariantBody(bBody)
		ok := pStatus == expectStatus && (bErr != nil || pStatus != bStatus || (isTrueDiff && bodyOrHeaderDiverged))
		if ok {
			passed++
		}
		details = append(details, fmt.Sprintf("status=%d(expect=%d,base=%d)", pStatus, expectStatus, bStatus))
	}
	if expectContains != "" {
		checks++
		inProbe := strings.Contains(pBody, expectContains)
		inBase := bErr == nil && strings.Contains(bBody, expectContains)
		// Baseline-divergence invariant: probe must introduce expectContains absent from baseline
		// and not merely echo back the injected probe body itself.
		echoOnly := probeBody != "" && strings.Contains(probeBody, expectContains) && strings.Contains(pBody, probeBody)
		ok := inProbe && !inBase && !echoOnly
		if ok {
			passed++
		}
		details = append(details, fmt.Sprintf("contains=%v(in_base=%v)", inProbe, inBase))
	}
	if expectAbsent != "" {
		checks++
		inBase := bErr == nil && strings.Contains(bBody, expectAbsent)
		inProbe := strings.Contains(pBody, expectAbsent)
		ok := inBase && !inProbe
		if ok {
			passed++
		}
		details = append(details, fmt.Sprintf("absent=%v(in_base=%v)", !inProbe, inBase))
	}
	if expectHeader != "" {
		checks++
		hk, hv, _ := strings.Cut(expectHeader, ":")
		hk = strings.TrimSpace(hk)
		hv = strings.TrimSpace(hv)
		got := strings.Join(pHdr.Values(hk), ", ")
		baseGot := ""
		if bHdr != nil {
			baseGot = strings.Join(bHdr.Values(hk), ", ")
		}
		ok := got != "" && got != baseGot && (hv == "" || strings.Contains(strings.ToLower(got), strings.ToLower(hv)))
		if ok {
			passed++
		}
		details = append(details, fmt.Sprintf("header[%s]=%q(base=%q)", hk, got, baseGot))
	}
	if minDeltaMs > 0 {
		checks++
		delta := pMs - bMs
		ok := delta >= int64(minDeltaMs)
		if ok {
			// 2-of-2 timing replay verification to suppress transient network jitter.
			_, _, _, bMs2, bErr2 := doReq(bURL, baselineBody, baselineHeaders)
			_, _, _, pMs2, pErr2 := doReq(probeURL, probeBody, probeHeaders)
			if bErr2 != nil || pErr2 != nil {
				ok = false
			} else {
				delta2 := pMs2 - bMs2
				ok = delta2 >= int64(minDeltaMs)
			}
		}
		if ok {
			passed++
		}
		details = append(details, fmt.Sprintf("delta_ms=%d(min=%d)", delta, minDeltaMs))
	}

	hit := checks > 0 && passed == checks
	res.Probes = append(res.Probes, validators.ProbeResult{
		Name:     "generic_invariant_diff",
		Injected: probeURL,
		Hit:      hit,
		Detail:   fmt.Sprintf("status=%d; %s", pStatus, strings.Join(details, "; ")),
	})
	if hit {
		res.Verdict = validators.VerdictPass
		res.Note = fmt.Sprintf("generic invariant verified (%d/%d assertions): %s", passed, checks, strings.Join(details, "; "))
	} else {
		res.Note = fmt.Sprintf("generic invariant failed (%d/%d assertions): %s", passed, checks, strings.Join(details, "; "))
	}
	return res
}

func normalizeInvariantBody(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
