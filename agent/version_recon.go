package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
	actool "github.com/Autumn-27/norma/tool"
)

// PatchState represents the Stage 3 tri-state version verification verdict.
type PatchState string

const (
	PatchStateUnpatched PatchState = "unpatched"
	PatchStatePatched   PatchState = "patched"
	PatchStateUnknown   PatchState = "unknown"
)

// VersionReconVerdict captures normalized evidence determining Draft A vs Draft B execution routing.
type VersionReconVerdict struct {
	TargetURL       string     `json:"target_url"`
	Product         string     `json:"product"`
	Vendor          string     `json:"vendor,omitempty"`
	Ecosystem       string     `json:"ecosystem,omitempty"`
	ObservedVersion string     `json:"observed_version"`
	FixedVersion    string     `json:"fixed_version,omitempty"`
	PatchStatus     PatchState `json:"patch_status"`
	BackportCaution bool       `json:"backport_caution"`
	RouteDecision   string     `json:"route_decision"` // draft_a | draft_b | draft_a_and_b
	BodySHA256      string     `json:"body_sha256,omitempty"`
	MatchedCVEs     []string              `json:"matched_cves,omitempty"`
	PatchRefURLs    []string              `json:"patch_ref_urls,omitempty"`
	Components      []ExtractedTechSignal `json:"extracted_components,omitempty"`
	Evidence        []string              `json:"evidence,omitempty"`
}

var (
	reServerProdVer   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9._-]{1,32})[/ ](v?\d+\.\d+(?:\.\d+)*[a-zA-Z0-9._-]*)`)
	reBackportDistro  = regexp.MustCompile(`(?i)\b(ubuntu|debian|el\d|rhel|centos|rocky|alma|alpine|amzn\d|fc\d|deb\d)\b`)
	reOpenAPIVersion  = regexp.MustCompile(`"version"\s*:\s*"([^"]{1,48})"`)
	reK8sGitVersion   = regexp.MustCompile(`"gitVersion"\s*:\s*"([^"]{1,48})"`)
	reGeneratorMeta   = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,80})["']`)
	reWPPluginRef     = regexp.MustCompile(`(?i)/wp-content/(plugins|themes)/([A-Za-z0-9._-]{1,64})/[^\s"'<>)]*`)
	reQueryVerParam   = regexp.MustCompile(`(?i)[?&](?:ver|v)=([0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._-]*)`)
	reScriptBundleURL = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']`)
	reAPISpecLink     = regexp.MustCompile(`(?i)["']([^"']*(?:/openapi\.(?:json|ya?ml)|/swagger\.(?:json|ya?ml)|/v[23]/api-docs|/graphql)[^"']*)["']`)
	reAPKDownloadLink = regexp.MustCompile(`(?i)["']([^"']+\.(?:apk|aab)(?:\?[^"']*)?)["']`)
	reWebJarsRef      = regexp.MustCompile(`(?i)/webjars/(?:[A-Za-z0-9._-]+/)?([A-Za-z0-9._-]{1,64})/([0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._-]*)/`)
	reCloudStorageRef = regexp.MustCompile(`(?i)https?://([A-Za-z0-9._-]+\.(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|firebaseio\.com|supabase\.co)(?:/[^\s"'<>)]*)?)`)
)

// ExtractedTechSignal holds one component, plugin, API spec, JS bundle, or mobile link extracted from HTTP headers/body.
type ExtractedTechSignal struct {
	Product     string `json:"product"`
	Ecosystem   string `json:"ecosystem"` // wp_plugin | wp_theme | js_bundle | api_schema | k8s | android_apk | web
	Version     string `json:"version,omitempty"`
	ArtifactURL string `json:"artifact_url,omitempty"`
}

func resolveRelativeArtifactURL(baseURL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(ref), "http://") || strings.HasPrefix(strings.ToLower(ref), "https://") {
		return ref
	}
	baseParsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	relParsed, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return baseParsed.ResolveReference(relParsed).String()
}

// ExtractPageVersionSignals deterministically harvests CMS plugins/themes, JS chunks,
// OpenAPI/GraphQL endpoints, K8s/ingress headers, and APK download links from live HTTP responses.
func ExtractPageVersionSignals(targetURL string, headers http.Header, body string) []ExtractedTechSignal {
	var out []ExtractedTechSignal
	seen := map[string]bool{}
	add := func(s ExtractedTechSignal) {
		s.Product = strings.TrimSpace(s.Product)
		s.Version = strings.TrimSpace(s.Version)
		s.ArtifactURL = strings.TrimSpace(s.ArtifactURL)
		if s.Product == "" && s.ArtifactURL == "" {
			return
		}
		k := strings.ToLower(s.Ecosystem + "|" + s.Product + "|" + s.Version + "|" + s.ArtifactURL)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, s)
	}

	if headers != nil {
		if headers.Get("X-Envoy-Upstream-Service-Time") != "" {
			add(ExtractedTechSignal{Product: "envoy", Ecosystem: "k8s"})
		}
		if lp := headers.Get("Liferay-Portal"); lp != "" {
			if m := reServerProdVer.FindStringSubmatch("liferay " + lp); len(m) == 3 {
				add(ExtractedTechSignal{Product: "liferay", Ecosystem: "maven", Version: m[2]})
			} else {
				add(ExtractedTechSignal{Product: "liferay", Ecosystem: "maven", Version: strings.TrimSpace(lp)})
			}
		}
		if srv := headers.Get("Server"); srv != "" {
			if m := reServerProdVer.FindStringSubmatch(srv); len(m) == 3 {
				add(ExtractedTechSignal{Product: strings.ToLower(m[1]), Ecosystem: "web", Version: m[2]})
			}
		}
		if xp := headers.Get("X-Powered-By"); xp != "" {
			if m := reServerProdVer.FindStringSubmatch(xp); len(m) == 3 {
				eco := "web"
				if strings.EqualFold(m[1], "php") {
					eco = "composer"
				}
				add(ExtractedTechSignal{Product: strings.ToLower(m[1]), Ecosystem: eco, Version: m[2]})
			}
		}
		if headers.Get("X-Amzn-RequestId") != "" || headers.Get("X-Amz-Cf-Id") != "" {
			add(ExtractedTechSignal{Product: "aws", Ecosystem: "cloud_iac", ArtifactURL: targetURL})
		}
		if headers.Get("X-Goog-Generation") != "" || headers.Get("X-GUploader-UploadID") != "" {
			add(ExtractedTechSignal{Product: "gcp", Ecosystem: "cloud_iac", ArtifactURL: targetURL})
		}
		if headers.Get("X-Ms-Request-Id") != "" {
			add(ExtractedTechSignal{Product: "azure", Ecosystem: "cloud_iac", ArtifactURL: targetURL})
		}
	}

	if km := reK8sGitVersion.FindStringSubmatch(body); len(km) == 2 {
		add(ExtractedTechSignal{Product: "kubernetes", Ecosystem: "k8s", Version: km[1], ArtifactURL: targetURL})
	}

	for _, wjm := range reWebJarsRef.FindAllStringSubmatch(body, 15) {
		if len(wjm) == 3 {
			add(ExtractedTechSignal{Product: wjm[1], Ecosystem: "maven", Version: wjm[2]})
		}
	}

	for _, cm := range reCloudStorageRef.FindAllStringSubmatch(body, 10) {
		if len(cm) >= 2 {
			add(ExtractedTechSignal{Product: cm[1], Ecosystem: "cloud_iac", ArtifactURL: cm[0]})
		}
	}

	for _, match := range reWPPluginRef.FindAllStringSubmatch(body, 25) {
		if len(match) < 3 {
			continue
		}
		fullMatch := match[0]
		kind := strings.ToLower(match[1])
		slug := match[2]
		ver := ""
		if vm := reQueryVerParam.FindStringSubmatch(fullMatch); len(vm) == 2 {
			ver = vm[1]
		}
		eco := "wp_plugin"
		if kind == "themes" {
			eco = "wp_theme"
		}
		add(ExtractedTechSignal{
			Product:     slug,
			Ecosystem:   eco,
			Version:     ver,
			ArtifactURL: resolveRelativeArtifactURL(targetURL, fullMatch),
		})
	}

	for _, match := range reScriptBundleURL.FindAllStringSubmatch(body, 20) {
		if len(match) < 2 {
			continue
		}
		abs := resolveRelativeArtifactURL(targetURL, match[1])
		ver := ""
		if vm := reQueryVerParam.FindStringSubmatch(match[1]); len(vm) == 2 {
			ver = vm[1]
		}
		add(ExtractedTechSignal{
			Product:     path.Base(strings.Split(match[1], "?")[0]),
			Ecosystem:   "js_bundle",
			Version:     ver,
			ArtifactURL: abs,
		})
	}

	for _, match := range reAPISpecLink.FindAllStringSubmatch(body, 10) {
		if len(match) < 2 {
			continue
		}
		add(ExtractedTechSignal{
			Product:     "openapi",
			Ecosystem:   "api_schema",
			ArtifactURL: resolveRelativeArtifactURL(targetURL, match[1]),
		})
	}

	for _, match := range reAPKDownloadLink.FindAllStringSubmatch(body, 10) {
		if len(match) < 2 {
			continue
		}
		add(ExtractedTechSignal{
			Product:     path.Base(strings.Split(match[1], "?")[0]),
			Ecosystem:   "android_apk",
			ArtifactURL: resolveRelativeArtifactURL(targetURL, match[1]),
		})
	}

	return out
}

// ClassifyVersionTriState compares observed product/version + optional fixedVersion/digest against
// vulnintel.Store (strictly read-only, 0 edits to vulnintel/) and distro backport heuristics.
func ClassifyVersionTriState(ctx context.Context, vendor, product, observedVer, fixedVer, headerBanner, observedDigest, unpatchedDigest, patchedDigest string) VersionReconVerdict {
	v := VersionReconVerdict{
		Product:         strings.TrimSpace(product),
		Vendor:          strings.TrimSpace(vendor),
		ObservedVersion: strings.TrimSpace(observedVer),
		FixedVersion:    strings.TrimSpace(fixedVer),
		PatchStatus:     PatchStateUnknown,
		RouteDecision:   "draft_a_and_b",
	}

	// 1. Exact digest match (JS bundle / static artifact / schema hash) takes high precedence
	if observedDigest != "" {
		if unpatchedDigest != "" && strings.EqualFold(observedDigest, unpatchedDigest) {
			v.PatchStatus = PatchStateUnpatched
			v.RouteDecision = "draft_a"
			v.Evidence = append(v.Evidence, "content_sha256 matched unpatched artifact digest")
			return v
		}
		if patchedDigest != "" && strings.EqualFold(observedDigest, patchedDigest) {
			v.PatchStatus = PatchStatePatched
			v.RouteDecision = "draft_b"
			v.Evidence = append(v.Evidence, "content_sha256 matched patched artifact digest")
			return v
		}
	}

	// 2. Backport detection on Linux distributions
	if reBackportDistro.MatchString(headerBanner) || reBackportDistro.MatchString(v.ObservedVersion) {
		v.BackportCaution = true
		v.Evidence = append(v.Evidence, "distro package token detected; vendor security backport possible (preserving unknown/behavioral checks)")
	}

	// 3. Explicit fixedVersion comparison via vulnintel's VersionInRange semver rules? Use bounded semantic compare
	if v.ObservedVersion != "" && v.FixedVersion != "" {
		cmp := compareDottedVersions(v.ObservedVersion, v.FixedVersion)
		if cmp < 0 {
			if v.BackportCaution {
				v.PatchStatus = PatchStateUnknown
				v.RouteDecision = "draft_a_and_b"
				v.Evidence = append(v.Evidence, fmt.Sprintf("observed %s < fixed %s but backport possible", v.ObservedVersion, v.FixedVersion))
			} else {
				v.PatchStatus = PatchStateUnpatched
				v.RouteDecision = "draft_a"
				v.Evidence = append(v.Evidence, fmt.Sprintf("observed %s < fixed %s", v.ObservedVersion, v.FixedVersion))
			}
			return v
		}
		if cmp >= 0 {
			v.PatchStatus = PatchStatePatched
			v.RouteDecision = "draft_b"
			v.Evidence = append(v.Evidence, fmt.Sprintf("observed %s >= fixed %s (pivoting to Draft B regressions)", v.ObservedVersion, v.FixedVersion))
			return v
		}
	}

	// 4. Consume vulnintelStore strictly read-only if initialized
	if vulnintelStore != nil && v.Product != "" {
		if hits, err := vulnintelStore.SearchVulns(ctx, v.Vendor, v.Product, v.ObservedVersion, 8); err == nil && len(hits) > 0 {
			anyInRange := false
			anyComparableFalse := false
			for _, h := range hits {
				v.MatchedCVEs = append(v.MatchedCVEs, h.CVEID)
				if v.ObservedVersion != "" {
					in, comp := vulnintelStore.VersionInRange(ctx, h.CVEID, v.Product, v.ObservedVersion)
					if comp && in {
						anyInRange = true
					} else if comp && !in {
						anyComparableFalse = true
					} else if h.VersionInRange != nil {
						if *h.VersionInRange {
							anyInRange = true
						} else {
							anyComparableFalse = true
						}
					}
				}
			}
			if anyInRange && !v.BackportCaution {
				v.PatchStatus = PatchStateUnpatched
				v.RouteDecision = "draft_a"
				v.Evidence = append(v.Evidence, "vulnintel range confirms vulnerable version")
				return v
			}
			if anyInRange && v.BackportCaution {
				v.PatchStatus = PatchStateUnknown
				v.RouteDecision = "draft_a_and_b"
				v.Evidence = append(v.Evidence, "vulnintel matches version range with distro backport caution -> Draft A behavioral + Draft B")
				return v
			}
			if anyComparableFalse && v.ObservedVersion != "" {
				v.PatchStatus = PatchStatePatched
				v.RouteDecision = "draft_b"
				v.Evidence = append(v.Evidence, "vulnintel structured range indicates version outside known vulnerable bounds -> Draft B")
				return v
			}
			v.Evidence = append(v.Evidence, "vulnintel hit without decisive version range -> unknown")
		}
	}

	if v.ObservedVersion == "" {
		v.Evidence = append(v.Evidence, "no version banner observed -> unknown (executes Draft B + safe Draft A differential check)")
	}
	return v
}

func compareDottedVersions(a, b string) int {
	clean := func(s string) []int {
		s = strings.TrimLeft(strings.TrimSpace(s), "vV")
		if idx := strings.IndexAny(s, "-+_ "); idx > 0 {
			s = s[:idx]
		}
		parts := strings.Split(s, ".")
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			var n int
			for _, ch := range p {
				if ch >= '0' && ch <= '9' {
					n = n*10 + int(ch-'0')
				} else {
					break
				}
			}
			out = append(out, n)
		}
		return out
	}
	pa, pb := clean(a), clean(b)
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

// VersionRangeHint exposes vulnintel undetermined range helper without modifying vulnintel/.
func VersionRangeHint(cve vulnintel.CVE) bool {
	return vulnintel.VersionRangeUndetermined(cve)
}

// targetVersionRecon performs Stage 3 authorized version fingerprinting & tri-state routing across targets.
func (t *ToolSet) targetVersionRecon() actool.CoreTool {
	return readTool(
		"target_version_recon",
		"【Stage 3 授权目标版本侦察与三态判别器】在严格遵守任务范围与 ProgramProfile/Stealth 速率下，对目标提取 HTTP Header/Meta/OpenAPI/K8s gitVersion/JS Digest，并结合 vulnintel（只读）与发行版反向移植规则判定 unpatched / patched / unknown，输出 Draft A vs Draft B 路由策略。",
		obj(map[string]any{
			"targets":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "授权范围内的目标 URL 列表（为空时自动从 Task/AssetStore 读取）"},
			"product":          str("可选：待核验组件/产品名（如 nginx、wordpress、kubernetes、react）"),
			"vendor":           str("可选：供应商名"),
			"fixed_version":    str("可选：已知补丁修复版本号（如 1.25.4）"),
			"unpatched_digest": str("可选：未修复版核心静态文件或 JS Chunk SHA-256"),
			"patched_digest":   str("可选：已修复版核心静态文件或 JS Chunk SHA-256"),
			"diff_event_id":    intp("可选：关联 patch_diff_events.id，自动落库目标状态"),
			"auto_watch":       boolp("可选：为已发现的同域 JS bundle / OpenAPI / K8s 清单自动开启 PatchWatch v_{n-1} vs v_n 持续监测"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Targets         []string `json:"targets"`
				Product         string   `json:"product"`
				Vendor          string   `json:"vendor"`
				FixedVersion    string   `json:"fixed_version"`
				UnpatchedDigest string   `json:"unpatched_digest"`
				PatchedDigest   string   `json:"patched_digest"`
				DiffEventID     int64    `json:"diff_event_id"`
				AutoWatch       bool     `json:"auto_watch"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			targets := in.Targets
			if len(targets) == 0 && t.as != nil && t.taskID > 0 {
				if assets, aerr := t.as.QueryByTask(t.taskID, "", 30, 0); aerr == nil {
					for _, a := range assets {
						if a.URL != "" {
							targets = append(targets, a.URL)
						} else if a.Domain != "" {
							targets = append(targets, "https://"+a.Domain)
						}
					}
				}
			}
			if len(targets) == 0 {
				return toolError("无可用授权目标（请传入 targets 或先录入任务资产）"), nil
			}

			client, cerr := t.buildHTTPClient(nil, true, true, 10*time.Second)
			if cerr != nil {
				return toolErrorf("构建受控 HTTP 客户端失败: %v", cerr), nil
			}
			store := getPatchWatchStore(t)
			var verdicts []VersionReconVerdict

			for _, rawURL := range targets {
				rawURL = strings.TrimSpace(rawURL)
				if rawURL == "" {
					continue
				}
				rel, pErr := t.preflightProgramHTTP(ctx, "GET", rawURL)
				if pErr != nil {
					verdicts = append(verdicts, VersionReconVerdict{
						TargetURL:     rawURL,
						Product:       in.Product,
						PatchStatus:   PatchStateUnknown,
						RouteDecision: "blocked_by_roe",
						Evidence:      []string{"FailScopeBlock: " + pErr.Error()},
					})
					if t.taskID > 0 {
						GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
							Class:     FailScopeBlock,
							Directive: pErr.Error(),
						})
					}
					continue
				}
				if t.taskID > 0 {
					if werr := WaitTargetGuard(ctx, t.taskID, rawURL); werr != nil {
						rel()
						return toolErrorf("目标防护等待中断: %v", werr), nil
					}
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
				resp, reqErr := client.Do(req)
				rel()
				if reqErr == nil && resp != nil && t.taskID > 0 {
					hdrMap := make(map[string]string, len(resp.Header))
					for hk, hv := range resp.Header {
						if len(hv) > 0 {
							hdrMap[hk] = hv[0]
						}
					}
					peekBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
					_ = resp.Body.Close()
					resp.Body = io.NopCloser(strings.NewReader(string(peekBytes)))
					fc := ClassifyFailureCatchAll(resp.StatusCode, hdrMap, string(peekBytes), resp.StatusCode >= 400)
					if fc.Class == FailHumanChallenge {
						if clr := t.maybeTriggerHumanClearance(ctx, rawURL, resp.StatusCode, fc, true); clr != nil && clr.Resolved {
							if werr := WaitTargetGuard(ctx, t.taskID, rawURL); werr == nil {
								req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
								if resp2, rerr2 := client.Do(req2); rerr2 == nil && resp2 != nil {
									resp = resp2
								}
							}
						}
					} else if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable || fc.Class == FailWAFBlock || fc.Class == FailRateLimited || fc.Class == FailFingerprintBlock {
						RecordTargetGuardSignal(t.taskID, rawURL, resp.StatusCode, fc.Class, fc.RetryAfterSec, string(peekBytes))
					} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						RecordTargetGuardSuccess(t.taskID, rawURL)
					}
				}
				var bannerBuilder strings.Builder
				obsProduct := in.Product
				obsVer := ""
				bodyDigest := ""
				var extractedSignals []ExtractedTechSignal
				if reqErr == nil && resp != nil {
					bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
					_ = resp.Body.Close()
					h := sha256.Sum256(bodyBytes)
					bodyDigest = "sha256:" + hex.EncodeToString(h[:])
					for _, hk := range []string{"Server", "X-Powered-By", "X-Generator", "X-AspNet-Version"} {
						if hv := resp.Header.Get(hk); hv != "" {
							bannerBuilder.WriteString(hv + " ")
							if m := reServerProdVer.FindStringSubmatch(hv); len(m) == 3 {
								if obsProduct == "" || strings.EqualFold(obsProduct, m[1]) {
									obsProduct = m[1]
									obsVer = m[2]
								}
							}
						}
					}
					bodyStr := string(bodyBytes)
					extractedSignals = ExtractPageVersionSignals(rawURL, resp.Header, bodyStr)
					if obsVer == "" {
						if gm := reGeneratorMeta.FindStringSubmatch(bodyStr); len(gm) == 2 {
							bannerBuilder.WriteString(gm[1] + " ")
							if m := reServerProdVer.FindStringSubmatch(gm[1]); len(m) == 3 {
								if obsProduct == "" {
									obsProduct = m[1]
								}
								obsVer = m[2]
							}
						} else if km := reK8sGitVersion.FindStringSubmatch(bodyStr); len(km) == 2 {
							if obsProduct == "" {
								obsProduct = "kubernetes"
							}
							obsVer = km[1]
						} else if am := reOpenAPIVersion.FindStringSubmatch(bodyStr); len(am) == 2 {
							obsVer = am[1]
						}
					}
				} else if reqErr != nil {
					bannerBuilder.WriteString(reqErr.Error())
				}

				v := ClassifyVersionTriState(ctx, in.Vendor, obsProduct, obsVer, in.FixedVersion, bannerBuilder.String(), bodyDigest, in.UnpatchedDigest, in.PatchedDigest)
				v.TargetURL = rawURL
				v.BodySHA256 = bodyDigest
				v.Components = extractedSignals
				if vulnintelStore != nil && len(v.MatchedCVEs) > 0 {
					var rawRefs []string
					for idx, cid := range v.MatchedCVEs {
						if idx >= 6 {
							break
						}
						if det, err := vulnintelStore.GetVuln(ctx, cid); err == nil && det != nil {
							rawRefs = append(rawRefs, det.Refs...)
						}
					}
					v.PatchRefURLs = ExtractPatchRefCandidates(rawRefs)
				}
				if reqErr != nil {
					v.Evidence = append(v.Evidence, "probe_error: "+reqErr.Error())
				}
				verdicts = append(verdicts, v)

				dom := extractHostFromRawURL(rawURL)
				if rt := t.CRSRuntime(); rt != nil {
					for _, sig := range extractedSignals {
						rt.RecordTechFingerprint(CRSTechFingerprint{
							Target:  rawURL,
							Tech:    sig.Product,
							Version: sig.Version,
							Proto:   sig.Ecosystem,
						})
						if sig.Ecosystem == "api_schema" && sig.ArtifactURL != "" {
							if ok, _ := t.checkTaskScope(sig.ArtifactURL); ok {
								rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: sig.ArtifactURL, Source: "target_version_recon"})
							}
						} else if sig.Ecosystem == "android_apk" && sig.ArtifactURL != "" {
							if ok, _ := t.checkTaskScope(sig.ArtifactURL); ok {
								rt.QueueMobileTarget(CRSMobileTarget{URL: sig.ArtifactURL, Package: sig.Product, Version: sig.Version, Source: "target_version_recon"})
							}
						} else if (sig.Ecosystem == "cloud_iac" || sig.Ecosystem == "k8s") && (sig.ArtifactURL != "" || rawURL != "") {
							tgt := sig.ArtifactURL
							if tgt == "" {
								tgt = rawURL
							}
							if ok, _ := t.checkTaskScope(tgt); ok {
								rt.QueueCloudSurface(CRSCloudSurface{Kind: sig.Ecosystem, Target: tgt, Provider: sig.Product, Source: "target_version_recon"})
							}
						}
					}
				}

				if store != nil {
					_ = store.UpsertTargetStatus(ctx, db.PatchTargetStatus{
						TaskID:          t.taskID,
						DiffEventID:     in.DiffEventID,
						TargetURL:       rawURL,
						Product:         v.Product,
						ObservedVersion: v.ObservedVersion,
						PatchStatus:     string(v.PatchStatus),
						BackportCaution: v.BackportCaution,
						RouteDecision:   v.RouteDecision,
						Evidence:        map[string]any{"evidence": v.Evidence, "matched_cves": v.MatchedCVEs, "patch_ref_urls": v.PatchRefURLs, "body_sha256": v.BodySHA256},
					})
					for idx, sig := range extractedSignals {
						if idx >= 15 || sig.Product == "" {
							break
						}
						subVerdict := ClassifyVersionTriState(ctx, "", sig.Product, sig.Version, "", "", "", "", "")
						var subPatchRefs []string
						if vulnintelStore != nil && len(subVerdict.MatchedCVEs) > 0 {
							var rawSubRefs []string
							for ci, cid := range subVerdict.MatchedCVEs {
								if ci >= 4 {
									break
								}
								if det, err := vulnintelStore.GetVuln(ctx, cid); err == nil && det != nil {
									rawSubRefs = append(rawSubRefs, det.Refs...)
								}
							}
							subPatchRefs = ExtractPatchRefCandidates(rawSubRefs)
							if len(subPatchRefs) > 0 {
								v.PatchRefURLs = ExtractPatchRefCandidates(append(v.PatchRefURLs, subPatchRefs...))
							}
						}
						_ = store.UpsertTechSBOM(ctx, db.AssetTechSBOM{
							TaskID:      t.taskID,
							Domain:      dom,
							Ecosystem:   sig.Ecosystem,
							Product:     sig.Product,
							Version:     sig.Version,
							SourceProbe: "target_version_recon",
							PatchStatus: string(subVerdict.PatchStatus),
							Evidence:    map[string]any{"artifact_url": sig.ArtifactURL, "matched_cves": subVerdict.MatchedCVEs, "patch_ref_urls": subPatchRefs},
						})
					}
					if in.AutoWatch && t.taskID > 0 {
						existingWatches, _ := store.ListWatchSources(ctx, t.taskID, false)
						seenWatchURL := map[string]bool{}
						for _, w := range existingWatches {
							seenWatchURL[w.TargetURLOrRef] = true
						}
						for _, sig := range extractedSignals {
							watchURL := sig.ArtifactURL
							if watchURL == "" && sig.Ecosystem == "k8s" {
								watchURL = rawURL
							}
							if watchURL == "" || seenWatchURL[watchURL] {
								continue
							}
							var dk, st string
							switch sig.Ecosystem {
							case "js_bundle":
								dk, st = "js_bundle", "js_sourcemap"
							case "api_schema":
								dk, st = "api_schema", "openapi"
							case "k8s":
								dk, st = "k8s", "k8s_cluster"
							case "git_repo":
								dk, st = "git_repo", "git"
							default:
								continue
							}
							if dk != "git_repo" {
								if ok, _ := t.checkTaskScope(watchURL); !ok {
									continue
								}
							}
							seenWatchURL[watchURL] = true
							_, _ = store.CreateWatchSource(ctx, db.PatchWatchSource{
								TaskID:          t.taskID,
								DomainKind:      dk,
								SourceType:      st,
								Name:            "autowatch:" + sig.Product,
								TargetURLOrRef:  watchURL,
								PollIntervalSec: 1800,
								Enabled:         true,
								AutoDraft:       true,
							})
						}
					}
					if v.Product != "" {
						var resolvedAssetID int64
						if t.as != nil && t.taskID > 0 {
							if ids, aerr := t.as.ResolveHostAssets(t.taskID, []string{dom}, []string{rawURL}, 1); aerr == nil && len(ids) > 0 {
								resolvedAssetID = ids[0]
							}
							if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") {
								techLabel := strings.TrimSpace(v.Product + " " + v.ObservedVersion)
								if techLabel != "" {
									if upID, uerr := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
										URL:          rawURL,
										Technologies: []string{techLabel},
										TaskID:       t.taskID,
									}); uerr == nil && resolvedAssetID == 0 && upID > 0 {
										resolvedAssetID = upID
									}
								}
							}
						}
						_ = store.UpsertTechSBOM(ctx, db.AssetTechSBOM{
							TaskID:      t.taskID,
							AssetID:     resolvedAssetID,
							Domain:      dom,
							Vendor:      v.Vendor,
							Product:     v.Product,
							Version:     v.ObservedVersion,
							SourceProbe: "target_version_recon",
							PatchStatus: string(v.PatchStatus),
							Evidence:    map[string]any{"matched_cves": v.MatchedCVEs, "backport_caution": v.BackportCaution},
						})
						if rt := t.CRSRuntime(); rt != nil {
							targetLabel := rawURL
							if targetLabel == "" {
								targetLabel = dom
							}
							rt.RecordTechFingerprint(CRSTechFingerprint{
								Target:  targetLabel,
								Tech:    v.Product,
								Version: v.ObservedVersion,
							})
						}
					}
				}
			}

			var nextActions []map[string]any
			for _, v := range verdicts {
				if len(v.PatchRefURLs) > 0 || len(v.MatchedCVEs) > 0 {
					nextActions = append(nextActions, map[string]any{
						"tool":             "patch_resolve_upstream_diff",
						"product":          v.Product,
						"observed_version": v.ObservedVersion,
						"cve_ids":          v.MatchedCVEs,
						"patch_urls":       v.PatchRefURLs,
						"target_base_url":  v.TargetURL,
						"reason":           "Resolve before-vs-after security fix diff via Tier1 commit .patch or Tier2 registry fallback.",
					})
					break
				}
			}
			for _, v := range verdicts {
				for _, c := range v.Components {
					if c.Ecosystem == "wp_plugin" && c.Product != "" {
						nextActions = append(nextActions, map[string]any{
							"tool":             "patch_resolve_upstream_diff",
							"product":          c.Product,
							"ecosystem":        "wp_plugin",
							"observed_version": c.Version,
							"target_base_url":  v.TargetURL,
							"reason":           fmt.Sprintf("Inspect upstream fix diffs for discovered WP plugin %s (%s).", c.Product, c.Version),
						})
						break
					}
				}
				if len(nextActions) >= 4 {
					break
				}
			}
			resOut := map[string]any{
				"status":   "completed",
				"count":    len(verdicts),
				"verdicts": verdicts,
			}
			if len(nextActions) > 0 {
				resOut["next_actions"] = nextActions
			}
			return jsonResult(resOut)
		},
	)
}
