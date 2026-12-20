package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	MatchedCVEs     []string   `json:"matched_cves,omitempty"`
	Evidence        []string   `json:"evidence,omitempty"`
}

var (
	reServerProdVer   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9._-]{1,32})[/ ](v?\d+\.\d+(?:\.\d+)*[a-zA-Z0-9._-]*)`)
	reBackportDistro  = regexp.MustCompile(`(?i)\b(ubuntu|debian|el\d|rhel|centos|rocky|alma|alpine|amzn\d|fc\d|deb\d)\b`)
	reOpenAPIVersion  = regexp.MustCompile(`"version"\s*:\s*"([^"]{1,48})"`)
	reK8sGitVersion   = regexp.MustCompile(`"gitVersion"\s*:\s*"([^"]{1,48})"`)
	reGeneratorMeta   = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,80})["']`)
)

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
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
				resp, reqErr := client.Do(req)
				rel()
				var bannerBuilder strings.Builder
				obsProduct := in.Product
				obsVer := ""
				bodyDigest := ""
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
				if reqErr != nil {
					v.Evidence = append(v.Evidence, "probe_error: "+reqErr.Error())
				}
				verdicts = append(verdicts, v)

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
						Evidence:        map[string]any{"evidence": v.Evidence, "matched_cves": v.MatchedCVEs, "body_sha256": v.BodySHA256},
					})
					if v.Product != "" {
						dom := extractHostFromRawURL(rawURL)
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

			return jsonResult(map[string]any{
				"status":   "completed",
				"count":    len(verdicts),
				"verdicts": verdicts,
			})
		},
	)
}
