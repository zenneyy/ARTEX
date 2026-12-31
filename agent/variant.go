package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 变体分析意图族（v0.4.94 经验层，方向调研批次三）：validator PASS 的 critical/high
// 漏洞上报时，用资产 SimHash 找同 root_domain 下「同模式」端点，自动派 1-2 条
// 「变体验证」意图——Naptime 变体分析 + 同族迁移（planner.go:397）的确定性下限。
// planner 的 prompt 纪律保留；代码派生保证哪怕模型不自觉，变体也会被扫到。

// validateMarkerRE unifies validate / povverify / burpverify / apifuzz cryptographic verification tokens.
var validateMarkerRE = regexp.MustCompile(`(?:validate|povverify|burpverify|apifuzz):[0-9a-f]{8,16}(?::[0-9a-f]{12})?:pass`)

var (
	issuedMarkersMu   sync.RWMutex
	issuedMarkers     = map[string]int64{} // marker -> taskID (-1 = unknown/unit)
	markerSecretMu    sync.RWMutex
	defaultMarkerKey  []byte
	taskMarkerSecrets = map[int64][]byte{}
	markerKeyLoadHook func(taskID int64) string
	markerKeySaveHook func(taskID int64, hexKey string)
)

// SetMarkerKeyVaultHooks registers Vault/DB persistence callbacks so per-task HMAC
// marker secrets reside in encrypted credential storage rather than plaintext checkpoints.
func SetMarkerKeyVaultHooks(loadFn func(taskID int64) string, saveFn func(taskID int64, hexKey string)) {
	markerSecretMu.Lock()
	markerKeyLoadHook = loadFn
	markerKeySaveHook = saveFn
	markerSecretMu.Unlock()
}

// PersistTaskMarkerHMACKey saves an already loaded task marker HMAC key into Vault if wired.
func PersistTaskMarkerHMACKey(taskID int64) {
	if taskID <= 0 {
		return
	}
	markerSecretMu.RLock()
	raw := append([]byte(nil), taskMarkerSecrets[taskID]...)
	saveFn := markerKeySaveHook
	markerSecretMu.RUnlock()
	if saveFn != nil && len(raw) >= 16 {
		saveFn(taskID, hex.EncodeToString(raw))
	}
}

func getMarkerHMACKey(taskID int64) []byte {
	if taskID > 0 {
		markerSecretMu.RLock()
		k, ok := taskMarkerSecrets[taskID]
		loadFn := markerKeyLoadHook
		markerSecretMu.RUnlock()
		if ok && len(k) > 0 {
			return append([]byte(nil), k...)
		}
		if loadFn != nil {
			if loadedHex := strings.TrimSpace(loadFn(taskID)); loadedHex != "" {
				if decoded, err := hex.DecodeString(loadedHex); err == nil && len(decoded) >= 16 {
					markerSecretMu.Lock()
					taskMarkerSecrets[taskID] = decoded
					markerSecretMu.Unlock()
					return append([]byte(nil), decoded...)
				}
			}
		}
	}
	markerSecretMu.Lock()
	if taskID > 0 {
		if k, ok := taskMarkerSecrets[taskID]; ok && len(k) >= 16 {
			out := append([]byte(nil), k...)
			markerSecretMu.Unlock()
			return out
		}
	}
	if len(defaultMarkerKey) == 0 {
		if envKey := strings.TrimSpace(os.Getenv("ARTEX_MARKER_HMAC_KEY")); envKey != "" {
			sum := sha256.Sum256([]byte(envKey))
			defaultMarkerKey = sum[:]
		} else {
			buf := make([]byte, 32)
			_, _ = rand.Read(buf)
			defaultMarkerKey = buf
		}
	}
	out := append([]byte(nil), defaultMarkerKey...)
	markerSecretMu.Unlock()
	return out
}

// SetTaskMarkerHMACKey binds a persistent task HMAC key so minted verification
// tokens remain valid across compaction and process restarts.
func SetTaskMarkerHMACKey(taskID int64, hexKey string) {
	if taskID <= 0 || strings.TrimSpace(hexKey) == "" {
		return
	}
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil || len(raw) < 16 {
		return
	}
	markerSecretMu.Lock()
	taskMarkerSecrets[taskID] = raw
	markerSecretMu.Unlock()
}

// GetOrCreateTaskMarkerHMACKey returns the hex-encoded HMAC key for taskID and
// persists newly generated task keys into encrypted Vault/DB storage when hooked.
func GetOrCreateTaskMarkerHMACKey(taskID int64) string {
	if taskID <= 0 {
		return hex.EncodeToString(getMarkerHMACKey(0))
	}
	return hex.EncodeToString(getOrCreateTaskMarkerHMACKeyBytes(taskID))
}

func getOrCreateTaskMarkerHMACKeyBytes(taskID int64) []byte {
	if taskID <= 0 {
		return getMarkerHMACKey(0)
	}
	markerSecretMu.RLock()
	k, ok := taskMarkerSecrets[taskID]
	loadFn := markerKeyLoadHook
	saveFn := markerKeySaveHook
	markerSecretMu.RUnlock()
	if ok && len(k) >= 16 {
		return append([]byte(nil), k...)
	}
	if loadFn != nil {
		if loadedHex := strings.TrimSpace(loadFn(taskID)); loadedHex != "" {
			if decoded, err := hex.DecodeString(loadedHex); err == nil && len(decoded) >= 16 {
				markerSecretMu.Lock()
				taskMarkerSecrets[taskID] = decoded
				markerSecretMu.Unlock()
				return append([]byte(nil), decoded...)
			}
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	hexKey := hex.EncodeToString(buf)
	markerSecretMu.Lock()
	if existing, exists := taskMarkerSecrets[taskID]; exists && len(existing) >= 16 {
		out := append([]byte(nil), existing...)
		markerSecretMu.Unlock()
		return out
	}
	taskMarkerSecrets[taskID] = buf
	if saveFn == nil {
		saveFn = markerKeySaveHook
	}
	markerSecretMu.Unlock()
	if saveFn != nil {
		saveFn(taskID, hexKey)
	}
	return buf
}

func computeMarkerHMAC(taskID int64, prefix, nonce string) string {
	var key []byte
	if taskID > 0 {
		key = getOrCreateTaskMarkerHMACKeyBytes(taskID)
	} else {
		key = getMarkerHMACKey(0)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%d|%s|%s", taskID, prefix, nonce)
	return hex.EncodeToString(mac.Sum(nil))[:12]
}

// MintValidationMarker mints a task-bound cryptographic verification marker
// formatted as <prefix>:<8hex>:<hmac12>:pass and records it for this task.
func MintValidationMarker(taskID int64, prefix string) string {
	return MintValidationMarkerWithNonce(taskID, prefix, randomHex(4))
}

// MintValidationMarkerWithNonce signs a provided 8-16 hex nonce into a canonical HMAC marker.
func MintValidationMarkerWithNonce(taskID int64, prefix, nonce string) string {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if p == "" {
		p = "validate"
	}
	n := strings.ToLower(strings.TrimSpace(nonce))
	if len(n) < 8 {
		n = randomHex(4)
	}
	if len(n) > 16 {
		n = n[:16]
	}
	sig := computeMarkerHMAC(taskID, p, n)
	marker := fmt.Sprintf("%s:%s:%s:pass", p, n, sig)
	RecordIssuedValidationMarker(taskID, marker)
	return marker
}

func verifyMarkerHMAC(taskID int64, marker string) bool {
	parts := strings.Split(strings.TrimSpace(marker), ":")
	if len(parts) != 4 || parts[3] != "pass" || len(parts[2]) != 12 {
		return false
	}
	expected := computeMarkerHMAC(taskID, parts[0], parts[1])
	return hmac.Equal([]byte(expected), []byte(parts[2]))
}

// RecordIssuedValidationMarker binds a cryptographically minted :pass validation marker
// to a task so report_finding can distinguish real validator receipts from hallucinated strings.
func RecordIssuedValidationMarker(taskID int64, marker string) {
	m := strings.TrimSpace(marker)
	if !validateMarkerRE.MatchString(m) {
		return
	}
	issuedMarkersMu.Lock()
	if len(issuedMarkers) >= 8192 {
		// Bounded reset of oldest map entries under long server uptime.
		n := 0
		for k := range issuedMarkers {
			delete(issuedMarkers, k)
			n++
			if n >= 1024 {
				break
			}
		}
	}
	issuedMarkers[m] = taskID
	issuedMarkersMu.Unlock()
}

// ValidateVerifiedMarker validates that a candidate :pass marker in evidence is either
// cryptographically authenticated via this task's persistent HMAC key OR explicitly registered
// for this task in issuedMarkers. Reflected target substrings in ToolOutputLedger never validate.
func ValidateVerifiedMarker(taskID int64, evidence string, ledger *ToolOutputLedger) string {
	for _, m := range validateMarkerRE.FindAllString(evidence, -1) {
		if verifyMarkerHMAC(taskID, m) {
			return m
		}
		issuedMarkersMu.RLock()
		tid, known := issuedMarkers[m]
		issuedMarkersMu.RUnlock()
		if known && tid == taskID && (taskID > 0 || tid == 0) {
			return m
		}
		// Reflected target substrings in ToolOutputLedger never validate without HMAC or issued registration.
		if ledger != nil && ledger.ContainsSubstring(m) {
			continue
		}
	}
	return ""
}

// host 注入的 db 通道（assembly.go 接线）。nil = 不介入（经验层整体关闭）。
var (
	// CapturePlaybookFn 校验通过的 critical/high 上报 → playbook 入库。
	CapturePlaybookFn func(taskID int64, findingID int64, marker string) (int64, error)
	// FindingAssetInfoFn 查 finding 绑定资产的分簇信息（root_domain/simhash/techs/URL/资产ID）。
	FindingAssetInfoFn func(findingID int64) (rootDomain string, simhash int64, techs []string, assetURL string, assetID int64, ok bool)
	// SimilarEndpointsFn 同簇端点查询（db.SimilarHTTPEndpoints）。
	SimilarEndpointsFn func(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]db.Asset, error)
	// SimilarTechEndpointsFn 同技术栈端点查询（db.SimilarTechEndpoints）。
	SimilarTechEndpointsFn func(taskID int64, techs []string, excludeID int64, limit int) ([]db.Asset, error)
	// VariantIntentsEnabledFn settings 开关（默认开）。
	VariantIntentsEnabledFn func() bool
)

// ValidateMarkerFromEvidence 提取 evidence 里的机验标记（第一个）。
func ValidateMarkerFromEvidence(evidence string) string {
	if m := validateMarkerRE.FindString(evidence); m != "" {
		return m
	}
	return ""
}

// variantCandidate 是一条变体候选与它的来源证据（SimHash 同簇 / 同技术栈）。
type variantCandidate struct {
	asset db.Asset
	kind  string
}

func variantCandidates(taskID int64, rootDomain string, simhash int64, techs []string, srcAssetID int64) []variantCandidate {
	capProf := EffectiveCapabilityProfile(taskID)
	capMax := capProf.VariantFanoutMax
	if capProf.IsKnobUnlimited(capMax) {
		capMax = 1000
	} else if capMax <= 0 {
		capMax = 5
	}
	var cands []variantCandidate
	seen := map[int64]bool{}
	if rootDomain != "" && simhash != 0 && SimilarEndpointsFn != nil {
		if list, err := SimilarEndpointsFn(taskID, rootDomain, simhash, srcAssetID, capMax); err == nil {
			for _, a := range list {
				if a.ID != 0 && a.ID != srcAssetID && !seen[a.ID] {
					seen[a.ID] = true
					cands = append(cands, variantCandidate{asset: a, kind: "endpoint_simhash"})
					if len(cands) >= capMax {
						break
					}
				}
			}
		}
	}
	if len(cands) < capMax && len(techs) > 0 && SimilarTechEndpointsFn != nil {
		if list, err := SimilarTechEndpointsFn(taskID, techs, srcAssetID, capMax-len(cands)); err == nil {
			for _, a := range list {
				if a.ID != 0 && a.ID != srcAssetID && !seen[a.ID] {
					seen[a.ID] = true
					cands = append(cands, variantCandidate{asset: a, kind: "tech_stack"})
					if len(cands) >= capMax {
						break
					}
				}
			}
		}
	}
	return cands
}

// DispatchVariantIntents 派发变体验证意图族（兼容无 ledger 调用）。
func DispatchVariantIntents(ts *ToolSet, vulnClass, severity, evidence string, findingNodeID, intentID int64, assetIDs []int64) (int, string) {
	return DispatchVariantIntentsWithLedger(ts, vulnClass, severity, evidence, findingNodeID, intentID, assetIDs, nil)
}

// DispatchVariantIntentsWithLedger 派发变体验证意图族（报告回调调用）。
// 门禁：开关开 + severity≥medium + 有绑定资产 + 通过真实证明校验：
//   - 若 evidence 含签名标记模式，必须通过任务级 HMAC 校验（防伪造 :pass 注入）；
//   - 若无签名标记，允许已通过机械验证且（当有 ledger 时）在当前会话工具输出中有逐字出处的真实脚本/PoC 派发同模式变体。
func DispatchVariantIntentsWithLedger(ts *ToolSet, vulnClass, severity, evidence string, findingNodeID, intentID int64, assetIDs []int64, ledger *ToolOutputLedger) (int, string) {
	if VariantIntentsEnabledFn == nil || !VariantIntentsEnabledFn() {
		return 0, ""
	}
	if severity != "critical" && severity != "high" && severity != "medium" {
		return 0, ""
	}
	if FindingAssetInfoFn == nil || SimilarEndpointsFn == nil || ts == nil {
		return 0, ""
	}
	marker := ValidateVerifiedMarker(ts.taskID, evidence, ledger)
	if marker == "" {
		// Strict anti-forgery: any forged/invalid signed marker string immediately blocks fan-out.
		if reSignedMechanicalMarker.MatchString(evidence) {
			return 0, ""
		}
		// Verified non-marker PoC (e.g. Python/curl/Playwright BOLA or XSS) requires concrete mechanical proof
		// AND verbatim session tool-output corroboration when a ledger is active.
		if !hasMechanicalVerificationForTask(ts.taskID, evidence) {
			return 0, ""
		}
		if ledger != nil {
			if matched, total := ledger.VerifyEvidence(evidence); total == 0 || matched == 0 {
				return 0, ""
			}
		}
	}
	rootDomain, simhash, techs, srcAssetID, ok := resolveVariantAssetContext(ts, findingNodeID, assetIDs)
	if !ok || srcAssetID == 0 {
		return 0, ""
	}
	cands := variantCandidates(ts.taskID, rootDomain, simhash, techs, srcAssetID)
	if len(cands) == 0 {
		return 0, ""
	}
	dispatched, notes := 0, ""
	for _, vc := range cands {
		cand, kind := vc.asset, vc.kind
		label := cand.URL
		if label == "" {
			label = cand.Domain
		}
		if label == "" {
			label = "资产 #" + strconv.FormatInt(cand.ID, 10)
		}
		verifierHint := "validate_finding"
		switch {
		case strings.HasPrefix(marker, "povverify:"):
			verifierHint = "sandbox_verify_deterministic_pov"
		case strings.HasPrefix(marker, "burpverify:"):
			verifierHint = "web_burp_verify_issue"
		case strings.HasPrefix(marker, "apifuzz:"):
			verifierHint = "api_fuzz_triage_anomaly"
		}
		var summary, hypothesis, criteria string
		switch kind {
		case "tech_stack":
			summary = "变体验证：在 " + label + " 复现 " + vulnClass + " 同模式（同技术栈资产）"
			hypothesis = "同技术栈（" + strings.Join(techs, "/") + "）的资产常复用同一框架/实现，存在同漏洞变体"
			criteria = verifierHint + " 在该资产输出 pass 验证标记（同漏洞类同探针），或确认其实现不同/已修复并写回 fact"
		default:
			summary = "变体验证：在 " + label + " 复现 " + vulnClass + " 同模式（同簇端点，SimHash 汉明距离 ≤6）"
			hypothesis = "同 root_domain 下结构同模式的端点大概率复用同一实现，存在同漏洞变体"
			criteria = verifierHint + " 在该端点输出 pass 验证标记（同漏洞类同探针），或确认该端点实现不同/已修复并写回 fact"
		}
		var parentIDs []json.RawMessage
		if findingNodeID > 0 {
			parentIDs = []json.RawMessage{json.RawMessage(strconv.FormatInt(findingNodeID, 10))}
		}
		item := intentItem{
			Summary:         summary,
			Dimension:       inferDimension(vulnClass + " " + summary),
			Priority:        6,
			AssetIDs:        []json.RawMessage{json.RawMessage(strconv.FormatInt(cand.ID, 10))},
			ParentIDs:       parentIDs,
			Hypothesis:      hypothesis,
			SuccessCriteria: criteria,
		}
		if nid, err := ts.addOneIntent(item); err == nil && nid > 0 {
			dispatched++
			if ts.ts != nil && findingNodeID > 0 {
				_ = ts.ts.Link(findingNodeID, "variant_of", nid)
			}
			notes += " 变体意图 #" + strconv.FormatInt(nid, 10) + " → " + label + "（" + kind + "）。"
		}
	}
	if dispatched > 0 {
		notes = "已自动派发 " + itoaVariant(dispatched) + " 条同模式变体验证意图（SimHash 同簇 / 同技术栈）。" + notes
	}
	return dispatched, notes
}

func itoaVariant(n int) string { return strconv.Itoa(n) }

// resolveVariantAssetContext resolves rootDomain, structural simhash, technologies, and
// source asset ID for variant fan-out. When findingNodeID == 0 (for example, direct chain
// verification before report_finding), it falls back to AssetStore.GetByIDs and TaskRootAndTechsFn
// so both endpoint SimHash and tech-stack variant hunting remain active.
func resolveVariantAssetContext(ts *ToolSet, findingNodeID int64, assetIDs []int64) (string, int64, []string, int64, bool) {
	var (
		rootDomain string
		simhash    int64
		techs      []string
		srcAssetID int64
		ok         bool
	)
	if FindingAssetInfoFn != nil && findingNodeID > 0 {
		rootDomain, simhash, techs, _, srcAssetID, ok = FindingAssetInfoFn(findingNodeID)
	}
	if (!ok || srcAssetID == 0 || simhash == 0) && len(assetIDs) > 0 && assetIDs[0] > 0 && ts != nil {
		if srcAssetID == 0 {
			srcAssetID = assetIDs[0]
		}
		if ts.as != nil {
			if assets, err := ts.as.GetByIDs(assetIDs); err == nil {
				for _, a := range assets {
					if a == nil || a.ID == 0 {
						continue
					}
					if rootDomain == "" {
						if a.RootDomain != "" {
							rootDomain = a.RootDomain
						} else if a.Type == "root_domain" && a.Domain != "" {
							rootDomain = a.Domain
						}
					}
					if simhash == 0 && a.URL != "" {
						var cl int64
						if a.ContentLength != nil {
							cl = *a.ContentLength
						}
						simhash = db.URLStructureSimhash(a.URL, a.PageTitle, cl)
					}
					if len(techs) == 0 && len(a.Technologies) > 0 {
						techs = append([]string(nil), a.Technologies...)
					}
				}
			}
		}
		if (rootDomain == "" || len(techs) == 0) && TaskRootAndTechsFn != nil && ts.taskID > 0 {
			rd, tk := TaskRootAndTechsFn(ts.taskID)
			if rootDomain == "" {
				rootDomain = rd
			}
			if len(techs) == 0 {
				techs = tk
			}
		}
		ok = srcAssetID > 0 && (rootDomain != "" || len(techs) > 0)
	}
	return rootDomain, simhash, techs, srcAssetID, ok
}

// PlaybookInjectEnabledFn settings 开关（默认开）：planner 态势是否注入历史先例。
var PlaybookInjectEnabledFn func() bool

// MatchPlaybooksFn 检索先例（db.MatchPlaybooks）。nil = 经验层关闭。
var MatchPlaybooksFn func(taskID int64, vulnClass string, techs []string, rootDomain string, limit int) []db.Playbook

// MarkPlaybookUsedFn 记录先例被参考并递增 used_count。
var MarkPlaybookUsedFn func(id int64)

// TaskRootAndTechsFn 任务根域与资产技术栈快照（planner 注入的匹配键）。
var TaskRootAndTechsFn func(taskID int64) (rootDomain string, techs []string)

// renderPlaybookPriorities 组装「历史成功先例」态势块（planner 每轮注入）。
// 无匹配/开关关/钩子未接线 → 空串。
func renderPlaybookPriorities(taskID int64) string {
	if PlaybookInjectEnabledFn == nil || !PlaybookInjectEnabledFn() || MatchPlaybooksFn == nil || TaskRootAndTechsFn == nil || taskID <= 0 {
		return ""
	}
	rootDomain, techs := TaskRootAndTechsFn(taskID)
	pbs := MatchPlaybooksFn(taskID, "", techs, rootDomain, 5) // 支持跨任务匹配共享域/技术栈并记录复用
	if len(pbs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【历史成功先例（playbook 武器库：同类目标已验证成功的攻击链，可直接参考复用）】：\n")
	for _, p := range pbs {
		if MarkPlaybookUsedFn != nil && p.ID > 0 {
			MarkPlaybookUsedFn(p.ID)
		}
		fmt.Fprintf(&b, "- %s（%s/%s，同域=%v，跨任务=%v，复用 %d 次）：", p.Name, p.VulnClass, p.Severity, p.RootDomain == rootDomain, p.TaskID != taskID, p.UsedCount)
		if len(p.Steps) > 0 {
			fmt.Fprintf(&b, "%s", clipStrVariant(p.Steps[0].Intent, 160))
		}
		if p.URLPattern != "" {
			fmt.Fprintf(&b, " · 路径模式 /%s", p.URLPattern)
		}
		b.WriteString("\n")
	}
	b.WriteString("（若当前资产结构与之同构，优先复用该打法；参考过的先例不必重复确认——直接按它派验证意图。）\n")
	return b.String()
}

// clipStrVariant 截断文案（经验层内部用，避免与 db 层重名）。
func clipStrVariant(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n]) + "…"
}
