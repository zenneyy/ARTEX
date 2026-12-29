package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
)

var assetCIDRCache sync.Map // trimmed pattern string -> netip.Prefix

func parseAssetCIDR(pattern string) (netip.Prefix, bool) {
	if cached, ok := assetCIDRCache.Load(pattern); ok {
		return cached.(netip.Prefix), true
	}
	p, err := netip.ParsePrefix(pattern)
	if err != nil {
		return netip.Prefix{}, false
	}
	p = p.Masked()
	assetCIDRCache.Store(pattern, p)
	return p, true
}

// 资产拦截规则的匹配/执行层。asset_intercept.go 只负责规则存储，这里负责把
// 「目标资产」的域名/IP/URL 与启用中的规则做匹配。供 agent 工具（add_intent、
// insert_assets）在下发意图 / 插入资产前调用，命中则拒绝。

// AssetInterceptKindLabel 返回 kind 的中文标签，用于给 agent 的说明消息。
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "域名(全等)"
	case "exact_ip":
		return "IP(全等)"
	case "exact_url":
		return "URL(全等)"
	case "fuzzy_domain":
		return "域名(模糊)"
	case "fuzzy_ip":
		return "IP(模糊)"
	case "fuzzy_url":
		return "URL(模糊)"
	case "cidr":
		return "CIDR 网段"
	}
	return kind
}

// Reason 返回一条可读的命中原因，形如：命中资产拦截规则 [域名(模糊): .gov.cn]（备注）。
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("命中资产拦截规则 [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += "（" + note + "）"
	}
	return s
}

// matchOne 判断单条启用规则是否命中给定的域名/IP/URL 候选串，返回命中的具体值。
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		for _, d := range domains {
			if strings.EqualFold(strings.TrimSpace(d), p) {
				return d, true
			}
		}
	case "exact_ip":
		for _, ip := range ips {
			if strings.TrimSpace(ip) == p {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := strings.ToLower(p)
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		for _, ip := range ips {
			if ip != "" && strings.Contains(ip, p) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		prefix, ok := parseAssetCIDR(p)
		if !ok {
			return "", false
		}
		for _, ip := range ips {
			addr, err := netip.ParseAddr(strings.TrimSpace(ip))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if prefix.Contains(addr) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules 返回第一条命中给定 域名/IP/URL 候选串的启用规则，及命中的具体值。
// 供 insert_assets 用原始输入（尚未落库的 assetInputItem）匹配。
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates 提取一个已落库资产用于拦截匹配的 域名/IP/URL 候选串。
// URL 的 host 会被拆出并归类，使「只带 URL」的服务类资产也能被 域名/IP 规则命中。
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel 返回资产的简短标识，用于给 agent 的说明消息。
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("资产#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule 判断规则集里是否存在任一启用规则。
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision 是「先拦截后允许」闸门对一组候选串的判定结果。
type AssetGateDecision struct {
	Allowed bool
	Reason  string // 被拒原因（不含资产标识）；Allowed=true 时为空
}

// EvaluateAssetGate 执行任务级闸门判定：
//  1. 命中任一启用的显式阻断规则（非内置，含任务级 block 或用户自定义全局规则）→ 拒绝。
//  2. 若 allowRules 存在启用项：命中任一允许规则 → 放行（可覆盖全局内置 `.gov`/`.edu` 默认规则）；
//     都不命中 → 拒绝（不在允许范围）。
//  3. 否则检查启用的内置默认阻断规则（Builtin=true），命中 → 拒绝；未命中 → 放行。
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	var explicitBlocks, builtinBlocks []AssetInterceptRule
	for _, r := range blockRules {
		if !r.Enabled {
			continue
		}
		if r.Builtin {
			builtinBlocks = append(builtinBlocks, r)
		} else {
			explicitBlocks = append(explicitBlocks, r)
		}
	}
	if rule, _, ok := MatchAssetInterceptRules(explicitBlocks, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "不在任务允许(白名单)范围内，不允许测试"}
		}
		return AssetGateDecision{Allowed: true}
	}
	if rule, _, ok := MatchAssetInterceptRules(builtinBlocks, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit 描述一个被闸门拒绝的资产（拦截命中 或 不在允许范围）。
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // 可读原因
}

// Describe 返回一条可读的说明：资产信息 + 原因。
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules 是 *DB 同名方法的透传，让只持有 AssetStore 的调用方
// （如 agent 工具）也能读取规则。
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept 按 id 载入资产，逐个执行「先拦截后允许」闸门判定，返回所有
// 被拒的资产。拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow（仅本任务）。
// 无 id 时快速返回。用全局 GetByIDs（不受任务范围过滤）以保证拦截不被 scope 削弱。
func assetMatchesTaskScope(scopes []TaskScope, domains, ips []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, sc := range scopes {
		kind := strings.ToLower(strings.TrimSpace(sc.Kind))
		dom := DomainKey(sc.Domain)
		if dom == "" {
			dom = DomainKey(sc.Value)
		}
		switch kind {
		case "root_domain":
			if dom == "" {
				continue
			}
			for _, d := range domains {
				dk := DomainKey(d)
				if dk == dom || strings.HasSuffix(dk, "."+dom) {
					return true
				}
			}
		case "subdomain":
			if dom == "" {
				continue
			}
			for _, d := range domains {
				if DomainKey(d) == dom {
					return true
				}
			}
		case "ip", "cidr":
			netStr := strings.TrimSpace(sc.Net)
			if netStr == "" {
				netStr = strings.TrimSpace(sc.Value)
			}
			if !strings.Contains(netStr, "/") && netStr != "" {
				if addr, err := netip.ParseAddr(netStr); err == nil {
					addr = addr.Unmap()
					for _, ip := range ips {
						if cand, cerr := netip.ParseAddr(strings.TrimSpace(ip)); cerr == nil && cand.Unmap() == addr {
							return true
						}
					}
				}
				continue
			}
			if prefix, ok := parseAssetCIDR(netStr); ok {
				for _, ip := range ips {
					if cand, cerr := netip.ParseAddr(strings.TrimSpace(ip)); cerr == nil && prefix.Contains(cand.Unmap()) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	var scopes []TaskScope
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
		scopes, _ = s.ListTaskScope(taskID)
	}
	// 既无拦截规则、也无启用的允许规则 → 无需判定，全部放行。
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var explicitBlocks []AssetInterceptRule
	for _, r := range blockRules {
		if r.Enabled && !r.Builtin {
			explicitBlocks = append(explicitBlocks, r)
		}
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		rulesForAsset := blockRules
		// If the asset is explicitly authorized by task_scope, waive global Builtin blocklist rules
		// while preserving all explicit task-level or operator-defined block rules.
		if !hasEnabledRule(allowRules) && assetMatchesTaskScope(scopes, domains, ips) {
			rulesForAsset = explicitBlocks
		}
		if d := EvaluateAssetGate(rulesForAsset, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
