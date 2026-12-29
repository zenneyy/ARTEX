// Package opsec 提供执行器层的流量身份统一（OPSEC 第二批，移植自内部版
// v0.10.13/15 的 identity_command/identity_env + v0.10.12 的 netegress env）。
//
// 与 v0.4.126 提示词层（ops_tails「工具特征统一」硬尾巴）的关系：提示词是
// 引导，这里是兜底——模型忘带 UA 参数时，Bash 命令在执行前被重写补齐；
// curl/sqlmap 走 CURL_HOME/SQLMAP_AGENT 环境兜底；原生 HTTP 走 transport 兜底。
// 三层同一份 UA（DefaultUserAgent），任务内一致，跨任务不随机。
//
// 回滚开关：POJUN_IDENTITY_INJECT=off 恢复命令原文；POJUN_CHILD_ENV_INHERIT_ALL=1
// 恢复子进程继承平台凭据的旧行为。
package opsec

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

// DefaultUserAgent 是平台统一浏览器身份 UA（与 agent.DefaultTargetUserAgent 同值，
// 测试钉住两处不漂移）。版本号刻意与提示词层模板同源，避免「UA 与 TLS/头集矛盾」。
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// DefaultAcceptLanguage 与 UA 的地理画像一致（简化版不做出口 IP 地理对齐）。
const DefaultAcceptLanguage = "en-US,en;q=0.9"

// IdentityProfile couples coherent User-Agent, Client Hints, Accept headers, and TLS/HTTP2
// parameters so WAF/bot-defense checks observe consistent fingerprints when rotating identities.
type IdentityProfile struct {
	ID              string
	Category        string // desktop | mobile | cli | sdk | custom
	UserAgent       string
	Accept          string
	AcceptLanguage  string
	SecChUa         string
	SecChUaMobile   string
	SecChUaPlatform string
	ALPN            []string
	CipherSuites    []uint16
	Curves          []tls.CurveID
	MinVersion      uint16
	MaxVersion      uint16
	JA3             string
	JA4             string
	HTTP2Settings   map[uint16]uint32
	HeaderOrder     []string
}

var identityPresets = []IdentityProfile{
	{
		ID:              "chrome-131-win",
		Category:        "desktop",
		UserAgent:       DefaultUserAgent,
		Accept:          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage:  DefaultAcceptLanguage,
		SecChUa:         `"Chromium";v="131", "Not_A Brand";v="24"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"Windows"`,
		ALPN:            []string{"h2", "http/1.1"},
		CipherSuites:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		Curves:          []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:      tls.VersionTLS12,
		MaxVersion:      tls.VersionTLS13,
		JA3:             "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0",
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		HTTP2Settings:   map[uint16]uint32{1: 65536, 2: 0, 4: 6291456, 6: 262144},
		HeaderOrder:     []string{"host", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "accept-language"},
	},
	{
		ID:             "firefox-133-win",
		Category:       "desktop",
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.5",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-51-43-13-45-28-65037,29-23-24-25-256-257,0",
		JA4:            "t13d1715h2_5b57614c22b0_5c2c66f702b0",
		HTTP2Settings:  map[uint16]uint32{1: 65536, 4: 131072, 5: 16384},
		HeaderOrder:    []string{"host", "user-agent", "accept", "accept-language", "upgrade-insecure-requests"},
	},
	{
		ID:              "chrome-131-macos",
		Category:        "desktop",
		UserAgent:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		Accept:          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUa:         `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"macOS"`,
		ALPN:            []string{"h2", "http/1.1"},
		CipherSuites:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Curves:          []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:      tls.VersionTLS12,
		MaxVersion:      tls.VersionTLS13,
		JA3:             "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172,0-23-65281-10-11-35-16-5-13-18-51-45-43-27,29-23-24,0",
		JA4:             "t13d1516h2_8daaf6152771_b0da82dd1658",
		HTTP2Settings:   map[uint16]uint32{1: 65536, 2: 0, 4: 6291456, 6: 262144},
		HeaderOrder:     []string{"host", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "accept-language"},
	},
	{
		ID:             "safari-18-macos",
		Category:       "desktop",
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4865-4866-4867-49196-49195-52393-49200-49199-52392,0-23-65281-10-11-16-5-13-18-51-45-43-27,29-23-24-25,0",
		JA4:            "t13d2014h2_a09f3c656075_14788d8d241b",
		HTTP2Settings:  map[uint16]uint32{2: 0, 3: 100, 4: 2097152, 8: 1},
		HeaderOrder:    []string{"host", "accept", "user-agent", "accept-language", "upgrade-insecure-requests"},
	},
	{
		ID:              "edge-131-win",
		Category:        "desktop",
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
		Accept:          "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUa:         `"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"Windows"`,
		ALPN:            []string{"h2", "http/1.1"},
		CipherSuites:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Curves:          []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:      tls.VersionTLS12,
		MaxVersion:      tls.VersionTLS13,
		JA3:             "771,4865-4866-4867-49195-49199-49196-49200-52393-52392,0-23-65281-10-11-35-16-5-13-51-45-43,29-23-24,0",
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		HTTP2Settings:   map[uint16]uint32{1: 65536, 2: 0, 4: 6291456, 6: 262144},
		HeaderOrder:     []string{"host", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "accept-language"},
	},
	{
		ID:              "chrome-131-android",
		Category:        "mobile",
		UserAgent:       "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36",
		Accept:          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUa:         `"Android WebView";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		SecChUaMobile:   "?1",
		SecChUaPlatform: `"Android"`,
		ALPN:            []string{"h2", "http/1.1"},
		CipherSuites:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Curves:          []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:      tls.VersionTLS12,
		MaxVersion:      tls.VersionTLS13,
		JA3:             "771,4865-4866-4867-49195-49199-52393-52392,0-23-65281-10-11-35-16-5-13-51-45-43,29-23-24,0",
		JA4:             "t13d1516h2_8daaf6152771_b186095e22b6",
		HTTP2Settings:   map[uint16]uint32{1: 65536, 2: 0, 4: 6291456, 6: 262144},
		HeaderOrder:     []string{"host", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept", "accept-language"},
	},
	{
		ID:             "safari-18-ios",
		Category:       "mobile",
		UserAgent:      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4865-4866-4867-49196-49195-52393-49200-49199,0-23-65281-10-11-16-5-13-18-51-45-43-27,29-23-24-25,0",
		JA4:            "t13d2014h2_a09f3c656075_14788d8d241b",
		HTTP2Settings:  map[uint16]uint32{2: 0, 3: 100, 4: 2097152, 8: 1},
		HeaderOrder:    []string{"host", "accept", "user-agent", "accept-language", "upgrade-insecure-requests"},
	},
	{
		ID:             "okhttp-4-android",
		Category:       "sdk",
		UserAgent:      "okhttp/4.12.0",
		Accept:         "application/json, text/plain, */*",
		AcceptLanguage: "en-US,en;q=0.9",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4865-4866-4867-49195-49199-52393-52392,0-23-65281-10-11-35-16-5-13-51-45-43,29-23,0",
		JA4:            "t13d1312h2_f57a46bbacb6_e5627efa2ab1",
		HTTP2Settings:  map[uint16]uint32{4: 16777216},
		HeaderOrder:    []string{"host", "accept", "accept-language", "user-agent"},
	},
	{
		ID:             "curl-8-linux",
		Category:       "cli",
		UserAgent:      "curl/8.7.1",
		Accept:         "*/*",
		AcceptLanguage: "en-US,en;q=0.9",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4866-4867-4865-49200-49196-52392-52393,0-11-10-35-16-13-51-45-43,29-23-24,0",
		JA4:            "t13d1511h2_2d401e6a2a0b_0d9d53e0c8aa",
		HTTP2Settings:  map[uint16]uint32{3: 100, 4: 33554432},
		HeaderOrder:    []string{"host", "user-agent", "accept"},
	},
	{
		ID:             "go-http-client",
		Category:       "sdk",
		UserAgent:      "Go-http-client/2.0",
		Accept:         "*/*",
		AcceptLanguage: "en-US,en;q=0.9",
		ALPN:           []string{"h2", "http/1.1"},
		CipherSuites:   []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Curves:         []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     tls.VersionTLS13,
		JA3:            "771,4865-4867-4866-49195-49199,0-23-65281-10-11-35-16-5-13-51-45-43,29-23-24,0",
		JA4:            "t13d1411h2_002f3a6d4368_a47c3912b9a5",
		HTTP2Settings:  map[uint16]uint32{4: 4194304, 6: 1048576},
		HeaderOrder:    []string{"host", "user-agent", "accept"},
	},
}

const maxTrackedTargetProfiles = 8192

var (
	targetProfileMu  sync.RWMutex
	targetProfileIdx = map[string]int{}
	taskLastIdx      = map[int64]int{}
)

func configuredPresets() ([]IdentityProfile, int) {
	snap := config.Snapshot()
	presets := identityPresets
	defaultIdx := 0
	if snap == nil {
		return presets, defaultIdx
	}
	op := snap.Config.Opsec
	if len(op.UserAgents) > 0 {
		custom := make([]IdentityProfile, len(identityPresets), len(identityPresets)+len(op.UserAgents))
		copy(custom, identityPresets)
		seenUA := make(map[string]bool, len(custom))
		for _, p := range custom {
			seenUA[p.UserAgent] = true
		}
		for i, ua := range op.UserAgents {
			ua = strings.TrimSpace(ua)
			if ua == "" || seenUA[ua] {
				continue
			}
			seenUA[ua] = true
			custom = append(custom, IdentityProfile{
				ID:             fmt.Sprintf("custom-%d", i+1),
				Category:       "custom",
				UserAgent:      ua,
				Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
				AcceptLanguage: DefaultAcceptLanguage,
				ALPN:           []string{"h2", "http/1.1"},
				CipherSuites:   append([]uint16(nil), identityPresets[0].CipherSuites...),
				Curves:         append([]tls.CurveID(nil), identityPresets[0].Curves...),
				MinVersion:     tls.VersionTLS12,
				MaxVersion:     tls.VersionTLS13,
			})
		}
		presets = custom
	}
	if targetID := strings.TrimSpace(op.Profile); targetID != "" {
		for i, p := range presets {
			if strings.EqualFold(p.ID, targetID) {
				defaultIdx = i
				break
			}
		}
	}
	return presets, defaultIdx
}

// AllPresets returns the active identity presets (built-ins plus any config.Opsec.UserAgents).
func AllPresets() []IdentityProfile {
	presets, _ := configuredPresets()
	out := make([]IdentityProfile, len(presets))
	copy(out, presets)
	return out
}

// PresetByID looks up an IdentityProfile by ID from active presets.
func PresetByID(id string) (IdentityProfile, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return IdentityProfile{}, false
	}
	presets, _ := configuredPresets()
	for _, p := range presets {
		if strings.EqualFold(p.ID, id) {
			return p, true
		}
	}
	return IdentityProfile{}, false
}

// EvictTask removes cached per-target/task rotation state when a task closes.
func EvictTask(taskID int64) {
	prefix := strconv.FormatInt(taskID, 10) + "|"
	targetProfileMu.Lock()
	delete(taskLastIdx, taskID)
	for k := range targetProfileIdx {
		if strings.HasPrefix(k, prefix) {
			delete(targetProfileIdx, k)
		}
	}
	targetProfileMu.Unlock()
}

func targetProfileKey(taskID int64, host string) string {
	return strconv.FormatInt(taskID, 10) + "|" + strings.ToLower(strings.TrimSpace(host))
}

// ActiveProfileForTarget returns the currently selected IdentityProfile for (taskID, host),
// preserving strict per-host and per-task isolation while letting empty-host child calls
// inherit the task's latest rotated preset and honoring config.Opsec.Profile when unset.
func ActiveProfileForTarget(taskID int64, host string) IdentityProfile {
	presets, defIdx := configuredPresets()
	normHost := strings.ToLower(strings.TrimSpace(host))
	targetProfileMu.RLock()
	idx, ok := targetProfileIdx[targetProfileKey(taskID, normHost)]
	if !ok && normHost == "" {
		idx, ok = taskLastIdx[taskID]
	}
	targetProfileMu.RUnlock()
	if !ok || idx < 0 || idx >= len(presets) {
		idx = defIdx
	}
	return presets[idx]
}

// RotateTargetProfile advances (taskID, host) to the next coherent header/TLS preset and returns it,
// without mutating other explicit host keys or leaking across tasks.
func RotateTargetProfile(taskID int64, host string) IdentityProfile {
	presets, defIdx := configuredPresets()
	k := targetProfileKey(taskID, host)
	targetProfileMu.Lock()
	if len(targetProfileIdx) > maxTrackedTargetProfiles {
		clear(targetProfileIdx)
		clear(taskLastIdx)
	}
	cur, ok := targetProfileIdx[k]
	if !ok {
		cur = defIdx
	}
	next := (cur + 1) % len(presets)
	targetProfileIdx[k] = next
	taskLastIdx[taskID] = next
	targetProfileMu.Unlock()
	return presets[next]
}

// BrowserHeadersForProfile builds coherent HTTP request headers matching the given IdentityProfile.
func BrowserHeadersForProfile(p IdentityProfile) http.Header {
	ua := p.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	acc := p.Accept
	if acc == "" {
		acc = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	}
	lang := p.AcceptLanguage
	if lang == "" {
		lang = DefaultAcceptLanguage
	}
	h := make(http.Header, 7)
	h.Set("User-Agent", ua)
	h.Set("Accept", acc)
	h.Set("Accept-Language", lang)
	if p.SecChUa != "" {
		h.Set("Sec-Ch-Ua", p.SecChUa)
	}
	if p.SecChUaMobile != "" {
		h.Set("Sec-Ch-Ua-Mobile", p.SecChUaMobile)
	}
	if p.SecChUaPlatform != "" {
		h.Set("Sec-Ch-Ua-Platform", p.SecChUaPlatform)
	}
	h.Set("Upgrade-Insecure-Requests", "1")
	return h
}

// TLSConfigForProfile produces a *tls.Config tailored to the profile's ALPN/cipher ordering.
// Note: Go stdlib crypto/tls fixes TLS 1.3 cipher suite order/extensions (JA3/JA4 TLS1.3 grease);
// this configures ALPN, TLS1.2 cipher ordering, and version bounds within stdlib limits.
func TLSConfigForProfile(p IdentityProfile, insecureSkipVerify bool) *tls.Config {
	alpn := append([]string(nil), p.ALPN...)
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	minV := p.MinVersion
	if minV == 0 {
		minV = tls.VersionTLS12
	}
	maxV := p.MaxVersion
	if maxV == 0 {
		maxV = tls.VersionTLS13
	}
	return &tls.Config{
		InsecureSkipVerify: insecureSkipVerify,
		NextProtos:         alpn,
		CipherSuites:       append([]uint16(nil), p.CipherSuites...),
		CurvePreferences:   append([]tls.CurveID(nil), p.Curves...),
		MinVersion:         minV,
		MaxVersion:         maxV,
	}
}

// NormalizeIdentityForProfile injects the specific IdentityProfile UA into known scanner commands.
func NormalizeIdentityForProfile(cmd string, p IdentityProfile) (string, string) {
	if !IdentityInjectEnabled() || strings.TrimSpace(cmd) == "" {
		return cmd, ""
	}
	ua := p.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	parts := splitCommandSegments(cmd)
	changed := false
	reason := ""
	for i, part := range parts {
		next, why := normalizeIdentityOne(ua, part)
		if why != "" && reason == "" {
			reason = why
		}
		if next != part {
			parts[i] = next
			changed = true
		}
	}
	if !changed {
		return cmd, reason
	}
	return strings.Join(parts, ""), ""
}

// IdentityCommandRule table below applies DefaultUserAgent or rotated profile UA.

// ── 扫描器 UA 命令注入 ──

type identityCommandRule struct {
	name      string
	re        *regexp.Regexp
	uaCheck   *regexp.Regexp
	flags     func(ua string) []string
	applies   func(string) bool
	insertEnd func(cmd string, binEnd int) int // optional subcommand-aware flag insertion offset
}

var identityCommandRules = []identityCommandRule{
	{
		name:    "nuclei",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?nuclei(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "ffuf",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?ffuf(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "katana",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?katana(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "arjun",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?arjun(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)(user-agent"?\s*:)|random-agent`),
		flags: func(ua string) []string {
			// arjun 的 --headers 只接受 JSON（`{"User-Agent": "..."}`），
			// "User-Agent: ..." 这种 curl 形式会被它判为非法参数直接退出。
			return []string{"--headers", shellQuote(`{"User-Agent":"` + ua + `"}`)}
		},
	},
	{
		name:    "sqlmap",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?sqlmap(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|--random-agent`),
		flags: func(ua string) []string {
			return []string{"--user-agent=" + shellQuote(ua)}
		},
	},
	{
		name:    "nmap",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?nmap(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--script-args|http\.useragent`),
		applies: func(cmd string) bool {
			// 纯端口扫描没有 HTTP 面；只在要求 NSE/版本探测时注入。
			re := regexp.MustCompile(`(?i)(^|\s)(-sC|-sV|-A|--script)(\s|=|$)`)
			return re.MatchString(cmd)
		},
		flags: func(ua string) []string {
			return []string{"--script-args", shellQuote("http.useragent=" + ua)}
		},
	},
	{
		name:    "gobuster",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?gobuster(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--useragent|(^|\s)-a(\s|=|$)`),
		applies: func(cmd string) bool {
			return regexp.MustCompile(`(?i)(^|\s)(dir|vhost|fuzz|s3|gcs)(\s|$)`).MatchString(cmd)
		},
		insertEnd: func(cmd string, binEnd int) int {
			return findSubcommandEnd(cmd, binEnd, map[string]bool{
				"dir": true, "vhost": true, "fuzz": true, "s3": true, "gcs": true,
			})
		},
		flags: func(ua string) []string {
			return []string{"--useragent", shellQuote(ua)}
		},
	},
	{
		name:    "feroxbuster",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?feroxbuster(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|(^|\s)-a(\s|=|$)`),
		flags: func(ua string) []string {
			return []string{"--user-agent", shellQuote(ua)}
		},
	},
	{
		name:    "dalfox",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?dalfox(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|(^|\s)-a(\s|=|$)`),
		applies: func(cmd string) bool {
			// `dalfox scan|file|pipe|url` 才是产生请求的子命令。
			return regexp.MustCompile(`(?i)(^|\s)(scan|file|pipe|url|sxss|server)(\s|$)`).MatchString(cmd)
		},
		insertEnd: func(cmd string, binEnd int) int {
			return findSubcommandEnd(cmd, binEnd, map[string]bool{
				"scan": true, "file": true, "pipe": true, "url": true, "sxss": true, "server": true,
			})
		},
		flags: func(ua string) []string {
			return []string{"--user-agent", shellQuote(ua)}
		},
	},
}

func findSubcommandEnd(cmd string, binEnd int, subcmds map[string]bool) int {
	if binEnd < 0 || binEnd > len(cmd) {
		return binEnd
	}
	pos := binEnd
	for pos < len(cmd) {
		w, adv := shellWord(cmd[pos:])
		if w == "" {
			break
		}
		wordEnd := pos + adv
		if !strings.HasPrefix(w, "-") && subcmds[strings.ToLower(w)] {
			return wordEnd
		}
		pos = wordEnd
	}
	return binEnd
}

// IdentityInjectEnabled reports whether identity header injection is on.
// POJUN_IDENTITY_INJECT=off restores the pre-injection command text exactly.
func IdentityInjectEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(firstNonEmptyEnv("ARTEX_IDENTITY_INJECT", "POJUN_IDENTITY_INJECT"))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// NormalizeIdentity injects the platform browser User-Agent into known scanner
// commands. It never touches curl/python/unknown commands; existing explicit UA
// flags win; repeated calls are idempotent. The second return value explains
// why no change was made (empty = changed or nothing to say).
func NormalizeIdentity(cmd string) (string, string) {
	if !IdentityInjectEnabled() || strings.TrimSpace(cmd) == "" {
		return cmd, ""
	}
	presets, defIdx := configuredPresets()
	ua := DefaultUserAgent
	if defIdx >= 0 && defIdx < len(presets) && presets[defIdx].UserAgent != "" {
		ua = presets[defIdx].UserAgent
	}
	return normalizeIdentityScript(ua, cmd)
}

func normalizeIdentityScript(ua, cmd string) (string, string) {
	parts := splitCommandSegments(cmd)
	changed := false
	reason := ""
	for i, part := range parts {
		next, why := normalizeIdentityOne(ua, part)
		if why != "" && reason == "" {
			reason = why
		}
		if next != part {
			changed = true
		}
		parts[i] = next
	}
	if !changed {
		return cmd, reason
	}
	return strings.Join(parts, ""), ""
}

func normalizeIdentityOne(ua, cmd string) (string, string) {
	if strings.TrimSpace(cmd) == "" {
		return cmd, ""
	}
	name, end, ok := commandAt(cmd)
	if !ok {
		return cmd, ""
	}
	if name == "sh" || name == "bash" || name == "zsh" || name == "dash" {
		if argStart, argEnd, inner, okC := extractSubshellCommandArg(cmd[end:]); okC {
			nextInner, why := normalizeIdentityScript(ua, inner)
			if nextInner != inner {
				return cmd[:end+argStart] + shellQuote(nextInner) + cmd[end+argEnd:], ""
			}
			return cmd, why
		}
	}
	for _, rule := range identityCommandRules {
		if rule.name != name {
			continue
		}
		if rule.uaCheck != nil && rule.uaCheck.MatchString(cmd) {
			return cmd, "already has UA"
		}
		if rule.applies != nil && !rule.applies(cmd) {
			continue
		}
		flags := rule.flags(ua)
		if len(flags) == 0 {
			continue
		}
		insertAt := end
		if rule.insertEnd != nil {
			insertAt = rule.insertEnd(cmd, end)
		}
		return cmd[:insertAt] + " " + strings.Join(flags, " ") + " " + cmd[insertAt:], ""
	}
	return cmd, ""
}

func extractSubshellCommandArg(rest string) (argStart, argEnd int, inner string, ok bool) {
	pos := 0
	for pos < len(rest) {
		w, adv := shellWord(rest[pos:])
		if w == "" {
			return 0, 0, "", false
		}
		pos += adv
		if w == "-c" || w == "-lc" || w == "-ec" {
			lead := len(rest[pos:]) - len(strings.TrimLeft(rest[pos:], " \t"))
			start := pos + lead
			scriptWord, adv2 := shellWord(rest[pos:])
			if scriptWord == "" {
				return 0, 0, "", false
			}
			return start, pos + adv2, scriptWord, true
		}
		if !strings.HasPrefix(w, "-") {
			return 0, 0, "", false
		}
	}
	return 0, 0, "", false
}

// commandAt finds the executed command at the start of a shell segment, skipping
// assignments and common wrappers (sudo/env/timeout/nice/nohup/command/exec/proxychains/stdbuf/setsid).
// It deliberately returns false for `which/grep/pkill/rm nuclei`: injecting a
// flag there corrupts a query or file operation instead of scanning.
func commandAt(segment string) (name string, end int, ok bool) {
	s := strings.TrimLeft(segment, " \t")
	off := len(segment) - len(s)
	for {
		word, next := shellWord(s)
		if word == "" {
			return "", 0, false
		}
		// Leading shell assignments (`FOO=bar nuclei ...`) are not commands.
		if strings.Contains(word, "=") && !strings.HasPrefix(word, "-") {
			s = s[next:]
			off += next
			continue
		}
		base := commandBase(word)
		switch base {
		case "sudo", "doas":
			var consumed int
			s, consumed = skipOptions(s[next:], map[string]bool{"-u": true, "-g": true, "-p": true, "-C": true, "-h": true, "-r": true, "-t": true})
			off += next + consumed
			continue
		case "env":
			var consumed int
			s, consumed = skipOptions(s[next:], map[string]bool{"-u": true, "-C": true})
			off += next + consumed
			// env assignments before the command
			for {
				w, n := shellWord(s)
				if w == "" || !strings.Contains(w, "=") {
					break
				}
				s = s[n:]
				off += n
			}
			continue
		case "timeout":
			s = s[next:]
			off += next
			// duration
			if _, n := shellWord(s); n > 0 {
				s = s[n:]
				off += n
			}
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-s": true, "-k": true})
			off += consumed
			continue
		case "nice":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-n": true})
			off += consumed
			continue
		case "proxychains", "proxychains4":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-f": true})
			off += consumed
			continue
		case "stdbuf":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-i": true, "-o": true, "-e": true})
			off += consumed
			continue
		case "setsid", "unbuffer":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, nil)
			off += consumed
			continue
		case "nohup", "exec":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, nil)
			off += consumed
			continue
		case "command":
			s = s[next:]
			off += next
			w, _ := shellWord(s)
			if w == "-v" || w == "-V" {
				return "", 0, false
			}
			var consumed int
			s, consumed = skipOptions(s, nil)
			off += consumed
			continue
		default:
			return base, off + next, true
		}
	}
}

func shellWord(s string) (string, int) {
	lead := len(s) - len(strings.TrimLeft(s, " \t"))
	s = s[lead:]
	i := 0
	var quote byte
	for i < len(s) {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == ';' || c == '|' || c == '&' {
			break
		}
		i++
	}
	word := strings.Trim(s[:i], `'"`)
	return word, lead + i
}

func commandBase(word string) string {
	word = strings.TrimSpace(word)
	word = strings.TrimPrefix(word, "./")
	word = strings.TrimPrefix(word, ".\\")
	if i := strings.LastIndexAny(word, `/\`); i >= 0 {
		word = word[i+1:]
	}
	word = strings.TrimSuffix(strings.ToLower(word), ".exe")
	return word
}

func skipOptions(s string, withValue map[string]bool) (string, int) {
	total := 0
	for {
		lead := len(s) - len(strings.TrimLeft(s, " \t"))
		s = s[lead:]
		total += lead
		if !strings.HasPrefix(s, "-") {
			return s, total
		}
		w, n := shellWord(s)
		if w == "" {
			return s, total
		}
		s = s[n:]
		total += n
		if withValue[w] {
			if _, n2 := shellWord(s); n2 > 0 {
				s = s[n2:]
				total += n2
			}
		}
	}
}

func splitCommandSegments(cmd string) []string {
	var out []string
	start := 0
	var quote byte
	escaped := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ';', '|', '&', '\n':
			out = append(out, cmd[start:i+1])
			start = i + 1
		}
	}
	out = append(out, cmd[start:])
	return out
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ── curl / sqlmap 身份环境 ──

var (
	identityHomeMu       sync.RWMutex
	identityHome         string
	profileCurlCacheMu   sync.RWMutex
	profileCurlHomeCache = map[string]string{}
)

// SetIdentityHome records the directory holding curl's identity config.
// EnsureIdentityHome normally calls it; tests may set a temp dir directly.
func SetIdentityHome(dir string) {
	trimmed := strings.TrimSpace(dir)
	identityHomeMu.Lock()
	identityHome = trimmed
	identityHomeMu.Unlock()
	profileCurlCacheMu.Lock()
	clear(profileCurlHomeCache)
	profileCurlCacheMu.Unlock()
}

// IdentityHome returns the configured identity config directory.
func IdentityHome() string {
	identityHomeMu.RLock()
	defer identityHomeMu.RUnlock()
	return identityHome
}

// IdentityChildEnv returns CURL_HOME/SQLMAP_AGENT entries for child processes.
// CURL_HOME makes plain `curl` commands (including scripts run by Bash) read a
// .curlrc with the platform UA; SQLMAP_AGENT covers sqlmap.
func IdentityChildEnv() []string {
	if !IdentityInjectEnabled() {
		return nil
	}
	home := IdentityHome()
	if home == "" {
		return nil
	}
	return []string{
		"CURL_HOME=" + home,
		"SQLMAP_AGENT=" + DefaultUserAgent,
	}
}

// IsIdentityEnvKey reports whether a user-supplied env entry would override the
// platform identity values. job_start drops these before appending its own.
func IsIdentityEnvKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "curl_home", "sqlmap_agent":
		return true
	}
	return false
}

// EnsureIdentityHome creates dir and writes curl config for the default
// browser identity. It is idempotent and safe to call on every start.
// Windows curl reads `_curlrc`, so both names are written.
func EnsureIdentityHome(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("identity home 为空")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	content := "user-agent = \"" + DefaultUserAgent + "\"\n" +
		"header = \"Accept-Language: " + DefaultAcceptLanguage + "\"\n"
	for _, name := range []string{".curlrc", "_curlrc"} {
		path := filepath.Join(dir, name)
		if b, err := os.ReadFile(path); err == nil && string(b) == content {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	SetIdentityHome(dir)
	return nil
}

// ── 原生 HTTP 浏览器头兜底 ──

// BrowserHeaders returns the coherent browser identity as request headers.
// Caller-provided headers always win; this only fills the gaps.
func BrowserHeaders(ua string) http.Header {
	h := make(http.Header, 7)
	h.Set("User-Agent", ua)
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	h.Set("Accept-Language", DefaultAcceptLanguage)
	h.Set("Sec-Ch-Ua", `"Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-Ch-Ua-Mobile", "?0")
	h.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	h.Set("Upgrade-Insecure-Requests", "1")
	return h
}

// browserHeaderTransport fills missing identity headers right before the
// request leaves the process. Existing caller headers win; this covers clients
// that were built without explicit identity headers (validators, payment).
type browserHeaderTransport struct {
	base http.RoundTripper
	ua   string
}

// IdentityChildEnvForProfile returns CURL_HOME + SQLMAP_AGENT for the rotated profile p,
// materializing a profile-specific .curlrc/_curlrc when p diverges from the default identity.
func IdentityChildEnvForProfile(p IdentityProfile) []string {
	if !IdentityInjectEnabled() {
		return nil
	}
	ua := strings.TrimSpace(p.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	lang := strings.TrimSpace(p.AcceptLanguage)
	if lang == "" {
		lang = DefaultAcceptLanguage
	}
	var out []string
	if home := IdentityHome(); home != "" {
		profHome := home
		if pid := strings.TrimSpace(p.ID); pid != "" {
			cacheKey := home + "|" + pid + "|" + ua + "|" + lang + "|" + p.SecChUa
			profileCurlCacheMu.RLock()
			cachedHome, ok := profileCurlHomeCache[cacheKey]
			profileCurlCacheMu.RUnlock()
			if ok {
				profHome = cachedHome
			} else {
				san := strings.Map(func(r rune) rune {
					if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
						return r
					}
					return '_'
				}, pid)
				cand := filepath.Join(home, "profiles", san)
				if os.MkdirAll(cand, 0o700) == nil {
					content := "user-agent = \"" + strings.ReplaceAll(ua, "\"", "") + "\"\n" +
						"header = \"Accept-Language: " + strings.ReplaceAll(lang, "\"", "") + "\"\n"
					if p.SecChUa != "" {
						content += "header = \"Sec-Ch-Ua: " + strings.ReplaceAll(p.SecChUa, "\"", "\\\"") + "\"\n"
					}
					wrote := true
					for _, name := range []string{".curlrc", "_curlrc"} {
						fp := filepath.Join(cand, name)
						if b, err := os.ReadFile(fp); err == nil && string(b) == content {
							continue
						}
						if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
							wrote = false
							break
						}
					}
					if wrote {
						profHome = cand
						profileCurlCacheMu.Lock()
						if len(profileCurlHomeCache) > 256 {
							clear(profileCurlHomeCache)
						}
						profileCurlHomeCache[cacheKey] = profHome
						profileCurlCacheMu.Unlock()
					}
				}
			}
		}
		out = append(out, "CURL_HOME="+profHome)
	}
	out = append(out, "SQLMAP_AGENT="+ua)
	return out
}

// WrapBrowserHeaders wraps base so every request carries the platform browser
// identity in missing headers. A nil base or empty UA is returned unchanged.
func WrapBrowserHeaders(base http.RoundTripper, ua string) http.RoundTripper {
	if base == nil || strings.TrimSpace(ua) == "" {
		return base
	}
	return &browserHeaderTransport{base: base, ua: ua}
}

// UnwrapTransport peels off opsec header-wrapping layers to access the underlying *http.Transport.
func UnwrapTransport(rt http.RoundTripper) *http.Transport {
	for rt != nil {
		switch t := rt.(type) {
		case *http.Transport:
			return t
		case *browserHeaderTransport:
			rt = t.base
		case *targetHeaderTransport:
			rt = t.base
		default:
			return nil
		}
	}
	return nil
}

// WrapBrowserHeadersForTarget wraps base using the currently active rotated profile
// for (taskID, host) dynamically on every RoundTrip.
func WrapBrowserHeadersForTarget(base http.RoundTripper, taskID int64, host string) http.RoundTripper {
	if base == nil {
		return nil
	}
	return &targetHeaderTransport{base: base, taskID: taskID, host: host}
}

type targetHeaderTransport struct {
	base   http.RoundTripper
	taskID int64
	host   string
}

func (t *targetHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	h := t.host
	if h == "" && r.URL != nil {
		h = r.URL.Hostname()
	}
	prof := ActiveProfileForTarget(t.taskID, h)
	for k, vs := range BrowserHeadersForProfile(prof) {
		if r.Header.Get(k) == "" {
			r.Header[k] = vs
		}
	}
	return t.base.RoundTrip(r)
}

func (t *browserHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	for k, vs := range BrowserHeaders(t.ua) {
		if r.Header.Get(k) == "" {
			r.Header[k] = vs
		}
	}
	return t.base.RoundTrip(r)
}

// ── 子进程凭据剥离（内部版 v0.10.12 netegress/env.go 移植）──

// ChildEnvInheritAll restores the pre-strip child-environment behavior.
// POJUN_CHILD_ENV_INHERIT_ALL=1; nothing else changes.
func ChildEnvInheritAll() bool {
	switch strings.ToLower(strings.TrimSpace(firstNonEmptyEnv("ARTEX_CHILD_ENV_INHERIT_ALL", "POJUN_CHILD_ENV_INHERIT_ALL"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// SensitiveEnvKey reports whether key carries a platform credential. The list
// is deliberately explicit plus a small suffix set: wide patterns such as bare
// "_KEY" would also match path-like variables (SSH_KEY) and break tools.
func SensitiveEnvKey(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	switch k {
	case "ARTEX_PG_DSN", "ARTEX_VAULT_KEY", "ARTEX_JWT_KEY", "ARTEX_MARKER_HMAC_KEY",
		"ARTEX_RUNNER_TOKEN", "ARTEX_ADMIN_PASSWORD", "ARTEX_SETUP_TOKEN",
		"POJUN_PG_DSN", "POJUN_VAULT_KEY", "POJUN_JWT_KEY",
		"PGPASSWORD", "DATABASE_URL",
		"GITHUB_TOKEN", "GH_TOKEN", "FOFA_KEY",
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
		"OPENAI_API_KEY", "TAVILY_API_KEY", "BRAVE_API_KEY":
		return true
	}
	for _, suffix := range []string{"_API_KEY", "_ACCESS_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_DSN"} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// ScrubEnv returns "KEY=" entries for every sensitive key in env. The caller
// appends them to an extra environment list (BashEnv、job_start、自定义工具):
// the extra list applies last, so an empty value shadows the inherited
// credential while leaving proxy/CA handling untouched. Values are never
// copied into the result — only the key name appears.
func ScrubEnv(env []string) []string {
	if len(env) == 0 || ChildEnvInheritAll() {
		return nil
	}
	seen := make(map[string]bool, 4)
	var out []string
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" || !SensitiveEnvKey(key) {
			continue
		}
		canonical := strings.ToUpper(key)
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		out = append(out, key+"=")
	}
	return out
}

// ScrubCredentials removes sensitive keys from an environment slice entirely
// (job_start / custom tool children that take a full env list).
func ScrubCredentials(env []string) []string {
	if len(env) == 0 || ChildEnvInheritAll() {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if ok && SensitiveEnvKey(key) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}
