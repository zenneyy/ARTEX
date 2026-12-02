package config

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var (
	secretMu     sync.RWMutex
	exactSecrets []string
)

var (
	reURLCreds   = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|https?|socks5h?)://[^:/\s"'` + "`" + `@]+:)([^@/\s"'` + "`" + `]+)(@)`)
	reBearerAuth = regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+|Bearer\s+)([A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+|[A-Za-z0-9\-_\.]{16,})`)
	reProxyBasic = regexp.MustCompile(`(?i)(Proxy-Authorization:\s*Basic\s+)([A-Za-z0-9+/=]+)`)
	reAPIKeys    = regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9\-_]{12,}|sk-[A-Za-z0-9\-_]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)
)

// RegisterSecret registers a sensitive runtime secret value (>= 8 chars) so
// RedactSecrets masks it before touching logs, stderr, or database audit records.
func RegisterSecret(secret string) {
	s := strings.TrimSpace(secret)
	if len(s) < 8 {
		return
	}
	secretMu.Lock()
	defer secretMu.Unlock()
	for _, existing := range exactSecrets {
		if existing == s {
			return
		}
	}
	exactSecrets = append(exactSecrets, s)
	// Replace longer secrets first so prefixes cannot leave tail leakage.
	sort.Slice(exactSecrets, func(i, j int) bool {
		return len(exactSecrets[i]) > len(exactSecrets[j])
	})
}

// RedactSecrets scrubs URL credentials, DSN passwords, Bearer JWTs, Basic proxy creds,
// API keys, and any registered runtime secret from arbitrary log/audit text.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	out := reURLCreds.ReplaceAllString(s, `${1}****${3}`)
	out = reProxyBasic.ReplaceAllString(out, `${1}****`)
	out = reBearerAuth.ReplaceAllString(out, `${1}****`)
	out = reAPIKeys.ReplaceAllString(out, `****`)

	secretMu.RLock()
	secrets := append([]string(nil), exactSecrets...)
	secretMu.RUnlock()

	for _, sec := range secrets {
		if strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "****")
		}
		if u := url.QueryEscape(sec); u != sec && strings.Contains(out, u) {
			out = strings.ReplaceAll(out, u, "****")
		}
	}
	return out
}
