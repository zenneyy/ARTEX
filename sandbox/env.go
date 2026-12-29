package sandbox

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/config"
)

// safeEnvPrefixes defines the strict allowlist of baseline environment variables
// permitted to propagate into child tool, fuzzer, build, and script processes.
var safeEnvPrefixes = []string{
	"PATH=",
	"SYSTEMROOT=",
	"SYSTEMDRIVE=",
	"TEMP=",
	"TMP=",
	"TMPDIR=",
	"WINDIR=",
	"COMSPEC=",
	"PATHEXT=",
	"USERPROFILE=",
	"LANG=",
	"LC_",
	"TERM=",
	"TZ=",
	"HOME=",
	"USER=",
	"LOGNAME=",
	"SHELL=",
	"PYTHONUNBUFFERED=",
	"PYTHONDONTWRITEBYTECODE=",
	"PLAYWRIGHT_BROWSERS_PATH=",
	"JAZZER_HOME=",
	"JAZZER_JAR=",
	"JAVA_HOME=",
	"BURP_HOST=",
	"BURP_PROXY_URL=",
	"BURP_REST_URL=",
	"BURP_MCP_URL=",
	"ARTEX_ANDROID_",
	"ADB_SERVER_SOCKET=",
	"ANDROID_SERIAL=",
	"ARTEX_PATT_DIR=",
	"HTTP_PROXY=",
	"HTTPS_PROXY=",
	"ALL_PROXY=",
	"NO_PROXY=",
	"SSL_CERT_FILE=",
	"REQUESTS_CA_CERTS=",
	"REQUESTS_CA_BUNDLE=",
	"NODE_EXTRA_CA_CERTS=",
	"GOPROXY=",
	"GOPATH=",
	"GOCACHE=",
	"CARGO_HOME=",
	"RUSTUP_HOME=",
	"ASAN_OPTIONS=",
	"UBSAN_OPTIONS=",
	"LSAN_OPTIONS=",
	"MSAN_OPTIONS=",
	"TSAN_OPTIONS=",
}

// sensitiveKeyTokens ensure secrets are never leaked even if accidentally supplied via extraEnv.
var sensitiveKeyTokens = []string{
	"PG_DSN",
	"_DSN",
	"DATABASE_URL",
	"DB_URL",
	"POSTGRES_URL",
	"PG_URL",
	"REDIS_URL",
	"POSTGRES_PASSWORD",
	"DB_PASSWORD",
	"API_KEY",
	"SECRET_KEY",
	"ACCESS_KEY",
	"SESSION_TOKEN",
	"PRIVATE_KEY",
	"JWT_KEY",
	"JWT_SECRET",
	"VAULT_KEY",
	"HMAC_KEY",
	"RUNNER_TOKEN",
	"SETUP_TOKEN",
	"ADMIN_PASSWORD",
	"AWS_SECRET",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"GITLAB_TOKEN",
	"PROXY_PASSWORD",
	"REDIS_PASSWORD",
	"SMTP_PASSWORD",
	"HF_TOKEN",
	"NPM_TOKEN",
	"GOOGLE_APPLICATION_CREDENTIALS",
}

var sensitiveExactOrTokenKeys = map[string]struct{}{
	"ARTEX_CONFIG":          {},
	"ARTEX_SECRET_DIR":      {},
	"ARTEX_PG_DSN":          {},
	"POJUN_PG_DSN":          {},
	"ARTEX_VAULT_KEY":       {},
	"POJUN_VAULT_KEY":       {},
	"ARTEX_MARKER_HMAC_KEY": {},
	"ARTEX_JWT_KEY":         {},
	"POJUN_JWT_KEY":         {},
	"COOKIE":                {},
	"COOKIES":               {},
	"BEARER":                {},
	"BEARER_TOKEN":          {},
	"HTTP_COOKIE":           {},
	"SESSION_COOKIE":        {},
	"AUTH_COOKIE":           {},
	"CSRF_COOKIE":           {},
	"AUTH_BEARER":           {},
}

func asciiUpperKey(s string, buf []byte) string {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return ""
	}
	if len(s) <= len(buf) {
		needUpper := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'a' && c <= 'z' {
				needUpper = true
				buf[i] = c - ('a' - 'A')
			} else {
				buf[i] = c
			}
		}
		if !needUpper {
			return s
		}
		return string(buf[:len(s)])
	}
	return strings.ToUpper(s)
}

// IsSensitiveEnvKey reports whether envVarName (without "=val") looks like an
// operator/infrastructure secret that must stay out of agent/tool child processes.
func IsSensitiveEnvKey(envVarName string) bool {
	var stackBuf [128]byte
	s := strings.TrimSpace(envVarName)
	if s == "" {
		return false
	}
	var upperBytes []byte
	if len(s) <= len(stackBuf) {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'a' && c <= 'z' {
				stackBuf[i] = c - ('a' - 'A')
			} else {
				stackBuf[i] = c
			}
		}
		upperBytes = stackBuf[:len(s)]
	} else {
		upperBytes = []byte(strings.ToUpper(s))
	}

	if _, exact := sensitiveExactOrTokenKeys[string(upperBytes)]; exact {
		return true
	}
	upper := string(upperBytes)
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	// Refine COOKIE / BEARER matching: strip actual cookie/bearer secret headers/tokens
	// (suffix _COOKIE, _BEARER, _BEARER_TOKEN, or prefix COOKIE_VALUE / BEARER_) without
	// breaking benign path/tool settings like COOKIE_JAR, COOKIE_FILE, COOKIECUTTER_*.
	if strings.HasSuffix(upper, "_COOKIE") || strings.HasSuffix(upper, "_COOKIES") ||
		strings.HasSuffix(upper, "_BEARER") || strings.HasSuffix(upper, "_BEARER_TOKEN") ||
		strings.HasPrefix(upper, "BEARER_") {
		return true
	}
	return false
}

// SafeGitEnv returns Git environment overrides that neutralize ArtexPot-style
// malicious repository traps (.git/hooks execution, core.fsmonitor RCE,
// submodule auto-cloning, local file:// protocol abuse, and symlink swaps).
func SafeGitEnv() []string {
	return []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_CONFIG_COUNT=6",
		"GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0=" + os.DevNull,
		"GIT_CONFIG_KEY_1=core.fsmonitor",
		"GIT_CONFIG_VALUE_1=false",
		"GIT_CONFIG_KEY_2=protocol.file.allow",
		"GIT_CONFIG_VALUE_2=never",
		"GIT_CONFIG_KEY_3=submodule.recurse",
		"GIT_CONFIG_VALUE_3=false",
		"GIT_CONFIG_KEY_4=core.symlinks",
		"GIT_CONFIG_VALUE_4=false",
		"GIT_CONFIG_KEY_5=protocol.ext.allow",
		"GIT_CONFIG_VALUE_5=never",
	}
}

type scrubbedBaseEnv struct {
	snap     *config.RuntimeSnapshot
	entries  []string
	keyIndex map[string]int
}

var baseEnvCache atomic.Pointer[scrubbedBaseEnv]

// InvalidateEnvCache clears the cached pre-scrubbed os.Environ() snapshot so the
// next ScrubEnvironment call rebuilds from current process environment and config.
func InvalidateEnvCache() {
	baseEnvCache.Store(nil)
}

func buildBaseEnvSnapshot(snap *config.RuntimeSnapshot) *scrubbedBaseEnv {
	kv := make(map[string]string, 48)
	origKey := make(map[string]string, 48)
	order := make([]string, 0, 48)
	set := func(entry string) {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			return
		}
		key := entry[:idx]
		if IsSensitiveEnvKey(key) {
			return
		}
		normKey := strings.ToUpper(key)
		if _, exists := kv[normKey]; !exists {
			order = append(order, normKey)
		}
		origKey[normKey] = key
		kv[normKey] = entry[idx+1:]
	}

	for _, env := range os.Environ() {
		eq := strings.IndexByte(env, '=')
		if eq <= 0 {
			continue
		}
		var buf [128]byte
		upKeyEq := asciiUpperKey(env[:eq], buf[:]) + "="
		for _, safe := range safeEnvPrefixes {
			if strings.HasPrefix(upKeyEq, safe) {
				set(env)
				break
			}
		}
	}

	for _, g := range SafeGitEnv() {
		set(g)
	}

	entries := make([]string, 0, len(order))
	keyIndex := make(map[string]int, len(order))
	for _, nk := range order {
		keyIndex[nk] = len(entries)
		entries = append(entries, origKey[nk]+"="+kv[nk])
	}
	return &scrubbedBaseEnv{
		snap:     snap,
		entries:  entries,
		keyIndex: keyIndex,
	}
}

func loadBaseEnvSnapshot() *scrubbedBaseEnv {
	snap := config.Snapshot()
	if cur := baseEnvCache.Load(); cur != nil && cur.snap == snap {
		return cur
	}
	fresh := buildBaseEnvSnapshot(snap)
	baseEnvCache.Store(fresh)
	return fresh
}

// ScrubEnvironment builds an isolated environment block filtered through safeEnvPrefixes,
// stripping infrastructure secrets even if passed inside extraEnv, and applying Git hardening.
// Later entries in extraEnv override earlier baseline entries with the same key.
func ScrubEnvironment(extraEnv []string) []string {
	base := loadBaseEnvSnapshot()
	if len(extraEnv) == 0 {
		out := make([]string, len(base.entries))
		copy(out, base.entries)
		return out
	}

	baseLen := len(base.entries)
	out := make([]string, baseLen, baseLen+len(extraEnv))
	copy(out, base.entries)

	var stackUpper [128]byte
	for _, entry := range extraEnv {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		key := entry[:idx]
		if IsSensitiveEnvKey(key) {
			continue
		}
		// Compute uppercase key on stack for lookup without heap alloc when <= 128 bytes.
		var normBytes []byte
		if len(key) <= len(stackUpper) {
			for i := 0; i < len(key); i++ {
				c := key[i]
				if c >= 'a' && c <= 'z' {
					stackUpper[i] = c - ('a' - 'A')
				} else {
					stackUpper[i] = c
				}
			}
			normBytes = stackUpper[:len(key)]
		} else {
			normBytes = []byte(strings.ToUpper(key))
		}

		if baseIdx, ok := base.keyIndex[string(normBytes)]; ok {
			out[baseIdx] = entry
			continue
		}
		// Check if an earlier extraEnv entry in out[baseLen:] already set this key.
		replaced := false
		for j := baseLen; j < len(out); j++ {
			eq := strings.IndexByte(out[j], '=')
			if eq == len(key) && strings.EqualFold(out[j][:eq], key) {
				out[j] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, entry)
		}
	}
	return out
}

// CommandContext creates an exec.Cmd with a strictly scrubbed environment so child
// processes never inherit ARTEX_PG_DSN, LLM keys, or operator credentials.
func CommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = ScrubEnvironment(nil)
	return cmd
}
