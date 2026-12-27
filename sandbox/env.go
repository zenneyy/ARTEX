package sandbox

import (
	"context"
	"os"
	"os/exec"
	"strings"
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
}

// sensitiveExactKeys and sensitiveKeyTokens ensure secrets are never leaked even if
// accidentally supplied via extra env slices.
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
	"COOKIE",
	"BEARER",
}

// IsSensitiveEnvKey reports whether envVarName (without "=val") looks like an
// operator/infrastructure secret that must stay out of agent/tool child processes.
func IsSensitiveEnvKey(envVarName string) bool {
	upper := strings.ToUpper(strings.TrimSpace(envVarName))
	if upper == "" {
		return false
	}
	if upper == "ARTEX_CONFIG" || upper == "ARTEX_SECRET_DIR" || upper == "ARTEX_PG_DSN" ||
		upper == "POJUN_PG_DSN" || upper == "ARTEX_VAULT_KEY" || upper == "POJUN_VAULT_KEY" ||
		upper == "ARTEX_MARKER_HMAC_KEY" || upper == "ARTEX_JWT_KEY" || upper == "POJUN_JWT_KEY" {
		return true
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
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

// ScrubEnvironment builds an isolated environment block filtered through safeEnvPrefixes,
// stripping infrastructure secrets even if passed inside extraEnv, and applying Git hardening.
// Later entries in extraEnv override earlier baseline entries with the same key.
func ScrubEnvironment(extraEnv []string) []string {
	kv := make(map[string]string)
	origKey := make(map[string]string)
	order := make([]string, 0, 32)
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
			origKey[normKey] = key
		} else {
			origKey[normKey] = key
		}
		kv[normKey] = entry[idx+1:]
	}

	for _, env := range os.Environ() {
		upper := strings.ToUpper(env)
		for _, safe := range safeEnvPrefixes {
			if strings.HasPrefix(upper, safe) {
				set(env)
				break
			}
		}
	}

	// Inject Git repository safety overrides before caller overrides (so only trusted
	// explicit non-secret test overrides could touch individual vars).
	for _, g := range SafeGitEnv() {
		set(g)
	}

	for _, env := range extraEnv {
		set(env)
	}

	out := make([]string, 0, len(order))
	for _, nk := range order {
		out = append(out, origKey[nk]+"="+kv[nk])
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
