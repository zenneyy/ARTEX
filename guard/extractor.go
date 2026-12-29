package guard

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	// regex for detecting URLs: http(s), ws(s), gopher, ldap(s), file, ftp, redis, dict (supports IPv6 brackets and ports)
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|wss?|gopher|ldaps?|file|ftp|redis|dict)://[a-zA-Z0-9_\-\.\:\@\[\]%]+(?:/[^\s"'<>]*)?`)
	// regex for hostnames, IPv4 (including 2/3-part, octal, hex, decimal DWORD), or bracketed/bare IPv6 addresses
	ipOrHostPattern = regexp.MustCompile(`(?i)\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?::\d+)?\b|\b(?:0x[0-9a-fA-F]+|0[0-7]+|\d{1,3})(?:\.(?:0x[0-9a-fA-F]+|0[0-7]+|\d{1,5})){1,3}(?::\d+)?\b|\b0x[0-9a-fA-F]{6,8}(?::\d+)?\b|\b\d{8,10}(?::\d+)?\b|\[[0-9a-fA-F:%]+\](?::\d+)?|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

var bindFlags = map[string]bool{
	"-l": true, "--listen": true, "--listen-addr": true,
	"-b": true, "--bind": true, "--bind-addr": true,
	"--lhost": true, "-addr": true, "--addr": true,
	"-http": true, "-https": true,
}

var targetValueFlags = map[string]bool{
	"-u": true, "--url": true,
	"-t": true, "--target": true,
	"-h": true, "--host": true,
	"-x": true, "--proxy": true, "--proxy-url": true,
}

func mayLookLikeHostToken(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	if tok[0] == '[' || (tok[0] >= '0' && tok[0] <= '9') {
		return true
	}
	return strings.IndexByte(tok, '.') >= 0 || strings.IndexByte(tok, ':') >= 0
}

func isLocalBindIP(dest TargetDestination) bool {
	if !dest.IsIP || dest.IP == nil {
		return false
	}
	return dest.IP.IsUnspecified() || dest.IP.IsLoopback()
}

func destDedupKey(dest TargetDestination) string {
	host := strings.ToLower(dest.Host)
	if dest.Port > 0 {
		return net.JoinHostPort(host, strconv.Itoa(dest.Port))
	}
	return host
}

// ExtractTargets analyzes tool inputs and command strings, isolating all network destinations.
func ExtractTargets(toolName string, rawInput []byte) []TargetDestination {
	if innerTool, innerInput, ok := unwrapDeferredToolCall(toolName, rawInput); ok {
		return ExtractTargets(innerTool, innerInput)
	}

	var results []TargetDestination
	seen := make(map[string]bool)

	addDest := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		dest, err := ParseTarget(raw)
		if err == nil && dest.Host != "" {
			key := destDedupKey(dest)
			if !seen[key] {
				seen[key] = true
				results = append(results, dest)
			}
		}
	}

	var extractAny func(val any, depth int)
	extractAny = func(val any, depth int) {
		if depth > 8 || val == nil {
			return
		}
		switch v := val.(type) {
		case string:
			addDest(v)
		case []any:
			for _, item := range v {
				extractAny(item, depth+1)
			}
		case map[string]any:
			for k, rawVal := range v {
				lowK := strings.ToLower(strings.TrimSpace(k))
				switch lowK {
				case "url", "target_url", "target", "host", "target_host", "targethostname",
					"endpoint", "domain", "address", "replay_url", "proxy_url", "proxy",
					"callback_url", "base_url", "server_url", "fetch_url", "uri", "href",
					"link", "ip", "cidr", "remote_host", "webhook_url", "origin",
					"target_url_or_ref", "old_url", "new_url", "unpatched_url", "patched_url", "source_url":
					extractAny(rawVal, depth+1)
				case "targets", "urls", "hosts", "endpoints", "request_a", "request_b", "spec", "headers":
					extractAny(rawVal, depth+1)
				case "additional_args", "extra_args", "args":
					if sv, ok := rawVal.(string); ok && sv != "" {
						for _, d := range ExtractFromCommandLine(sv) {
							addDest(d.Original)
						}
					} else if arr, ok := rawVal.([]any); ok {
						for _, item := range arr {
							if s, ok := item.(string); ok && s != "" {
								for _, d := range ExtractFromCommandLine(s) {
									addDest(d.Original)
								}
							}
						}
					}
				default:
					// Inspect nested objects/slices recursively so arbitrary MCP schemas cannot hide destinations.
					switch rawVal.(type) {
					case map[string]any, []any:
						extractAny(rawVal, depth+1)
					case string:
						if sv := rawVal.(string); strings.Contains(sv, "://") {
							for _, m := range urlPattern.FindAllString(sv, -1) {
								addDest(m)
							}
						}
					}
				}
			}
		}
	}

	// 1. Structured Tool Extraction (recursive across nested objects and MCP schemas)
	var inMap map[string]any
	if err := json.Unmarshal(rawInput, &inMap); err == nil {
		extractAny(inMap, 0)
	}

	// 2. Shell Command Extraction (Bash, shell_open, etc.)
	var cmdStr string
	var inCmd struct {
		Command string `json:"command"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(rawInput, &inCmd); err == nil {
		cmdStr = inCmd.Command
		if cmdStr == "" {
			cmdStr = inCmd.Text
		}
	}

	if cmdStr != "" {
		for _, dest := range ExtractFromCommandLine(cmdStr) {
			key := destDedupKey(dest)
			if !seen[key] {
				seen[key] = true
				results = append(results, dest)
			}
		}
	}

	return results
}

// ExtractFromCommandLine tokenizes and inspects CLI arguments for network targets.
func ExtractFromCommandLine(cmd string) []TargetDestination {
	var targets []TargetDestination
	seen := make(map[string]bool)
	localBindAddrs := make(map[string]bool)

	add := func(raw string) {
		dest, err := ParseTarget(raw)
		if err == nil && dest.Host != "" {
			if isFalsePositive(dest.Host) || localBindAddrs[destDedupKey(dest)] {
				return
			}
			key := destDedupKey(dest)
			if !seen[key] {
				seen[key] = true
				targets = append(targets, dest)
			}
		}
	}

	// 1. Tokenize command line arguments first so bind/listen addresses (e.g. --bind 0.0.0.0:8080)
	// are classified before generic URL/host extraction.
	tokens := tokenizeCommand(cmd)
	for i := 0; i < len(tokens); i++ {
		rawTok := strings.Trim(tokens[i], `"'`)
		if rawTok == "" {
			continue
		}
		// Handle --flag=value syntax (--url=..., --target=..., --host=..., --proxy=..., --bind=..., --listen=...)
		if strings.HasPrefix(rawTok, "-") {
			if eq := strings.IndexByte(rawTok, '='); eq > 0 {
				flagName := strings.ToLower(rawTok[:eq])
				val := strings.Trim(rawTok[eq+1:], `"'`)
				if bindFlags[flagName] {
					if dest, err := ParseTarget(val); err == nil && isLocalBindIP(dest) {
						localBindAddrs[destDedupKey(dest)] = true
					}
					continue
				}
				if targetValueFlags[flagName] && val != "" {
					add(val)
					continue
				}
			}
			continue
		}

		if i > 0 {
			prev := strings.ToLower(strings.Trim(tokens[i-1], `"'`))
			if prev == "-m" {
				// Skip Python/interpreter module dotted names (e.g. `python3 -m http.server`).
				if ip := NormalizeIP(rawTok); ip == nil {
					continue
				}
			}
			if bindFlags[prev] {
				if dest, err := ParseTarget(rawTok); err == nil && isLocalBindIP(dest) {
					localBindAddrs[destDedupKey(dest)] = true
					continue
				}
			}
			if targetValueFlags[prev] {
				add(rawTok)
				continue
			}
		}

		// ASCII fast-path: avoid regex overhead on plain CLI words/flags.
		if mayLookLikeHostToken(rawTok) && ipOrHostPattern.MatchString(rawTok) {
			add(rawTok)
		}
	}

	// 2. Match explicit URLs only when scheme delimiter is present.
	if strings.Contains(cmd, "://") {
		for _, match := range urlPattern.FindAllString(cmd, -1) {
			u, err := url.Parse(match)
			if err == nil && u.Hostname() != "" {
				add(match)
			}
		}
	}

	return targets
}

func tokenizeCommand(cmd string) []string {
	var tokens []string
	var current strings.Builder
	inQuote := false
	var quoteChar rune

	for _, r := range cmd {
		switch {
		case (r == '"' || r == '\'') && !inQuote:
			inQuote = true
			quoteChar = r
			current.WriteRune(r)
		case inQuote && r == quoteChar:
			inQuote = false
			current.WriteRune(r)
		case (r == ' ' || r == '\t' || r == '\n' || r == ';' || r == '|' || r == '&') && !inQuote:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens
}

func isFalsePositive(host string) bool {
	hostLower := strings.ToLower(host)
	// Common system commands, package extensions, or local files mistaken as hosts
	falsePositives := map[string]bool{
		"sh": true, "py": true, "go": true, "js": true, "json": true, "yaml": true, "yml": true,
		"txt": true, "md": true, "log": true, "conf": true, "cfg": true, "tar.gz": true,
		"tar": true, "gz": true, "zip": true, "bak": true, "tmp": true,
	}

	if falsePositives[hostLower] {
		return true
	}

	// File path indicators
	if strings.Contains(host, "/") || strings.Contains(host, "\\") {
		return true
	}

	return false
}
