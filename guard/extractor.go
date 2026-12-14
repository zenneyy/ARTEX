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
	// regex for detecting URLs: http(s)://... (supports IPv6 brackets and ports)
	urlPattern = regexp.MustCompile(`(?i)\bhttps?://[a-zA-Z0-9_\-\.\:\@\[\]%]+(?:/[^\s"'<>]*)?`)
	// regex for hostnames, IPv4 (including 2/3-part, octal, hex, decimal DWORD), or bracketed/bare IPv6 addresses
	ipOrHostPattern = regexp.MustCompile(`(?i)\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?::\d+)?\b|\b(?:0x[0-9a-fA-F]+|0[0-7]+|\d{1,3})(?:\.(?:0x[0-9a-fA-F]+|0[0-7]+|\d{1,5})){1,3}(?::\d+)?\b|\b0x[0-9a-fA-F]{6,8}(?::\d+)?\b|\b\d{8,10}(?::\d+)?\b|\[[0-9a-fA-F:%]+\](?::\d+)?|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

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

	add := func(raw string) {
		dest, err := ParseTarget(raw)
		if err == nil && dest.Host != "" {
			// Filter out common false positives from command options or file extensions
			if isFalsePositive(dest.Host) {
				return
			}
			key := destDedupKey(dest)
			if !seen[key] {
				seen[key] = true
				targets = append(targets, dest)
			}
		}
	}

	// 1. Match full URLs
	for _, match := range urlPattern.FindAllString(cmd, -1) {
		u, err := url.Parse(match)
		if err == nil && u.Hostname() != "" {
			add(match)
		}
	}

	// 2. Tokenize command line arguments
	tokens := tokenizeCommand(cmd)
	for i, token := range tokens {
		// Strip quotes
		token = strings.Trim(token, `"'`)

		// Skip flag names
		if strings.HasPrefix(token, "-") {
			continue
		}

		// Check if preceded by a known destination flag: -u, --url, -t, --target, -h, --host
		if i > 0 {
			prev := tokens[i-1]
			if prev == "-u" || prev == "--url" || prev == "-t" || prev == "--target" || prev == "-h" || prev == "--host" {
				add(token)
				continue
			}
		}

		// Check if token matches IP, domain, or DWORD hex pattern
		if ipOrHostPattern.MatchString(token) {
			add(token)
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
