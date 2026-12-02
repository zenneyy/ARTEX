package guard

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	// regex for detecting URLs: http(s)://...
	urlPattern = regexp.MustCompile(`(?i)\bhttps?://[a-zA-Z0-9_\-\.\:\@\[\]]+(?:/[^\s"'<>]*)?`)
	// regex for hostnames or IPv4 addresses with optional ports
	ipOrHostPattern = regexp.MustCompile(`(?i)\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?::\d+)?\b|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|\b0x[0-9a-fA-F]+(?::\d+)?\b`)
)

// ExtractTargets analyzes tool inputs and command strings, isolating all network destinations.
func ExtractTargets(toolName string, rawInput []byte) []TargetDestination {
	var results []TargetDestination
	seen := make(map[string]bool)

	addDest := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		dest, err := ParseTarget(raw)
		if err == nil && dest.Host != "" {
			key := dest.Host
			if dest.Port > 0 {
				key = net.JoinHostPort(dest.Host, string(rune(dest.Port)))
			}
			if !seen[key] {
				seen[key] = true
				results = append(results, dest)
			}
		}
	}

	// 1. Structured Tool Extraction
	var inMap map[string]any
	if err := json.Unmarshal(rawInput, &inMap); err == nil {
		// Common keys in network/HTTP tools
		for _, key := range []string{"url", "target_url", "target", "host", "endpoint", "domain", "address"} {
			if v, ok := inMap[key].(string); ok && v != "" {
				addDest(v)
			}
		}

		// List of targets / endpoints
		for _, key := range []string{"targets", "urls", "hosts", "endpoints"} {
			if arr, ok := inMap[key].([]any); ok {
				for _, item := range arr {
					if str, ok := item.(string); ok && str != "" {
						addDest(str)
					}
				}
			}
		}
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
			key := dest.Host
			if dest.Port > 0 {
				key = net.JoinHostPort(dest.Host, string(rune(dest.Port)))
			}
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
			key := dest.Host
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
