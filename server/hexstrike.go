package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var hexstrikeCatalog = map[string][]string{
	"web_surface":       {"katana", "gau", "arjun", "feroxbuster", "ffuf", "httpx", "gobuster", "dirb", "dirsearch", "waybackurls", "paramspider", "x8", "hakrawler", "wafw00f", "whatweb"},
	"subdomain_osint":   {"subfinder", "amass", "assetfinder", "findomain", "fierce", "dnsenum", "dnsrecon", "theHarvester", "sherlock", "trufflehog", "gitleaks"},
	"active_web":        {"dalfox", "nikto", "wpscan", "nuclei", "sqlmap", "commix", "jaeles", "dotdotpwn", "xsser", "wfuzz", "zap-cli", "hashpump", "joomscan", "droopescan", "sstimap"},
	"network_fast_scan": {"nmap", "rustscan", "masscan", "autorecon", "nbtscan", "arp-scan"},
	"network_ad":        {"enum4linux-ng", "enum4linux", "ldapsearch", "smbmap", "rpcclient", "netexec", "nxc", "bloodhound-python", "kerbrute", "impacket-GetNPUsers", "impacket-GetUserSPNs", "responder", "evil-winrm"},
	"cred_audit":        {"john", "hashcat", "hydra", "medusa", "patator"},
	"cloud_iac":         {"trivy", "checkov", "prowler", "kubescape", "scout", "cloudmapper", "kube-hunter", "kube-bench", "docker-bench-security", "terrascan", "clair", "falco", "pacu"},
	"binary_forensics":  {"radare2", "r2", "binwalk", "checksec", "analyzeHeadless", "gdb", "ROPgadget", "ropper", "one_gadget", "pwninit", "xxd", "strings", "objdump", "readelf", "nm", "vol", "volatility", "foremost", "steghide", "zsteg", "outguess", "exiftool", "tshark"},
	"c2_msf":            {"msfconsole", "msfvenom"},
}

func probeLoopbackHexStrike(ctx context.Context, rawURL string) map[string]any {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return map[string]any{"probed": false, "reachable": false, "error": "invalid probe URL"}
	}
	host := strings.ToLower(strings.TrimRight(strings.TrimSpace(u.Hostname()), "."))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return map[string]any{"probed": false, "reachable": false, "error": "loopback_only_policy"}
	}
	pClean := strings.TrimSpace(u.Path)
	if pClean != "" && pClean != "/" && pClean != "/health" && pClean != "/api/health" {
		return map[string]any{"probed": false, "reachable": false, "error": "invalid_probe_path"}
	}
	if p := u.Port(); p != "" {
		if pn, perr := strconv.Atoi(p); perr != nil || pn <= 0 || pn == 5432 || pn == 8787 || pn == 8788 {
			return map[string]any{"probed": false, "reachable": false, "error": "blocked_control_port"}
		}
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: getSharedDirectProxyTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return map[string]any{"probed": true, "url": u.String(), "reachable": false, "error": err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return map[string]any{"probed": true, "url": u.String(), "reachable": false, "error": err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return map[string]any{
		"probed":      true,
		"url":         u.String(),
		"reachable":   resp.StatusCode >= 200 && resp.StatusCode < 500,
		"status_code": resp.StatusCode,
		"snippet":     string(body),
	}
}

func (s *Server) hexstrikeStatus(w http.ResponseWriter, r *http.Request) {
	groups := make(map[string]map[string]string, len(hexstrikeCatalog))
	available := make([]string, 0)
	missing := make([]string, 0)
	for grp, names := range hexstrikeCatalog {
		m := make(map[string]string, len(names))
		for _, name := range names {
			if p, err := exec.LookPath(name); err == nil && p != "" {
				m[name] = p
				available = append(available, name)
			} else {
				m[name] = ""
				missing = append(missing, name)
			}
		}
		groups[grp] = m
	}

	out := map[string]any{
		"status":    "ready",
		"groups":    groups,
		"available": available,
		"missing":   missing,
		"default_mcp": map[string]any{
			"url":       "http://127.0.0.1:8888",
			"transport": "stdio",
		},
	}

	if r.URL.Query().Get("probe") == "1" {
		probeURL := strings.TrimSpace(r.URL.Query().Get("url"))
		if probeURL == "" {
			probeURL = "http://127.0.0.1:8888/health"
		}
		out["server_probe"] = probeLoopbackHexStrike(r.Context(), probeURL)
	}

	writeJSON(w, http.StatusOK, out)
}
