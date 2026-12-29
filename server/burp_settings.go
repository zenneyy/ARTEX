package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

const (
	settingBurpEnabled     = "burp_enabled"
	settingBurpHost        = "burp_host"
	settingBurpRestURL     = "burp_rest_url"
	settingBurpProxyURL    = "burp_proxy_url"
	settingBurpMCPURL      = "burp_mcp_url"
	settingBurpAPIKey      = "burp_api_key"
	settingBurpAutoChain   = "burp_auto_chain"
	settingBurpChainCA     = "computer_burp_chain_ca"
	settingBurpChainProxy  = "computer_burp_chain_proxy"
	settingBurpInsecureTLS = "burp_insecure_tls"
	burpUpstreamCAFilename = "computer-burp-upstream-ca.pem"
)

func (s *Server) initBurpSettings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	agent.SetBurpConfigResolver(func() agent.BurpRuntimeConfig {
		return s.loadBurpRuntimeConfig()
	})
	agent.SetBurpScopeMetaHook(func(ctx context.Context, taskID int64) agent.BurpScopeMeta {
		var meta agent.BurpScopeMeta
		if s != nil && s.m != nil && s.m.pg != nil && taskID > 0 {
			if prof, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(taskID, 10)); err == nil && found && prof != nil {
				meta.ProgramHandle = strings.TrimSpace(prof.Handle)
			}
		}
		return meta
	})
	agent.SetBurpTaskContextHook(func(ctx context.Context, t *agent.ToolSet) {
		if s == nil || s.m == nil || t == nil {
			return
		}
		if s.m.assets != nil {
			t.SetAssetStore(s.m.assets, s.m.assets.Companies())
		}
		if t.TaskID() > 0 {
			if tk, ok := s.m.Task(strconv.FormatInt(t.TaskID(), 10)); ok && tk != nil && tk.Store != nil {
				t.SetExplorationStore(tk.Store)
			}
		}
		if s.m.pg != nil && t.TaskID() > 0 {
			if prof, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(t.TaskID(), 10)); err == nil && found && prof != nil {
				t.SetProgramProfile(prof)
			}
		}
	})
	// Re-apply configured Burp upstream MITM proxy chain now that BurpConfigResolver is live
	// (prevents boot-order fallback to hardcoded :8080 when burp_auto_chain=true with custom host/proxy_url).
	if s.m.traffic != nil && s.m.pg.GetBool(settingBurpAutoChain, false) {
		if pURL := agent.DefaultBurpProxyURL(); pURL != "" {
			if err := s.m.traffic.SetUpstreamProxy(pURL); err == nil {
				_ = s.m.pg.SetSetting(settingBurpChainProxy, pURL)
			}
		}
	}
}

func (s *Server) loadBurpRuntimeConfig() agent.BurpRuntimeConfig {
	var cfg agent.BurpRuntimeConfig
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	pg := s.m.pg
	cfg.Enabled = pg.GetBool(settingBurpEnabled, false)
	cfg.AutoChain = pg.GetBool(settingBurpAutoChain, false)
	cfg.InsecureTLS = pg.GetBool(settingBurpInsecureTLS, false)
	if v, ok, _ := pg.GetSetting(settingBurpHost); ok {
		cfg.Host = strings.TrimSpace(v)
	}
	if v, ok, _ := pg.GetSetting(settingBurpRestURL); ok {
		cfg.RestURL = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	if v, ok, _ := pg.GetSetting(settingBurpProxyURL); ok {
		cfg.ProxyURL = strings.TrimSpace(v)
	}
	if v, ok, _ := pg.GetSetting(settingBurpMCPURL); ok {
		cfg.MCPURL = strings.TrimSpace(v)
	}
	if v, ok, _ := pg.GetSetting(settingBurpChainCA); ok {
		cfg.CACert = strings.TrimSpace(v)
	}
	if rawKey, ok, _ := pg.GetSettingRaw(settingBurpAPIKey); ok && strings.TrimSpace(rawKey) != "" {
		plain, migrated, err := db.OpenSecret(rawKey)
		if err == nil {
			cfg.APIKey = plain
			if plain != "" {
				config.RegisterSecret(plain)
			}
			if migrated {
				if sealed, sErr := db.SealSecret(plain); sErr == nil {
					_ = pg.SetSetting(settingBurpAPIKey, sealed)
				}
			}
		}
	}
	return cfg
}

func validateBurpServiceURL(ctx context.Context, rawURL string, controlPorts ...int) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (expected http/https)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("URL %q missing hostname", rawURL)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return fmt.Errorf("URL %q targets blocked link-local metadata IP", rawURL)
	}
	if strings.EqualFold(host, "metadata.google.internal") {
		return fmt.Errorf("URL %q targets blocked metadata host", rawURL)
	}
	if len(controlPorts) == 0 {
		controlPorts = []int{8787, 5432}
	}
	return sandbox.ValidateExternalURLWithOptions(ctx, rawURL, sandbox.SSRFOptions{
		AllowAboutBlank:              false,
		BlockPrivate:                 false,
		RespectInternalTargetsConfig: true,
		BlockedPorts:                 controlPorts,
	})
}

// applyUpstreamBurpCA accepts either a PEM certificate string or an existing readable PEM path,
// persists any PEM into PostgreSQL + dataDir, and configures MITM upstream TLS verification.
func applyUpstreamBurpCA(pg *db.DB, tr *traffic.Traffic, dataDir, rawOrPath string) (string, error) {
	val := strings.TrimSpace(rawOrPath)
	if val == "" {
		if tr != nil {
			if err := tr.SetUpstreamCACert(""); err != nil {
				return "", err
			}
		}
		if pg != nil {
			_ = pg.SetSetting(settingBurpChainCA, "")
		}
		return "", nil
	}
	caPath := val
	pemToPersist := ""
	if strings.Contains(val, "-----BEGIN ") {
		rest := []byte(val)
		parsed := 0
		for len(rest) > 0 {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
					return "", fmt.Errorf("invalid upstream Burp CA certificate: %w", err)
				}
				parsed++
			}
		}
		if parsed == 0 {
			return "", fmt.Errorf("upstream CA PEM contains no valid X.509 CERTIFICATE blocks")
		}
		if strings.TrimSpace(dataDir) == "" {
			dataDir = os.TempDir()
		}
		_ = os.MkdirAll(dataDir, 0o700)
		caPath = filepath.Join(dataDir, burpUpstreamCAFilename)
		if err := os.WriteFile(caPath, []byte(val+"\n"), 0o600); err != nil {
			return "", fmt.Errorf("persist upstream Burp CA PEM: %w", err)
		}
		pemToPersist = val
	} else {
		if strings.TrimSpace(dataDir) == "" {
			return "", fmt.Errorf("upstream Burp CA must be an inline PEM X.509 certificate")
		}
		confinedPath, rErr := sandbox.ResolveConfinedPath(dataDir, val, true)
		if rErr != nil {
			return "", fmt.Errorf("upstream Burp CA must be an inline PEM X.509 certificate or confined inside data directory: %w", rErr)
		}
		rawBytes, err := os.ReadFile(confinedPath)
		if err != nil {
			return "", fmt.Errorf("read confined upstream Burp CA cert %q: %w", confinedPath, err)
		}
		rest := rawBytes
		parsed := 0
		for len(rest) > 0 {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				if _, cerr := x509.ParseCertificate(blk.Bytes); cerr != nil {
					return "", fmt.Errorf("invalid upstream Burp CA certificate: %w", cerr)
				}
				parsed++
			}
		}
		if parsed == 0 {
			return "", fmt.Errorf("upstream CA file contains no valid X.509 CERTIFICATE blocks")
		}
		caPath = confinedPath
		pemToPersist = strings.TrimSpace(string(rawBytes))
	}
	if tr != nil {
		if err := tr.SetUpstreamCACert(caPath); err != nil {
			return "", err
		}
	}
	if pg != nil && pemToPersist != "" {
		_ = pg.SetSetting(settingBurpChainCA, pemToPersist)
	}
	return caPath, nil
}

func (s *Server) burpSettingsDTO() map[string]any {
	rawDB := s.loadBurpRuntimeConfig()
	eff := agent.ResolveBurpConfig()
	if eff.ProxyURL == "" {
		eff.ProxyURL = agent.DefaultBurpProxyURL()
	}
	if eff.RestURL == "" {
		eff.RestURL = "http://127.0.0.1:1337"
	}
	if eff.MCPURL == "" {
		eff.MCPURL = "http://127.0.0.1:9876/sse"
	}
	return map[string]any{
		"enabled":             rawDB.Enabled,
		"host":                rawDB.Host,
		"rest_url":            rawDB.RestURL,
		"proxy_url":           rawDB.ProxyURL,
		"mcp_url":             rawDB.MCPURL,
		"api_key":             db.MaskSecretValue(rawDB.APIKey),
		"has_api_key":         strings.TrimSpace(eff.APIKey) != "",
		"auto_chain":          rawDB.AutoChain,
		"ca_cert_set":         strings.TrimSpace(rawDB.CACert) != "",
		"insecure_tls":        rawDB.InsecureTLS,
		"effective_rest_url":  eff.RestURL,
		"effective_proxy_url": eff.ProxyURL,
		"effective_mcp_url":   eff.MCPURL,
		"proxy_chained":       s != nil && s.m != nil && s.m.traffic != nil && s.m.traffic.UpstreamProxy() != "",
	}
}

func (s *Server) getBurpSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.burpSettingsDTO())
}

func (s *Server) putBurpSettings(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "storage not ready")
		return
	}
	var in struct {
		Enabled     *bool   `json:"enabled"`
		Host        *string `json:"host"`
		RestURL     *string `json:"rest_url"`
		ProxyURL    *string `json:"proxy_url"`
		MCPURL      *string `json:"mcp_url"`
		APIKey      *string `json:"api_key"`
		AutoChain   *bool   `json:"auto_chain"`
		CACert      *string `json:"ca_cert"`
		InsecureTLS *bool   `json:"insecure_tls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	ctrlPorts := s.activeControlPorts()

	if in.RestURL != nil {
		if err := validateBurpServiceURL(ctx, *in.RestURL, ctrlPorts...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", "rejected Burp REST URL: "+err.Error())
			writeErr(w, 400, err.Error())
			return
		}
	}
	if in.MCPURL != nil {
		if err := validateBurpServiceURL(ctx, *in.MCPURL, ctrlPorts...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", "rejected Burp MCP URL: "+err.Error())
			writeErr(w, 400, err.Error())
			return
		}
	}
	if in.ProxyURL != nil && strings.TrimSpace(*in.ProxyURL) != "" {
		if _, err := traffic.ValidateProxyURL(strings.TrimSpace(*in.ProxyURL)); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", "rejected Burp Proxy URL: "+err.Error())
			writeErr(w, 400, err.Error())
			return
		}
	}

	pg := s.m.pg
	if in.Enabled != nil {
		_ = pg.SetBool(settingBurpEnabled, *in.Enabled)
	}
	if in.Host != nil {
		_ = pg.SetSetting(settingBurpHost, strings.TrimSpace(*in.Host))
	}
	if in.RestURL != nil {
		_ = pg.SetSetting(settingBurpRestURL, strings.TrimRight(strings.TrimSpace(*in.RestURL), "/"))
	}
	if in.ProxyURL != nil {
		_ = pg.SetSetting(settingBurpProxyURL, strings.TrimSpace(*in.ProxyURL))
	}
	if in.MCPURL != nil {
		_ = pg.SetSetting(settingBurpMCPURL, strings.TrimSpace(*in.MCPURL))
	}
	if in.InsecureTLS != nil {
		_ = pg.SetBool(settingBurpInsecureTLS, *in.InsecureTLS)
	}
	if in.APIKey != nil {
		val := strings.TrimSpace(*in.APIKey)
		if val == "" {
			_ = pg.SetSetting(settingBurpAPIKey, "")
		} else if !strings.HasPrefix(val, "****") {
			config.RegisterSecret(val)
			sealed, err := db.SealSecret(val)
			if err != nil {
				writeErr(w, 500, "failed to seal Burp API key: "+err.Error())
				return
			}
			_ = pg.SetSetting(settingBurpAPIKey, sealed)
		}
	}
	if in.CACert != nil {
		if _, err := applyUpstreamBurpCA(pg, s.m.traffic, s.m.dir, *in.CACert); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", "rejected Burp CA cert: "+err.Error())
			writeErr(w, 400, err.Error())
			return
		}
	}
	autoChainActive := pg.GetBool(settingBurpAutoChain, false)
	if in.AutoChain != nil {
		autoChainActive = *in.AutoChain
		_ = pg.SetBool(settingBurpAutoChain, autoChainActive)
	}
	burpEnabled := pg.GetBool(settingBurpEnabled, false)
	if s.m.traffic != nil && (in.Enabled != nil || in.AutoChain != nil || (autoChainActive && (in.ProxyURL != nil || in.Host != nil))) {
		if burpEnabled && autoChainActive {
			pURL := agent.DefaultBurpProxyURL()
			if err := s.m.traffic.SetUpstreamProxy(pURL); err != nil {
				writeErr(w, 400, "failed to chain MITM upstream to Burp proxy: "+err.Error())
				return
			}
			_ = pg.SetSetting(settingBurpChainProxy, pURL)
		} else {
			_ = pg.SetSetting(settingBurpChainProxy, "")
			_ = s.m.traffic.SetUpstreamProxy(s.m.globalProxy)
		}
	}
	agent.ResetBurpCircuit()
	writeJSON(w, 200, s.burpSettingsDTO())
}

func (s *Server) testBurpSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host        string `json:"host"`
		RestURL     string `json:"rest_url"`
		ProxyURL    string `json:"proxy_url"`
		MCPURL      string `json:"mcp_url"`
		APIKey      string `json:"api_key"`
		InsecureTLS bool   `json:"insecure_tls"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)

	eff := agent.ResolveBurpConfig()
	if h := strings.TrimSpace(in.Host); h != "" {
		eff.Host = h
	}
	if v := strings.TrimRight(strings.TrimSpace(in.RestURL), "/"); v != "" {
		eff.RestURL = v
	}
	if v := strings.TrimSpace(in.ProxyURL); v != "" {
		eff.ProxyURL = v
	}
	if v := strings.TrimSpace(in.MCPURL); v != "" {
		eff.MCPURL = v
	}
	if v := strings.TrimSpace(in.APIKey); v != "" && !strings.HasPrefix(v, "****") {
		eff.APIKey = v
	}
	if in.InsecureTLS {
		eff.InsecureTLS = true
	}
	host := eff.Host
	if host == "" {
		host = "127.0.0.1"
	}
	if eff.RestURL == "" {
		eff.RestURL = "http://" + net.JoinHostPort(strings.Trim(host, "[]"), "1337")
	}
	if eff.MCPURL == "" {
		eff.MCPURL = "http://" + net.JoinHostPort(strings.Trim(host, "[]"), "9876") + "/sse"
	}
	if eff.ProxyURL == "" {
		eff.ProxyURL = "http://" + net.JoinHostPort(strings.Trim(host, "[]"), "8080")
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	ctrlPorts := s.activeControlPorts()

	type channelResult struct {
		OK        bool     `json:"ok"`
		URL       string   `json:"url"`
		Status    int      `json:"status,omitempty"`
		LatencyMS int64    `json:"latency_ms"`
		Detail    string   `json:"detail,omitempty"`
		Tools     []string `json:"tools,omitempty"`
	}
	channels := map[string]channelResult{}

	// Channel 1: Stock Burp Suite Pro REST API (:1337)
	restRes := channelResult{URL: eff.RestURL}
	if err := validateBurpServiceURL(ctx, eff.RestURL, ctrlPorts...); err != nil {
		restRes.Detail = err.Error()
	} else {
		start := time.Now()
		probeURL := eff.RestURL + "/v0.1/"
		if eff.APIKey != "" {
			probeURL = eff.RestURL + "/" + url.PathEscape(eff.APIKey) + "/v0.1/"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err == nil {
			if eff.APIKey != "" {
				req.Header.Set("X-API-Key", eff.APIKey)
			}
			tr := &http.Transport{
				DialContext: sandbox.SSRFProtectedDialContext(false, ctrlPorts...),
			}
			defer tr.CloseIdleConnections()
			hc := &http.Client{
				Timeout:   4 * time.Second,
				Transport: tr,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 5 {
						return fmt.Errorf("too many redirects")
					}
					return validateBurpServiceURL(req.Context(), req.URL.String(), ctrlPorts...)
				},
			}
			resp, rErr := hc.Do(req)
			restRes.LatencyMS = time.Since(start).Milliseconds()
			if rErr != nil {
				restRes.Detail = config.RedactSecrets(rErr.Error())
			} else {
				_ = resp.Body.Close()
				restRes.Status = resp.StatusCode
				restRes.OK = resp.StatusCode >= 200 && resp.StatusCode < 500
				restRes.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
		} else {
			restRes.Detail = err.Error()
		}
	}
	channels["rest_api"] = restRes

	// Channel 2: Official PortSwigger Burp MCP (:9876/sse or /mcp)
	mcpRes := channelResult{URL: eff.MCPURL}
	if err := validateBurpServiceURL(ctx, eff.MCPURL, ctrlPorts...); err != nil {
		mcpRes.Detail = err.Error()
	} else {
		start := time.Now()
		hdrs := map[string]string{}
		if eff.APIKey != "" {
			hdrs["Authorization"] = "Bearer " + eff.APIKey
			hdrs["X-API-Key"] = eff.APIKey
		}
		opts := mcphttp.ClientOptions{AllowPrivateNetwork: true, BlockedPorts: ctrlPorts}
		tryConnect := func(target string) ([]string, error) {
			if strings.HasSuffix(strings.ToLower(target), "/sse") {
				c, e := mcphttp.NewSSEWithOptions(ctx, "burp-probe", target, hdrs, eff.InsecureTLS, opts)
				if e != nil {
					return nil, e
				}
				defer c.Close()
				ts, e := c.Tools(ctx)
				if e != nil {
					return nil, e
				}
				names := make([]string, 0, len(ts))
				for _, t := range ts {
					names = append(names, t.Name())
				}
				return names, nil
			}
			c, e := mcphttp.NewWithOptions(ctx, "burp-probe", target, hdrs, eff.InsecureTLS, opts)
			if e != nil {
				return nil, e
			}
			defer c.Close()
			ts, e := c.Tools(ctx)
			if e != nil {
				return nil, e
			}
			names := make([]string, 0, len(ts))
			for _, t := range ts {
				names = append(names, t.Name())
			}
			return names, nil
		}
		tools, err := tryConnect(eff.MCPURL)
		if err != nil && strings.HasSuffix(strings.ToLower(eff.MCPURL), "/sse") {
			alt := strings.TrimSuffix(eff.MCPURL, "/sse") + "/mcp"
			if tAlt, errAlt := tryConnect(alt); errAlt == nil {
				tools, err = tAlt, nil
				mcpRes.URL = alt
			}
		}
		mcpRes.LatencyMS = time.Since(start).Milliseconds()
		if err != nil {
			mcpRes.Detail = config.RedactSecrets(err.Error())
		} else {
			mcpRes.OK = true
			mcpRes.Tools = tools
			mcpRes.Detail = fmt.Sprintf("connected (%d tools)", len(tools))
		}
	}
	channels["official_mcp"] = mcpRes

	// Channel 3: Burp Proxy MITM Listener (:8080)
	proxyRes := channelResult{URL: maskProxyURL(eff.ProxyURL)}
	if u, err := traffic.ValidateProxyURL(eff.ProxyURL); err != nil {
		proxyRes.Detail = err.Error()
	} else {
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "https") {
				port = "443"
			} else {
				port = "8080"
			}
		}
		addr := net.JoinHostPort(u.Hostname(), port)
		start := time.Now()
		dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
		dialFn := sandbox.SSRFProtectedDialContextWithOptions(sandbox.SSRFOptions{
			BlockPrivate:                 false,
			RespectInternalTargetsConfig: true,
			BlockedPorts:                 ctrlPorts,
		})
		conn, dErr := dialFn(dialCtx, "tcp", addr)
		dialCancel()
		proxyRes.LatencyMS = time.Since(start).Milliseconds()
		if dErr != nil {
			proxyRes.Detail = dErr.Error()
		} else {
			_ = conn.Close()
			proxyRes.OK = true
			proxyRes.Detail = fmt.Sprintf("TCP listening on %s", addr)
		}
	}
	channels["proxy"] = proxyRes

	var errSummary bytes.Buffer
	for k, v := range channels {
		if !v.OK && v.Detail != "" {
			fmt.Fprintf(&errSummary, "%s: %s; ", k, v.Detail)
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":       channels["rest_api"].OK || channels["official_mcp"].OK || channels["proxy"].OK,
		"channels": channels,
		"summary":  strings.TrimSpace(errSummary.String()),
	})
}
