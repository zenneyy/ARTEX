package agent

import (
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

// BurpRuntimeConfig holds the live effective Burp Suite Pro connectivity settings
// resolved from PostgreSQL + Vault (when configured) overlaid onto environment defaults.
type BurpRuntimeConfig struct {
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	RestURL     string `json:"rest_url"`
	ProxyURL    string `json:"proxy_url"`
	MCPURL      string `json:"mcp_url"`
	APIKey      string `json:"api_key,omitempty"`
	AutoChain   bool   `json:"auto_chain"`
	CACert      string `json:"ca_cert,omitempty"`
	InsecureTLS bool   `json:"insecure_tls,omitempty"`
}

var (
	burpConfigMu       sync.RWMutex
	burpConfigResolver func() BurpRuntimeConfig
)

// SetBurpConfigResolver registers the server-backed DB/Vault resolver for Burp settings.
func SetBurpConfigResolver(fn func() BurpRuntimeConfig) {
	burpConfigMu.Lock()
	burpConfigResolver = fn
	burpConfigMu.Unlock()
}

func formatBurpURL(host, port string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		h = "127.0.0.1"
	}
	scheme := "http"
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			if strings.EqualFold(u.Scheme, "https") {
				scheme = "https"
			}
			if u.Hostname() != "" {
				h = u.Hostname()
			}
		}
	}
	h = strings.Trim(h, "[]")
	return scheme + "://" + net.JoinHostPort(h, port)
}

// ResolveBurpConfig returns the effective Burp connectivity configuration.
func ResolveBurpConfig() BurpRuntimeConfig {
	cfg := BurpRuntimeConfig{
		Host:     strings.TrimSpace(os.Getenv("BURP_HOST")),
		RestURL:  strings.TrimRight(strings.TrimSpace(os.Getenv("BURP_REST_URL")), "/"),
		ProxyURL: strings.TrimSpace(os.Getenv("BURP_PROXY_URL")),
		MCPURL:   strings.TrimSpace(os.Getenv("BURP_MCP_URL")),
		APIKey:   strings.TrimSpace(os.Getenv("BURP_API_KEY")),
	}
	burpConfigMu.RLock()
	fn := burpConfigResolver
	burpConfigMu.RUnlock()
	if fn != nil {
		dbCfg := fn()
		cfg.Enabled = dbCfg.Enabled
		cfg.AutoChain = dbCfg.AutoChain
		cfg.InsecureTLS = dbCfg.InsecureTLS
		if v := strings.TrimSpace(dbCfg.Host); v != "" {
			cfg.Host = v
		}
		if v := strings.TrimRight(strings.TrimSpace(dbCfg.RestURL), "/"); v != "" {
			cfg.RestURL = v
		}
		if v := strings.TrimSpace(dbCfg.ProxyURL); v != "" {
			cfg.ProxyURL = v
		}
		if v := strings.TrimSpace(dbCfg.MCPURL); v != "" {
			cfg.MCPURL = v
		}
		if v := strings.TrimSpace(dbCfg.APIKey); v != "" {
			cfg.APIKey = v
		}
		if v := strings.TrimSpace(dbCfg.CACert); v != "" {
			cfg.CACert = v
		}
	}
	if cfg.ProxyURL == "" && cfg.Host != "" {
		cfg.ProxyURL = formatBurpURL(cfg.Host, "8080")
	}
	if cfg.RestURL == "" && cfg.Host != "" {
		cfg.RestURL = formatBurpURL(cfg.Host, "1337")
	}
	if cfg.MCPURL == "" && cfg.Host != "" {
		cfg.MCPURL = formatBurpURL(cfg.Host, "9876") + "/sse"
	}
	if cfg.APIKey != "" {
		config.RegisterSecret(cfg.APIKey)
	}
	return cfg
}

// DefaultBurpProxyURL returns the configured Burp Suite Pro HTTP proxy URL.
func DefaultBurpProxyURL() string {
	cfg := ResolveBurpConfig()
	if cfg.ProxyURL != "" {
		return cfg.ProxyURL
	}
	return "http://127.0.0.1:8080"
}

// ResetBurpCircuit clears any open Burp circuit breaker immediately after config changes.
func ResetBurpCircuit() {
	burpCircuitOpenUntil.Store(0)
}

// BurpScopeMeta holds additional task-scoped bounty rules synced into Burp Target Scope.
type BurpScopeMeta struct {
	CIDRs         []string `json:"cidrs,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	ProgramHandle string   `json:"program_handle,omitempty"`
}

var (
	burpMetaMu          sync.RWMutex
	burpScopeMetaHook   func(ctx context.Context, taskID int64) BurpScopeMeta
	burpTaskContextHook func(ctx context.Context, t *ToolSet)
)

// SetBurpScopeMetaHook registers a callback supplying task CIDRs, ports, and HackerOne/Bugcrowd handle.
func SetBurpScopeMetaHook(fn func(ctx context.Context, taskID int64) BurpScopeMeta) {
	burpMetaMu.Lock()
	burpScopeMetaHook = fn
	burpMetaMu.Unlock()
}

// SetBurpTaskContextHook registers a callback hydrating ProgramProfile and AssetStore onto quick ToolSets.
func SetBurpTaskContextHook(fn func(ctx context.Context, t *ToolSet)) {
	burpMetaMu.Lock()
	burpTaskContextHook = fn
	burpMetaMu.Unlock()
}

// TaskID returns the ToolSet's task identifier safely.
func (t *ToolSet) TaskID() int64 {
	if t == nil {
		return 0
	}
	return t.taskID
}

func resolveBurpScopeMeta(ctx context.Context, taskID int64) BurpScopeMeta {
	var meta BurpScopeMeta
	if taskID > 0 {
		pol, _ := GetTaskBountySnapshot(taskID)
		meta.CIDRs = append(meta.CIDRs, pol.InScopeCIDRs...)
		meta.Ports = append(meta.Ports, pol.InScopePorts...)
	}
	burpMetaMu.RLock()
	fn := burpScopeMetaHook
	burpMetaMu.RUnlock()
	if fn != nil && taskID > 0 {
		ext := fn(ctx, taskID)
		if len(ext.CIDRs) > 0 && len(meta.CIDRs) == 0 {
			meta.CIDRs = ext.CIDRs
		}
		if len(ext.Ports) > 0 && len(meta.Ports) == 0 {
			meta.Ports = ext.Ports
		}
		if ext.ProgramHandle != "" {
			meta.ProgramHandle = ext.ProgramHandle
		}
	}
	return meta
}

func hydrateQuickBurpToolSet(ctx context.Context, t *ToolSet) {
	burpMetaMu.RLock()
	fn := burpTaskContextHook
	burpMetaMu.RUnlock()
	if fn != nil && t != nil && t.taskID > 0 {
		fn(ctx, t)
	}
}
