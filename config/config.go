// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN          string `json:"dsn"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	Password     string `json:"password"`
	DBName       string `json:"dbname"`
	SSLMode      string `json:"sslmode"`
	MaxOpenConns int    `json:"max_open_conns,omitempty"`
}

// ProgramProfileConfig configures optional validation limits for src/bounty program profiles.
// nil fields inherit package defaults; an explicit *int value of 0 means unlimited.
type ProgramProfileConfig struct {
	ProgramMaxScope      *int `json:"program_max_scope,omitempty"`
	ProgramMaxExcluded   *int `json:"program_max_excluded,omitempty"`
	ProgramMaxScanners   *int `json:"program_max_scanners,omitempty"`
	ProgramMaxItemRunes  *int `json:"program_max_item_runes,omitempty"`
	ProgramMaxRPS        *int `json:"program_max_rps,omitempty"`
	ProgramMaxHosts      *int `json:"program_max_hosts,omitempty"`
	ProgramMaxConcurrent *int `json:"program_max_concurrent,omitempty"`
}

// DBConfig holds connection-pool and query-tuning overrides.
type DBConfig struct {
	MaxOpenConns       int `json:"max_open_conns,omitempty"`
	MaxIdleConns       int `json:"max_idle_conns,omitempty"`
	ConnMaxLifetimeSec int `json:"conn_max_lifetime_sec,omitempty"`
	ConnMaxIdleTimeSec int `json:"conn_max_idle_time_sec,omitempty"`
	QueryLimitDefault  int `json:"query_limit_default,omitempty"`
}

// ServerConfig holds HTTP server and upload lifecycle settings.
type ServerConfig struct {
	ListenAddr           string `json:"listen_addr,omitempty"`
	ReadHeaderTimeoutSec int    `json:"read_header_timeout_sec,omitempty"`
	ReadTimeoutSec       int    `json:"read_timeout_sec,omitempty"`
	WriteTimeoutSec      int    `json:"write_timeout_sec,omitempty"`
	IdleTimeoutSec       int    `json:"idle_timeout_sec,omitempty"`
	ShutdownTimeoutSec   int    `json:"shutdown_timeout_sec,omitempty"`
	MaxUploadBytes       int64  `json:"max_upload_bytes,omitempty"`
}

// AgentConfig configures runtime execution depth, timeouts, and sandbox fallback behavior.
type AgentConfig struct {
	AllowUnsandboxedBash           bool    `json:"allow_unsandboxed_bash,omitempty"`
	DefaultCapabilityLevel         int     `json:"default_capability_level,omitempty"`
	MaxUnlimitedPlannerBackstopSec int     `json:"max_unlimited_planner_backstop_sec,omitempty"`
	EmptyTurnLimit                 int     `json:"empty_turn_limit,omitempty"`
	MaxFieldBytes                  int     `json:"max_field_bytes,omitempty"`
	PythonExecTimeoutSec           int     `json:"python_exec_timeout_sec,omitempty"`
	TimeoutScale                   float64 `json:"timeout_scale,omitempty"`
	TruncateLimit                  int     `json:"truncate_limit,omitempty"`
}

// SandboxConfig configures container/jail isolation, resource caps, and verification limits.
type SandboxConfig struct {
	MemoryLimitBytes int64  `json:"memory_limit_bytes,omitempty"`
	RunTimeoutSec    int    `json:"run_timeout_sec,omitempty"`
	OutputLimitBytes int    `json:"output_limit_bytes,omitempty"`
	AllowNetwork     *bool  `json:"allow_network,omitempty"`
	DockerUser       string `json:"docker_user,omitempty"`
	FailClosedDNS    bool   `json:"fail_closed_dns,omitempty"`
	PreferredBackend string `json:"preferred_backend,omitempty"`
	PythonBin        string `json:"python_bin,omitempty"`
}

// RunnerConfig configures out-of-process runner paths and sockets.
type RunnerConfig struct {
	SocketPath       string `json:"socket_path,omitempty"`
	BuildDir         string `json:"build_dir,omitempty"`
	FuzzWorkspaceDir string `json:"fuzz_workspace_dir,omitempty"`
	TempDir          string `json:"temp_dir,omitempty"`
}

// HostToolsConfig configures artex-hostd control and binary probing behavior.
type HostToolsConfig struct {
	SocketPath     string `json:"socket_path,omitempty"`
	HTTPTimeoutSec int    `json:"http_timeout_sec,omitempty"`
	PollIntervalMs int    `json:"poll_interval_ms,omitempty"`
	VerifyTLS      *bool  `json:"verify_tls,omitempty"`
}

// MCPConfig configures MCP stdio/HTTP client policy and limits.
type MCPConfig struct {
	AllowUnrestrictedStdio bool     `json:"allow_unrestricted_stdio,omitempty"`
	AllowedStdioBins       []string `json:"allowed_stdio_bins,omitempty"`
	BlockedPorts           []int    `json:"blocked_ports,omitempty"`
	MaxSSEEventBytes       int      `json:"max_sse_event_bytes,omitempty"`
	RequestTimeoutSec      int      `json:"request_timeout_sec,omitempty"`
	HealthRetries          int      `json:"health_retries,omitempty"`
}

// VulnIntelConfig configures threat/vulnerability feed URLs and proxy fallback behavior.
type VulnIntelConfig struct {
	NVDURL              string `json:"nvd_url,omitempty"`
	KEVURL              string `json:"kev_url,omitempty"`
	EPSSURL             string `json:"epss_url,omitempty"`
	GHSAURL             string `json:"ghsa_url,omitempty"`
	ExploitDBURL        string `json:"exploitdb_url,omitempty"`
	OSVURL              string `json:"osv_url,omitempty"`
	PoCFeedURL          string `json:"poc_feed_url,omitempty"`
	GHSAEnabled         *bool  `json:"ghsa_enabled,omitempty"`
	ExploitDBEnabled    *bool  `json:"exploitdb_enabled,omitempty"`
	AllowDirectFallback *bool  `json:"allow_direct_fallback,omitempty"`
	PageDelayMs         int    `json:"page_delay_ms,omitempty"`
}

// EnrichConfig configures active asset enrichment concurrency and TLS checks.
type EnrichConfig struct {
	VerifyTLS      *bool `json:"verify_tls,omitempty"`
	Workers        int   `json:"workers,omitempty"`
	CooldownTTLSec int   `json:"cooldown_ttl_sec,omitempty"`
	TimeoutSec     int   `json:"timeout_sec,omitempty"`
}

// TrafficConfig configures traffic capture caches, pruning, and proxy probing.
type TrafficConfig struct {
	StickyCacheSize      int      `json:"sticky_cache_size,omitempty"`
	PruneBatchBudgetMs   int      `json:"prune_batch_budget_ms,omitempty"`
	ProxyProbeURLs       []string `json:"proxy_probe_urls,omitempty"`
	ProxyProbeTimeoutSec int      `json:"proxy_probe_timeout_sec,omitempty"`
}

// OASTConfig configures the built-in loopback HTTP & multi-protocol out-of-band callback listeners.
type OASTConfig struct {
	Enabled                bool   `json:"enabled"`
	ListenAddr             string `json:"listen_addr"`
	ExternalBase           string `json:"external_base"`
	Zone                   string `json:"zone"`
	DNSListenAddr          string `json:"dns_listen_addr"`
	LDAPListenAddr         string `json:"ldap_listen_addr"`
	SMTPListenAddr         string `json:"smtp_listen_addr"`
	RMIListenAddr          string `json:"rmi_listen_addr"`
	SMBListenAddr          string `json:"smb_listen_addr"`
	TokenLength            int    `json:"token_length,omitempty"`
	SMTPBanner             string `json:"smtp_banner,omitempty"`
	AllowExternalCallbacks bool   `json:"allow_external_callbacks,omitempty"`
}

// ListenerConfig configures reverse-shell and TCP callback listeners.
type ListenerConfig struct {
	BindHost           string `json:"bind_host,omitempty"`
	MinPort            int    `json:"min_port,omitempty"`
	MaxPort            int    `json:"max_port,omitempty"`
	DefaultOutputLimit int    `json:"default_output_limit,omitempty"`
}

// C2Config configures native C2 listener and implant behavior.
type C2Config struct {
	DefaultPollSeconds     int  `json:"default_poll_seconds,omitempty"`
	DefaultJitterPct       int  `json:"default_jitter_pct,omitempty"`
	SessionIdleTTLMin      int  `json:"session_idle_ttl_min,omitempty"`
	MaxSessions            int  `json:"max_sessions,omitempty"`
	MaxOutputBytes         int  `json:"max_output_bytes,omitempty"`
	TasksPerPoll           int  `json:"tasks_per_poll,omitempty"`
	AllowPrivilegedPorts   bool `json:"allow_privileged_ports,omitempty"`
	AllowBashStager        bool `json:"allow_bash_stager,omitempty"`
	AutoApproveLabSessions bool `json:"auto_approve_lab_sessions,omitempty"`
}

// GuardConfig configures path, scope, deserialization trap, and intercept policies.
type GuardConfig struct {
	SkipDefaultDomainBlocks bool     `json:"skip_default_domain_blocks,omitempty"`
	DeserialTrapMode        string   `json:"deserial_trap_mode,omitempty"`
	AllowIMDS               bool     `json:"allow_imds,omitempty"`
	AllowCGNAT              bool     `json:"allow_cgnat,omitempty"`
	CustomBlockedCIDRs      []string `json:"custom_blocked_cidrs,omitempty"`
	ExtraAllowedRoots       []string `json:"extra_allowed_roots,omitempty"`
	ExtraDeniedPaths        []string `json:"extra_denied_paths,omitempty"`
	ResolveTimeoutSec       int      `json:"resolve_timeout_sec,omitempty"`
	DNSCacheTTLSec          int      `json:"dns_cache_ttl_sec,omitempty"`
	FailClosedDNS           bool     `json:"fail_closed_dns,omitempty"`
	AskTimeoutSec           int      `json:"ask_timeout_sec,omitempty"`
	DefaultAskAction        string   `json:"default_ask_action,omitempty"`
}

// OpsecConfig configures traffic camouflage and user-agent profiles.
type OpsecConfig struct {
	Profile       string   `json:"profile,omitempty"`
	UserAgents    []string `json:"user_agents,omitempty"`
	StrictDefault bool     `json:"strict_default,omitempty"`
}

// PayloadConfig configures payload synthesis, padding, and PATT corpus lookup.
type PayloadConfig struct {
	OversizeJSONPadBytes  int      `json:"oversize_json_pad_bytes,omitempty"`
	MultipartSafePadBytes int      `json:"multipart_safe_pad_bytes,omitempty"`
	SQLVersionedComment   string   `json:"sql_versioned_comment,omitempty"`
	PATTDir               string   `json:"patt_dir,omitempty"`
	PATTMirrors           []string `json:"patt_mirrors,omitempty"`
	BypassMaxLayers       int      `json:"bypass_max_layers,omitempty"`
}

// MihomoConfig configures Mihomo proxy download, delay testing, and rotation.
type MihomoConfig struct {
	Mirrors            []string `json:"mirrors,omitempty"`
	DelayCheckURL      string   `json:"delay_check_url,omitempty"`
	IPCheckURL         string   `json:"ip_check_url,omitempty"`
	ControlPort        int      `json:"control_port,omitempty"`
	BanTTLSec          int      `json:"ban_ttl_sec,omitempty"`
	DelayConcurrency   int      `json:"delay_concurrency,omitempty"`
	MaxDelayNodes      int      `json:"max_delay_nodes,omitempty"`
	DownloadLimitBytes int64    `json:"download_limit_bytes,omitempty"`
}

// TLSConfig configures ACME, self-signed certificate generation, and target TLS verification.
type TLSConfig struct {
	CADirURL        string `json:"ca_dir_url,omitempty"`
	HTTP01Port      int    `json:"http01_port,omitempty"`
	LeaseTTLSec     int    `json:"lease_ttl_sec,omitempty"`
	VerifyTargetTLS *bool  `json:"verify_target_tls,omitempty"`
	SelfSignedOrg   string `json:"self_signed_org,omitempty"`
}

// UpdateConfig configures self-update repositories, mirrors, and checksum enforcement.
type UpdateConfig struct {
	Repo            string   `json:"repo,omitempty"`
	Mirrors         []string `json:"mirrors,omitempty"`
	TimeoutSec      int      `json:"timeout_sec,omitempty"`
	VerifyChecksums *bool    `json:"verify_checksums,omitempty"`
}

// DocPreviewConfig configures LibreOffice/PDF preview rendering.
type DocPreviewConfig struct {
	Enabled     *bool             `json:"enabled,omitempty"`
	BinaryPaths map[string]string `json:"binary_paths,omitempty"`
	CacheTTLSec int               `json:"cache_ttl_sec,omitempty"`
}

// EvalConfig configures retrieval evaluation defaults and golden query sets.
type EvalConfig struct {
	DefaultK   int    `json:"default_k,omitempty"`
	MaxQueries int    `json:"max_queries,omitempty"`
	GoldenPath string `json:"golden_path,omitempty"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database                Database             `json:"database"`
	DB                      DBConfig             `json:"db,omitempty"`
	ProgramProfile          ProgramProfileConfig `json:"program_profile,omitempty"`
	Server                  ServerConfig     `json:"server,omitempty"`
	Agent                   AgentConfig      `json:"agent,omitempty"`
	Sandbox                 SandboxConfig    `json:"sandbox,omitempty"`
	Runner                  RunnerConfig     `json:"runner,omitempty"`
	HostTools               HostToolsConfig  `json:"host_tools,omitempty"`
	MCP                     MCPConfig        `json:"mcp,omitempty"`
	VulnIntel               VulnIntelConfig  `json:"vulnintel,omitempty"`
	Enrich                  EnrichConfig     `json:"enrich,omitempty"`
	Traffic                 TrafficConfig    `json:"traffic,omitempty"`
	SkillDir                string           `json:"skill_dir"`
	DataDir                 string           `json:"data_dir,omitempty"`
	SecretDir               string           `json:"secret_dir,omitempty"`
	InternalTargets         bool             `json:"internal_targets,omitempty"`
	SkipDefaultDomainBlocks bool             `json:"skip_default_domain_blocks,omitempty"`
	StrictTaxonomy          bool             `json:"strict_taxonomy,omitempty"`
	OAST                    OASTConfig       `json:"oast"`
	Egress                  Egress           `json:"egress"`
	Listener                ListenerConfig   `json:"listener,omitempty"`
	C2                      C2Config         `json:"c2,omitempty"`
	Guard                   GuardConfig      `json:"guard,omitempty"`
	Opsec                   OpsecConfig      `json:"opsec,omitempty"`
	Payload                 PayloadConfig    `json:"payload,omitempty"`
	Mihomo                  MihomoConfig     `json:"mihomo,omitempty"`
	TLS                     TLSConfig        `json:"tls,omitempty"`
	Update                  UpdateConfig     `json:"update,omitempty"`
	DocPreview              DocPreviewConfig `json:"doc_preview,omitempty"`
	Eval                    EvalConfig       `json:"eval,omitempty"`
}

// RuntimeSnapshot is an immutable point-in-time configuration snapshot read lock-free
// via Snapshot(). Mutate only through UpdateSnapshot or ReloadSnapshot.
type RuntimeSnapshot struct {
	Config                  Config
	ConfigPath              string
	InternalTargets         bool
	SkipDefaultDomainBlocks bool
	StrictTaxonomy          bool
	SkillDir                string
	DataDir                 string
	SecretDir               string
	LoadedFromDisk          bool
}

var runtimeSnap atomic.Pointer[RuntimeSnapshot]

func envTruthy(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func normalizeConfig(c *Config) {
	if c.DB.MaxOpenConns <= 0 && c.Database.MaxOpenConns > 0 {
		c.DB.MaxOpenConns = c.Database.MaxOpenConns
	}
	if c.Database.MaxOpenConns <= 0 && c.DB.MaxOpenConns > 0 {
		c.Database.MaxOpenConns = c.DB.MaxOpenConns
	}
	if c.Guard.SkipDefaultDomainBlocks && !c.SkipDefaultDomainBlocks {
		c.SkipDefaultDomainBlocks = true
	}
	if c.SkipDefaultDomainBlocks && !c.Guard.SkipDefaultDomainBlocks {
		c.Guard.SkipDefaultDomainBlocks = true
	}
}

func resolveSkillDirPath(cfg Config) string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(cfg.SkillDir); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "skills")
}

func resolveDataDirPath(cfg Config) string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_DATA_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(cfg.DataDir); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data")
}

func resolveSecretDirPath(cfg Config) string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SECRET_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(cfg.SecretDir); v != "" {
		return v
	}
	if runtime.GOOS != "windows" {
		return "/var/lib/artex-secrets"
	}
	return filepath.Join(BaseDir(), ".secrets")
}

func buildSnapshotFromConfig(cfg Config, cfgPath string, loaded bool) *RuntimeSnapshot {
	normalizeConfig(&cfg)
	return &RuntimeSnapshot{
		Config:                  cfg,
		ConfigPath:              cfgPath,
		InternalTargets:         cfg.InternalTargets || envTruthy("ARTEX_ALLOW_INTERNAL_TARGETS") || envTruthy("ARTEX_ALLOW_PRIVATE_LAB"),
		SkipDefaultDomainBlocks: cfg.SkipDefaultDomainBlocks || envTruthy("ARTEX_SKIP_DEFAULT_DOMAIN_BLOCKS"),
		StrictTaxonomy:          cfg.StrictTaxonomy || envTruthy("ARTEX_STRICT_TAXONOMY"),
		SkillDir:                resolveSkillDirPath(cfg),
		DataDir:                 resolveDataDirPath(cfg),
		SecretDir:               resolveSecretDirPath(cfg),
		LoadedFromDisk:          loaded,
	}
}

func cloneSnapshot(src *RuntimeSnapshot) *RuntimeSnapshot {
	if src == nil {
		cfgPath := Path()
		cfg, loaded := loadFromPath(cfgPath)
		return buildSnapshotFromConfig(cfg, cfgPath, loaded)
	}
	cp := *src
	return &cp
}

// Snapshot returns the active immutable RuntimeSnapshot without acquiring any locks.
// If no snapshot has been loaded yet, it initializes one atomically from disk and env.
func Snapshot() *RuntimeSnapshot {
	if s := runtimeSnap.Load(); s != nil {
		return s
	}
	cfgPath := Path()
	cfg, loaded := loadFromPath(cfgPath)
	fresh := buildSnapshotFromConfig(cfg, cfgPath, loaded)
	if runtimeSnap.CompareAndSwap(nil, fresh) {
		return fresh
	}
	if s := runtimeSnap.Load(); s != nil {
		return s
	}
	return fresh
}

// ReloadSnapshot re-reads config.json and environment flags into a new immutable
// RuntimeSnapshot and publishes it atomically.
func ReloadSnapshot() *RuntimeSnapshot {
	cfgPath := Path()
	cfg, loaded := loadFromPath(cfgPath)
	fresh := buildSnapshotFromConfig(cfg, cfgPath, loaded)
	runtimeSnap.Store(fresh)
	return fresh
}

// UpdateSnapshot atomically updates the active RuntimeSnapshot using CAS so
// concurrent readers remain lock-free and never observe partial mutations.
func UpdateSnapshot(fn func(*RuntimeSnapshot)) *RuntimeSnapshot {
	for {
		cur := runtimeSnap.Load()
		next := cloneSnapshot(cur)
		if fn != nil {
			fn(next)
		}
		normalizeConfig(&next.Config)
		if runtimeSnap.CompareAndSwap(cur, next) {
			return next
		}
	}
}

// AllowInternalTargets reports whether loopback/RFC1918/private-lab targets are
// permitted across SSRF, enrichment, and proxy checks.
func AllowInternalTargets() bool {
	return Snapshot().InternalTargets ||
		envTruthy("ARTEX_ALLOW_INTERNAL_TARGETS") ||
		envTruthy("ARTEX_ALLOW_PRIVATE_LAB")
}

// Egress holds file-level transparent egress forwarding settings evaluated at startup.
type Egress struct {
	Transparent Transparent `json:"transparent"`
}

// Transparent configures local SOCKS5/REDIRECT/DNS interception and fail-closed forwarding.
type Transparent struct {
	Enabled       bool     `json:"enabled"`
	ListenSocks5  string   `json:"listen_socks5"`
	ListenTCP     string   `json:"listen_tcp"`
	ListenDNS     string   `json:"listen_dns"`
	Upstream      string   `json:"upstream"`
	RemoteDNS     string   `json:"remote_dns"`
	NetNS         string   `json:"netns"`
	ApplyIPTables bool     `json:"apply_iptables"`
	ExcludeCIDRs  []string `json:"exclude_cidrs"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env ARTEX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

func loadFromPath(path string) (Config, bool) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, false
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, false
	}
	normalizeConfig(&c)
	return c, true
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	c, _ := loadFromPath(Path())
	return c
}

// SkillDir returns the skill root directory with precedence:
//
//	env ARTEX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// SecretDir returns the private directory storing sensitive runtime keys (jwt.key)
// outside both browsable workspace roots (data/) and the binary directory (/app):
//
//	env ARTEX_SECRET_DIR  >  /var/lib/artex-secrets (Unix, if creatable)  >  BaseDir()/.secrets
//
// Permissions are restricted to 0700 on Unix.
func SecretDir() string {
	var candidates []string
	if v := strings.TrimSpace(os.Getenv("ARTEX_SECRET_DIR")); v != "" {
		candidates = append(candidates, v)
	}
	if v := strings.TrimSpace(Load().SecretDir); v != "" {
		candidates = append(candidates, v)
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates, "/var/lib/artex-secrets")
	}
	candidates = append(candidates, filepath.Join(BaseDir(), ".secrets"))

	for _, dir := range candidates {
		if err := os.MkdirAll(dir, 0o700); err == nil {
			_ = os.Chmod(dir, 0o700)
			// Verify directory is actually writable by current UID before selecting it.
			if probe, perr := os.CreateTemp(dir, ".perm-*"); perr == nil {
				name := probe.Name()
				_ = probe.Close()
				_ = os.Remove(name)
				return dir
			}
		}
	}
	return filepath.Join(BaseDir(), ".secrets")
}

// sensitiveProcessEnvKeys lists credentials that must be scrubbed from the running
// process environment after startup configuration has been loaded into Go memory,
// preventing inheritance into child shells, PTY sessions, or third-party SDK spawns.
var sensitiveProcessEnvKeys = []string{
	"ARTEX_PG_DSN",
	"POJUN_PG_DSN",
	"DATABASE_URL",
	"PGPASSWORD",
	"ARTEX_CONFIG",
	"ARTEX_VAULT_KEY",
	"POJUN_VAULT_KEY",
	"ARTEX_MARKER_HMAC_KEY",
	"ARTEX_JWT_KEY",
	"POJUN_JWT_KEY",
	"ARTEX_UPDATE_GITHUB_TOKEN",
	"POSTGRES_PASSWORD",
	"POSTGRES_USER",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"DEEPSEEK_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"OPENROUTER_API_KEY",
	"ARTEX_LLM_PROVIDER",
	"ARTEX_LLM_MODEL",
	"ARTEX_LLM_BASE_URL",
	"ARTEX_LLM_PROXY",
	"ARTEX_LLM_STREAM",
	"BRAVE_SEARCH_API_KEY",
	"TAVILY_SEARCH_API_KEY",
	"ARTEX_RUNNER_TOKEN",
	"POJUN_RUNNER_TOKEN",
	"FOFA_KEY",
	"ARTEX_ADMIN_PASSWORD",
	"ARTEX_SETUP_TOKEN",
	"AWS_ACCESS_KEY_ID",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"GITLAB_TOKEN",
}

// ScrubProcessSecrets registers sensitive credential values for log redaction
// and unsets known sensitive environment variables from os.Environ().
func ScrubProcessSecrets() {
	nonSecretMeta := map[string]bool{
		"ARTEX_CONFIG":       true,
		"POSTGRES_USER":      true,
		"ARTEX_LLM_PROVIDER": true,
		"ARTEX_LLM_MODEL":    true,
		"ARTEX_LLM_BASE_URL": true,
		"ARTEX_LLM_PROXY":    true,
		"ARTEX_LLM_STREAM":   true,
	}
	for _, k := range sensitiveProcessEnvKeys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && !nonSecretMeta[k] {
			RegisterSecret(v)
		}
		_ = os.Unsetenv(k)
	}
}

// PostgresDSN resolves the connection string with precedence:
//
//	env ARTEX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")); v != "" {
		RegisterSecret(v)
		return v, "环境变量 ARTEX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		RegisterSecret(d)
		return d, "配置文件 " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		built := db.buildDSN()
		RegisterSecret(db.Password)
		RegisterSecret(built)
		return built, "配置文件 " + Path() + " (database 字段)", nil
	}
	return "", "", fmt.Errorf("未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，且配置文件 %s 未提供 database（dsn 或 host/user/dbname）。请创建该配置文件或设置环境变量后重试", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// Redact returns a password-masked view of a PostgreSQL URL or libpq keyword=value DSN.
func Redact(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				u.User = url.UserPassword(u.User.Username(), "****")
			}
		}
		return u.String()
	}
	return reLibpqPass.ReplaceAllString(dsn, `${1}****`)
}
