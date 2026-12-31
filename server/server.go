package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	c2native "github.com/Autumn-27/artex/c2/native"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/hosttools"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/listener"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmpresets"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/resource"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/tlsmgr"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/vault"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	m        *Manager
	engine   *Engine
	ctx      context.Context
	cancel   context.CancelFunc
	bg       sync.WaitGroup
	stopOnce sync.Once

	previewOnce    sync.Once
	previewQ       chan int64
	previewStop    chan struct{}
	previewStopped atomic.Bool
	previewWG      sync.WaitGroup
	previewMu      sync.Mutex
	previewIDs     map[int64]bool

	skillDir       string // root directory for skill subdirectories
	keyDir         string // directory holding jwt.key (next to the executable)
	dataDir        string // browsable workspace root
	jwtKey         []byte // HS256 signing key loaded from / generated into dataDir/jwt.key
	baseGOMAXPROCS int
	baseMemLimit   int64
	listeners      *listener.Manager
	c2native       *c2native.Manager
	egress         *egress.Manager

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu             sync.Mutex
	trafficRetentionMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's策略: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read策略 so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu       sync.Mutex
	provByProfile     map[int64]*provEntry
	provByAgentEffort map[string]*provEntry
	provCacheGen      uint64

	// llmHealth is the process-wide circuit-breaker state for LLM failover (轮询).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry
	llmPacer  *llmpool.Pacer

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu   sync.Mutex
	taskAgents    map[string]*taskAgentBundle
	visionProbing sync.Map
	vault         *vault.Store
	tbOnce        sync.Once
	tbMgr         *taskBrowserManager

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	side        *sideQuestionState

	// Auth bootstrap, sliding-window rate limiter, SSE tickets, token versioning, and runtime posture.
	authMu         sync.Mutex
	authLimiter    *authRateLimiter
	setupToken     string
	sseTickets     map[string]time.Time
	revokedJTIs    map[string]time.Time
	tokenVer       atomic.Int64
	listenAddr     string
	tlsEnabled     bool
	controlPorts   []int
	tlsMgr         *tlsmgr.Manager
	tlsActive      atomic.Bool
	tlsRuntimeAddr atomic.Value
	tlsAddrSaved   atomic.Bool
	tlsMu          sync.Mutex
	tlsCancel      context.CancelFunc

	sshMu sync.Mutex

	proxyTaskCacheMu sync.Mutex
	proxyTaskCacheAt time.Time
	proxyTaskByHost  map[string]int64
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string  // 事件正文(触发语 + 工具/入参/返回等);不含任务描述/目标头
	taskID    int64   // source task for finding/goal triggers; 0 for interval/none
	taskIDs   []int64 // all distinct source task IDs when merged across multiple tasks (merge_mode='all')
	taskDesc  string  // 任务描述(任务级,同任务相同);合并时只渲染一次
	taskGoal  string  // 任务目标(任务级,同任务相同);合并时只渲染一次
	mergeable bool    // true for finding/goal event triggers (merge by taskID)
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel, skillDir: skillDir, keyDir: keyDir, dataDir: dataDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		llmPacer:   llmpool.NewPacer(llmpool.PacerConfig{}),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1)}
	s.applyProtectionConfig()
	if s.llmHealth != nil || s.llmPacer != nil {
		s.engine.SetLLMCooldownResolver(s.earliestLLMWaitUntil)
	}
	s.engine.SetPlannerRunSeconds(func() int { return s.agentRunSeconds("planner") })
	rotateEgressFn := func(taskIDStr, targetHost, reason string) bool {
		rotated := false
		tid, _ := strconv.ParseInt(taskIDStr, 10, 64)
		if tid <= 0 && targetHost != "" {
			tid = s.lookupActiveTaskByHostCached(targetHost)
		}
		if allowedBurst, _ := agent.CheckEgressRotateBurst(tid, targetHost); !allowedBurst {
			log.Printf("[egress-rotate] task=%d host=%s burst/cooldown active; pausing rotation to avoid exit IP burn (reason=%s)", tid, targetHost, reason)
			return false
		}
		if strings.Contains(reason, "fingerprint") || strings.Contains(reason, "waf") || strings.Contains(reason, "403") || strings.Contains(reason, "406") || strings.Contains(reason, "200_") || strings.Contains(reason, "302_") || strings.Contains(reason, "interstitial") {
			_ = agent.RotateTargetHTTPProfile(tid, targetHost)
			rotated = true
		}
		mihomoProxyURL := ""
		if s.m != nil && s.m.mihomo != nil {
			if mst := s.m.mihomo.Status(); mst.Running && mst.Port > 0 {
				mihomoProxyURL = fmt.Sprintf("http://127.0.0.1:%d", mst.Port)
			}
			rctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
			if nextNode, err := s.m.mihomo.RotateHealthyNode(rctx, "", targetHost, ""); err == nil && nextNode != "" {
				log.Printf("[egress-rotate] task=%d host=%s switched mihomo node -> %s (reason=%s)", tid, targetHost, nextNode, reason)
				rotated = true
				if s.m.traffic != nil && mihomoProxyURL != "" {
					s.m.traffic.ProxyPoolClearBreak(mihomoProxyURL)
				}
			}
			cancel()
		}
		if s.m != nil && s.m.traffic != nil && targetHost != "" {
			// Do not cool down mihomo-local if Mihomo handled upstream node rotation cleanly.
			picked := s.m.traffic.LastPickedProxy(targetHost)
			if !(rotated && mihomoProxyURL != "" && picked == mihomoProxyURL) {
				cd := time.Duration(intSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown)) * time.Minute
				if broken := s.m.traffic.ProxyPoolReportBad(targetHost, cd); broken != "" {
					rotated = true
				}
			}
		}
		if !rotated && targetHost != "" {
			agent.MarkEgressPoolExhausted(tid, targetHost)
		}
		return rotated
	}
	s.engine.SetEgressRotateHook(rotateEgressFn)
	agent.SetEgressRotateHook(func(taskID int64, targetHost, reason string) bool {
		return rotateEgressFn(strconv.FormatInt(taskID, 10), targetHost, reason)
	})
	if m.traffic != nil {
		var trafficRotateMu sync.Mutex
		trafficRotateLast := make(map[string]int64, 64) // taskID|host -> int64 unix seconds (bounded debounce cache)
		m.traffic.SetOnProxyBlockTask(func(flowTaskID int64, host string, status int, wafVendor string) {
			debKey := fmt.Sprintf("%d|%s", flowTaskID, host)
			nowSec := time.Now().Unix()
			trafficRotateMu.Lock()
			if pSec, ok := trafficRotateLast[debKey]; ok && nowSec-pSec < 10 {
				trafficRotateMu.Unlock()
				return
			}
			if len(trafficRotateLast) >= 1024 {
				for k, ts := range trafficRotateLast {
					if nowSec-ts >= 10 {
						delete(trafficRotateLast, k)
					}
				}
				if len(trafficRotateLast) >= 1024 {
					trafficRotateLast = make(map[string]int64, 64)
				}
			}
			trafficRotateLast[debKey] = nowSec
			trafficRotateMu.Unlock()
			reason := fmt.Sprintf("proxy_http_%d_%s", status, wafVendor)
			var activeIDs []string
			if flowTaskID > 0 {
				activeIDs = []string{strconv.FormatInt(flowTaskID, 10)}
			} else if tid := s.lookupActiveTaskByHostCached(host); tid > 0 {
				activeIDs = []string{strconv.FormatInt(tid, 10)}
			}
			if len(activeIDs) == 0 {
				rotateEgressFn("0", host, reason)
				return
			}
			cls := agent.FailWAFBlock
			switch {
			case status == http.StatusTooManyRequests || wafVendor == "rate_limited":
				cls = agent.FailRateLimited
			case status == http.StatusOK || status == http.StatusFound || status == http.StatusMovedPermanently || strings.Contains(strings.ToLower(wafVendor), "interstitial"):
				cls = agent.FailFingerprintBlock
			}
			for _, idStr := range activeIDs {
				rotateEgressFn(idStr, host, reason)
				if tid, err := strconv.ParseInt(idStr, 10, 64); err == nil && tid > 0 {
					agent.RecordTargetGuardSignal(tid, host, status, cls, 0, reason)
					agent.GetTaskBlackboard(tid).RecordAttemptOutcome(agent.AttemptOutcome{
						Host:        host,
						WAFVendor:   wafVendor,
						ToolName:    "traffic_proxy",
						Class:       cls,
						Success:     false,
						ErrorSample: reason,
					})
				}
			}
		})
	}
	reCSRFRenewMeta := regexp.MustCompile(`(?is)<meta[^>]+name=["'](?:csrf-token|_csrf|xsrf-token)["'][^>]+content=["']([^"']+)["']`)
	reCSRFRenewInput := regexp.MustCompile(`(?is)<input[^>]+name=["'](?:_csrf|csrf_token|authenticity_token)["'][^>]+value=["']([^"']+)["']`)
	var refreshAuthTaskMu sync.Map // int64 taskID -> *sync.Mutex (coalesce concurrent 401 refresh storms)
	refreshAuthFn := func(ctx context.Context, taskID int64) bool {
		if s.vault == nil {
			return false
		}
		if taskID > 0 {
			v, _ := refreshAuthTaskMu.LoadOrStore(taskID, &sync.Mutex{})
			mu := v.(*sync.Mutex)
			mu.Lock()
			defer mu.Unlock()
		}
		expired, expiringSoon, err := s.vault.CheckCredentialExpiry(ctx, taskID, 5*time.Minute)
		if err != nil {
			return false
		}
		candidates := make([]struct {
			id   int64
			kind string
			user string
			priv string
			meta map[string]any
		}, 0, len(expired)+len(expiringSoon))
		seenIDs := map[int64]bool{}
		for _, it := range append(expired, expiringSoon...) {
			if seenIDs[it.ID] {
				continue
			}
			seenIDs[it.ID] = true
			m := map[string]any{}
			if len(it.Meta) > 0 {
				_ = json.Unmarshal(it.Meta, &m)
			}
			candidates = append(candidates, struct {
				id   int64
				kind string
				user string
				priv string
				meta map[string]any
			}{id: it.ID, kind: it.Kind, user: it.Username, priv: it.Privilege, meta: m})
		}
		sealCred := func(s string) string {
			if strings.TrimSpace(s) == "" || strings.HasPrefix(strings.TrimSpace(s), "vault:v1:") {
				return s
			}
			if out, err := db.SealSecret(strings.TrimSpace(s)); err == nil {
				return out
			}
			return s
		}
		openCred := func(s string) string {
			if plain, _, err := db.OpenSecret(s); err == nil {
				return plain
			}
			if strings.HasPrefix(strings.TrimSpace(s), "vault:v1:") {
				return ""
			}
			return s
		}
		// Also inspect live task credentials carrying OAuth2 refresh_token/csrf_url even without explicit Expiry
		if len(candidates) == 0 {
			if allCreds, lErr := s.vault.List(ctx, taskID, 0, ""); lErr == nil {
				for _, it := range allCreds {
					if seenIDs[it.ID] || len(it.Meta) == 0 {
						continue
					}
					m := map[string]any{}
					if json.Unmarshal(it.Meta, &m) == nil {
						_, hasRT := m["refresh_token"]
						_, hasCSRF := m["csrf_url"]
						_, hasLogin := m["login_url"]
						if hasRT || hasCSRF || hasLogin {
							seenIDs[it.ID] = true
							candidates = append(candidates, struct {
								id   int64
								kind string
								user string
								priv string
								meta map[string]any
							}{id: it.ID, kind: it.Kind, user: it.Username, priv: it.Privilege, meta: m})
						}
					}
				}
			}
		}

		gov := agent.GetOrInitTaskBountyGovernor(taskID)
		proxyAddr := ""
		if s.m != nil {
			proxyAddr = s.m.AuthenticatedProxyAddrForTask(taskID)
		}
		httpClient, cErr := agent.NewTaskScopedHTTPClient(taskID, 8*time.Second, proxyAddr, false)
		if cErr != nil {
			return false
		}
		renewedCount := 0

		for _, c := range candidates {
			sessionName, _ := c.meta["session"].(string)
			if sessionName == "" {
				sessionName = strings.TrimSpace(c.priv)
			}
			tokenURL, _ := c.meta["token_url"].(string)
			refreshTok, _ := c.meta["refresh_token"].(string)
			refreshTok = openCred(refreshTok)
			if refreshTok == "" && strings.EqualFold(c.kind, "refresh_token") {
				if revealed, rErr := s.vault.Reveal(ctx, c.id, taskID, "auto-auth-refresh"); rErr == nil && revealed != nil {
					refreshTok = revealed.Secret
				}
			}

			// 1) OAuth2 refresh_token exchange (strictly scope & SSRF guarded)
			if tokenURL != "" && refreshTok != "" {
				if allowed, reason := gov.ValidateTarget(tokenURL); allowed {
					form := url.Values{}
					form.Set("grant_type", "refresh_token")
					form.Set("refresh_token", refreshTok)
					if cid, ok := c.meta["client_id"].(string); ok && cid != "" {
						form.Set("client_id", cid)
					}
					if csec, ok := c.meta["client_secret"].(string); ok && csec != "" {
						if plainSec := openCred(csec); plainSec != "" {
							form.Set("client_secret", plainSec)
						}
					}
					req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
					if rErr == nil {
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						req.Header.Set("Accept", "application/json")
						if resp, dErr := httpClient.Do(req); dErr == nil {
							rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
							_ = resp.Body.Close()
							if resp.StatusCode >= 200 && resp.StatusCode < 300 {
								var tokBody map[string]any
								if json.Unmarshal(rawResp, &tokBody) == nil {
									if accessTok, ok := tokBody["access_token"].(string); ok && accessTok != "" {
										hdrs := map[string]string{"Authorization": "Bearer " + accessTok}
										agent.UpdateTaskSessionAuth(taskID, sessionName, hdrs, resp.Cookies())
										if rt := agent.GetTaskCRSRuntime(taskID, nil); rt != nil {
											_ = rt.RecordAuthArtifact(agent.CRSAuthArtifact{
												Kind:          "bearer",
												PrincipalTier: sessionName,
												Header:        "Authorization",
												Value:         "Bearer " + accessTok,
												OriginURL:     tokenURL,
											})
										}
										newMeta := map[string]any{}
										for k, v := range c.meta {
											newMeta[k] = v
										}
										if rtRaw, ok := newMeta["refresh_token"].(string); ok && rtRaw != "" {
											newMeta["refresh_token"] = sealCred(rtRaw)
										}
										if csRaw, ok := newMeta["client_secret"].(string); ok && csRaw != "" {
											newMeta["client_secret"] = sealCred(csRaw)
										}
										if nextRT, ok := tokBody["refresh_token"].(string); ok && nextRT != "" {
											newMeta["refresh_token"] = sealCred(nextRT)
										}
										var expPtr *time.Time
										if expSec, ok := tokBody["expires_in"].(float64); ok && expSec > 0 {
											t := time.Now().Add(time.Duration(expSec) * time.Second)
											expPtr = &t
										}
										metaBytes, _ := json.Marshal(newMeta)
										_, _ = s.vault.Save(ctx, vault.SaveInput{
											TaskID:    taskID,
											Kind:      "bearer",
											Username:  c.user,
											Secret:    accessTok,
											Privilege: c.priv,
											Meta:      metaBytes,
											ExpiresAt: expPtr,
										}, "auto-auth-refresh")
										renewedCount++
									}
								}
							}
						}
					}
				} else {
					log.Printf("[vault-refresh] blocked OAuth token_url=%s: %s", tokenURL, reason)
				}
			}

			// 2) Live CSRF meta/cookie renewal if csrf_url is declared
			if csrfURL, _ := c.meta["csrf_url"].(string); csrfURL != "" {
				if allowed, reason := gov.ValidateTarget(csrfURL); allowed {
					req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, csrfURL, nil)
					if rErr == nil {
						if resp, dErr := httpClient.Do(req); dErr == nil {
							rawPage, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
							_ = resp.Body.Close()
							hdrs := map[string]string{}
							if m := reCSRFRenewMeta.FindSubmatch(rawPage); len(m) > 1 {
								hdrs["X-CSRF-Token"] = string(bytes.TrimSpace(m[1]))
							} else if m := reCSRFRenewInput.FindSubmatch(rawPage); len(m) > 1 {
								hdrs["X-CSRF-Token"] = string(bytes.TrimSpace(m[1]))
							}
							if len(hdrs) > 0 || len(resp.Cookies()) > 0 {
								agent.UpdateTaskSessionAuth(taskID, sessionName, hdrs, resp.Cookies())
								renewedCount++
							}
						}
					}
				} else {
					log.Printf("[vault-refresh] blocked csrf_url=%s: %s", csrfURL, reason)
				}
			}

			// 3) Live form / JSON / TOTP re-login replay when login_url is declared
			if executeFormOrJSONLoginRefresh(
				ctx, httpClient, gov, s.vault, taskID,
				c.id, c.kind, c.user, c.priv, sessionName,
				c.meta, reCSRFRenewMeta, reCSRFRenewInput,
			) {
				renewedCount++
			}
		}

		if renewedCount > 0 {
			log.Printf("[vault-refresh] task=%d actively renewed %d auth/CSRF bindings", taskID, renewedCount)
			return true
		}
		if len(expired) > 0 || len(expiringSoon) > 0 {
			log.Printf("[vault-refresh] task=%d detected %d expired and %d expiring-soon credentials", taskID, len(expired), len(expiringSoon))
			agent.GetTaskBlackboard(taskID).RecordFailure(agent.FailureClassification{
				Class:     agent.FailAuthStale,
				Pivots:    []string{"replay_login", "refresh_vault_credential"},
				Directive: fmt.Sprintf("Vault detected %d expired / %d expiring credentials; trigger session re-auth before continuing.", len(expired), len(expiringSoon)),
			})
			return true
		}
		return false
	}
	s.engine.SetAuthRefreshHook(func(ctx context.Context, t *Task) bool {
		if t == nil {
			return false
		}
		tid, _ := strconv.ParseInt(t.ID, 10, 64)
		return refreshAuthFn(ctx, tid)
	})
	agent.SetCheckpointAuthRefreshHook(refreshAuthFn)
	agent.SetMarkerKeyVaultHooks(
		func(taskID int64) string {
			if s.vault == nil || taskID <= 0 {
				return ""
			}
			ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
			defer cancel()
			items, err := s.vault.List(ctx, taskID, 0, "key")
			if err != nil {
				return ""
			}
			for _, it := range items {
				if it.TaskID == taskID && it.Username == "artex_marker_hmac_key" {
					if full, gerr := s.vault.Get(ctx, it.ID, taskID); gerr == nil && full != nil && strings.TrimSpace(full.Secret) != "" {
						return strings.TrimSpace(full.Secret)
					}
				}
			}
			return ""
		},
		func(taskID int64, hexKey string) {
			if s.vault == nil || taskID <= 0 || strings.TrimSpace(hexKey) == "" {
				return
			}
			ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
			defer cancel()
			if items, err := s.vault.List(ctx, taskID, 0, "key"); err == nil {
				for _, it := range items {
					if it.TaskID == taskID && it.Username == "artex_marker_hmac_key" {
						return
					}
				}
			}
			_, _ = s.vault.Save(ctx, vault.SaveInput{
				TaskID:    taskID,
				Kind:      "key",
				Username:  "artex_marker_hmac_key",
				Secret:    strings.TrimSpace(hexKey),
				Privilege: "system",
				Note:      "Per-task HMAC evidence verification key",
			}, "crs_runtime")
		},
	)
	s.initTLS()
	s.captureBaseRuntime()
	s.listeners = listener.NewManager()
	agent.SetListenerManager(s.listeners)
	s.egress = egress.NewManager()
	s.initSideQuestions()
	s.wireCRSPersistence()
	s.wireTaskBrowserHooks()
	s.engine.SetOnStopTask(s.stopTaskBrowser)
	agent.SetGlobalLLMRepairHook(s.buildLLMRepairHook())
	s.initAuthSecurity()
	agent.SetLLMBlockedPorts(s.activeControlPorts()...)
	llmpresets.SetModelsDevProxy(s.maintenanceProxy())
	llmpresets.InitCache(dataDir)
	agent.SetOAST(m.OAST())
	if m.pg != nil {
		if vs, verr := vault.Open(keyDir, dataDir, m.pg); verr != nil {
			log.Printf("[vault] 初始化失败（凭据保险库不可用）: %v", verr)
		} else {
			s.vault = vs
		}
		if s.vault != nil {
			s.c2native = c2native.New(m.pg, s.c2SecretResolver)
			agent.SetNativeC2Store(s)
			agent.SetPayloadLabStore(s)
			s.goBackground(func() { s.c2native.ResumeRunning(s.ctx) })
		}
	}
	agent.SetConnectBackResolver(func(port int) agent.ConnectBack {
		cb := s.ResolveConnectBack(port)
		return agent.ConnectBack{Mode: cb.Mode, LHOST: cb.LHOST, LPORT: cb.LPORT, Via: cb.Via}
	})
	// 熔断阈值/冷却是失败路径上的热参数，启动时把全局重试策略推给 Registry 一次；
	// 之后每次保存策略再推一次（saveLLMRetryPolicy）。
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (新版方案 §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		})
		// Wire DB-stored wrap-up (settlement) prompts & budgets thread-safely.
		agent.SetWrapupOverrides(
			func(key string) (string, bool) {
				a, err := m.pg.GetAgentByKey(key)
				if err != nil || a == nil || a.WrapupPrompt == "" {
					return "", false
				}
				return a.WrapupPrompt, true
			},
			func(key string) (int, bool) {
				a, err := m.pg.GetAgentByKey(key)
				if (err != nil || a == nil) && strings.HasPrefix(key, "worker_") {
					a, err = m.pg.GetAgentByKey("worker")
				}
				if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
					return 0, false
				}
				return a.WrapupMaxTurns, true
			},
			func(key string) (string, bool) {
				a, err := m.pg.GetAgentByKey(key)
				if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
					return "", false
				}
				return a.TaskTimeoutWrapupPrompt, true
			},
			func(key string) (int, bool) {
				a, err := m.pg.GetAgentByKey(key)
				if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
					return 0, false
				}
				return a.TaskTimeoutWrapupMaxTurns, true
			},
		)
		s.initBurpSettings()
		s.initAndroidLabSettings()
		SetAssemblyRuntimeStores(m.assets, m.PrimitiveStore(), m.browserRuntimeOverlay)
		wireAgentAugment(m.pg, s.skillDir, s.hostTools, s.activeControlPorts) // 可见 skills/MCP + 流量/编排 host 工具装配进 agent 工具集
		s.startScopeSentryScheduler()
		s.startPatchWatchScheduler()
		m.StartProxyPoolHealthCheckWithContext(s.ctx)
		agent.SetGlobalCapabilityDefaults(func() (int, string) {
			if m == nil || m.pg == nil {
				return db.DefaultCapabilityLevel, db.StealthOff
			}
			return m.pg.GlobalCapabilityLevel(), m.pg.GlobalStealthMode()
		})
		agent.SetGlobalCapabilityExtensions(
			func() *db.CapabilityOverrides {
				if m == nil || m.pg == nil {
					return nil
				}
				return m.pg.GlobalCapabilityOverrides()
			},
			func() db.ProtectionGuardConfig {
				if m == nil || m.pg == nil {
					return db.DefaultProtectionGuardConfig(db.DefaultCapabilityLevel)
				}
				return m.pg.GlobalProtectionConfig()
			},
		)
		agent.SetCweSkillIndex(BuildCweSkillIndex(s.skillDir))
		agent.SetKBStore(m.pg.KB())
		if seeded, skipped, errs := m.pg.SeedKBPacks(s.skillDir); seeded > 0 || skipped > 0 || len(errs) > 0 {
			log.Printf("[kb] 内容包播种：新增 %d、已存在跳过 %d、失败 %d", seeded, skipped, len(errs))
			for _, err := range errs {
				log.Printf("[kb] 内容包失败：%v", err)
			}
		}
		s.goBackground(func() {
			n, err := m.pg.KB().BackfillDerived(s.ctx)
			if err != nil {
				log.Printf("[kb] search_text 回填中断（已完成 %d 条）：%v", n, err)
			}
		})
		domainReg := buildDomainReg(s, m.Assets(), m.pg)
		wireTools(m.pg, domainReg) // 内置工具表：按 agent 过滤 + 覆盖描述/schema + 注入默认值
		seedPrompts(m.pg)          // 内置 agent 默认提示词正文播种进 agent_prompts(仅空时)
		s.seedOrchestrationTools() // P2 跨任务编排工具 seed 进 tools 表(可按 agent 绑定)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		if err := m.pg.SeedBuiltinSkillVisibility(); err != nil {
			log.Printf("[skills] sync visibility after agent seeds: %v", err)
		}
		s.goBackground(s.recoverEmptyFindingReports)
		s.goBackground(s.recoverPendingPreviews)
		s.startVisionProbeBackfill()
		s.goBackground(s.llmQuotaLoop)
		s.goBackground(func() { s.evidenceStore().RunGC(s.ctx) })
		s.seedPythonInterpreter()                             // 自定义脚本工具:开机检测 python 解释器入库(仅空时)
		s.goBackground(func() { newScheduler(s).Run(s.ctx) }) // P3 触发器调度(定时/finding/目标事件),仅自定义 agent
		// 漏洞 IM 推送投递引擎。与 Scheduler 并列但独立：推送的实时性要求(3s)
		// 与触发器的业务节奏不同，且两者失败互不牵连——推送卡住不该影响 agent 触发。
		s.goBackground(func() { newNotifier(s).Run(s.ctx) })
		s.startCleanupWorker(s.ctx)
		s.startTrafficRetentionWorker()
		// Fill the tool cache for any enabled MCP that has none yet (notably the
		// seeded browser MCP on first run). Async so it never blocks startup.
		s.goBackground(s.discoverEmptyMCPsOnStartup)
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.applyResourcePlan()
	s.restoreTaskRuntimes()
	s.startPeakValleyScheduler(ctx)
	s.goBackground(s.reconcileConcurrency)
	s.startTaskArchiveWorker()
	s.StartHostdReconcile()
	s.goBackground(func() { s.resourceLoop(ctx) })
	s.wireInterceptReviewer() // LLM 兜底审批:未命中拦截规则的命令交给模型判定
	return s
}

func (s *Server) goBackground(fn func()) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		fn()
	}()
}

// Shutdown stops background loops started by New and waits for them to exit.
func (s *Server) Shutdown() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.c2native != nil {
			s.c2native.StopAll()
		}
		if s.listeners != nil {
			for _, l := range s.listeners.List() {
				if l != nil && l.Name != "" {
					_, _ = s.listeners.Stop(l.Name)
				}
			}
		}
		if s.egress != nil {
			_ = s.egress.Close()
		}
		s.stopAllTaskBrowsers()
		s.closeAllPWSessions()
		if s.engine != nil {
			s.engine.StopAll()
		}
		s.archiveWG.Wait()
		s.stopPreviewWorker()
		s.bg.Wait()
	})
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s 重置 %d 个残留 running 意图为 open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		} else if lifecycle.PeakHold {
			s.engine.Pause(t.ID, agent.AbortPausedByPeakHold)
		}
		// 任务级超时:为每个未终态、带 timeout 的任务起 deadline 协调器,独立于 planner/worker
		// loop——非活跃任务重启后也能在到点后被收尾(deadline 已过则立即走收尾时序)。
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	autoResume := s.autoResumeRestart()
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused or peak-held loops remain idle; queued tasks are admitted below
	// as slots allow. When auto_resume_on_restart=false, non-paused running tasks
	// are persisted paused so the operator can resume them manually from the UI.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			shouldPauseOnBoot := !autoResume && !lifecycle.Paused && !lifecycle.PeakHold
			if shouldPauseOnBoot {
				s.engine.Pause(t.ID, agent.AbortPausedOnReload)
				if err := m.ApplyTaskPause(t.ID); err != nil {
					log.Printf("[engine] auto_resume_on_restart=false，task %s 暂停落库失败: %v", t.ID, err)
				} else {
					lifecycle.Paused = true
					log.Printf("[engine] auto_resume_on_restart=false，task %s 重启后保持暂停（等待手动恢复）", t.ID)
				}
			}
			canRun := !lifecycle.Paused && !lifecycle.PeakHold && autoResume
			if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
				if m.dir != "" {
					// Heal pre-existing task workspace perms so artex (UID 1000) and artex-runner (UID 1001, GID 1002) share rwx.
					taskRoot := filepath.Join(m.dir, "tasks", fmt.Sprintf("%d", tid))
					if fi, serr := os.Stat(taskRoot); serr == nil && fi.IsDir() {
						_ = os.Chmod(taskRoot, os.ModeSetgid|0o770)
						for _, sub := range []string{"shared", filepath.Join("shared", "sessions"), "artifacts"} {
							subPath := filepath.Join(taskRoot, sub)
							if sfi, sErr := os.Stat(subPath); sErr == nil && sfi.IsDir() {
								_ = os.Chmod(subPath, os.ModeSetgid|0o770)
							}
						}
					}
				}
				if rt := agent.GetTaskCRSRuntime(tid, m.PrimitiveStore()); rt != nil {
					if m.dir != "" {
						rt.SetWorkRoot(filepath.Join(m.dir, "tasks", fmt.Sprintf("%d", tid)))
					}
					// Ordered boot: hydrate Capability, ProgramProfile, BountyScopePolicy & event notifier BEFORE RestoreFromCheckpoint
					agent.RegisterTaskCapabilityWithOverrides(tid, t.CapabilityLevel, t.StealthMode, t.CapabilityOverrides)
					if m.pg != nil {
						if pp, found, perr := m.pg.GetTaskProgramProfile(t.ID); perr == nil && found && pp != nil {
							agent.RegisterTaskProgramProfile(tid, pp)
							agent.ConfigureProgramRPS(tid, pp.RPS)
						}
					}
					agent.RegisterTaskCredentialResolver(tid, s)
					s.hydrateTaskCRSSettings(tid)
					rt.SetEventNotifier(t.NotifyCRSEvent)
					if canRun {
						authFn, oastFn := agent.BuildAPIFuzzCallbacksForTask(tid, m.Assets(), t.Store)
						rf, ra := rt.RestoreFromCheckpoint(authFn, oastFn)
						if rf > 0 || ra > 0 {
							log.Printf("[crs] task %s 从检查点恢复持续模糊测试：fuzz=%d api_fuzz=%d", t.ID, rf, ra)
						}
					}
				}
			}
			if canRun {
				s.engine.Run(s.ctx, t)
			}
		}
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited).
// Preserves explicit 0 (unlimited) on worker_<role> rows and only falls back when no role row exists.
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if (err != nil || a == nil) && strings.HasPrefix(key, "worker_") {
		a, err = s.m.pg.GetAgentByKey("worker")
	}
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// DefaultAgentRunSeconds is the default per-intent/per-run wall-clock budget (0 = unlimited, bounded by optional task deadline).
// MaxAgentRunSeconds is the maximum configurable finite run_seconds cap (21600 = 6 hours);
// explicit 0 remains unlimited.
const (
	DefaultAgentRunSeconds = 0
	MaxAgentRunSeconds     = 21600
)

// clampAgentRunSeconds normalizes a configured run_seconds value: negative → 0
// (unlimited), positive values above MaxAgentRunSeconds → MaxAgentRunSeconds (21600).
func clampAgentRunSeconds(v int) int {
	if v < 0 {
		return 0
	}
	if v > MaxAgentRunSeconds {
		return MaxAgentRunSeconds
	}
	return v
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited default when no DB or no row; capped at MaxAgentRunSeconds=21600 when positive).
// Preserves explicit values (0 or 1..21600) on worker_<role> rows and only falls back when no role row exists.
func (s *Server) agentRunSeconds(key string) int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return DefaultAgentRunSeconds
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if (err != nil || a == nil) && strings.HasPrefix(key, "worker_") {
		a, err = s.m.pg.GetAgentByKey("worker")
	}
	if err != nil || a == nil {
		return DefaultAgentRunSeconds
	}
	return clampAgentRunSeconds(a.RunSecs)
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.Vision = profileVision(p)
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" && !agent.IsLocalAuthlessEndpoint(cfg.BaseURL, cfg.Model) {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// 这个 legacy 端点的请求体不含轮询/收发/输出上限参数,故把库里已存的值原样带回 —
	// 否则每次保存都会把 profile 的 priority、pool_exclude、streaming 以及输出上限
	// (max_tokens / max_tokens_field)悄悄重置成零值。
	var priority int
	var poolExclude bool
	streaming := true // 旧库/新建默认流式
	var maxTokens int
	var maxTokensField string
	var sessionHeaderKey string
	var userAgent string
	var visionMode string
	var retry db.RetryOverride
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
				maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
				sessionHeaderKey = p.SessionHeaderKey
				userAgent = p.UserAgent
				visionMode = p.VisionMode
				retry = p.Retry
				break
			}
		}
	}
	newID, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, SessionHeaderKey: sessionHeaderKey,
		UserAgent: userAgent, VisionMode: visionMode,
		Retry: retry,
	})
	if err != nil {
		return err
	}
	if err := s.m.pg.SetActiveProfile(newID); err != nil {
		return err
	}
	s.scheduleVisionProbe(newID)
	return nil
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile so that
// saving or activating a profile takes effect without a restart. Best-effort:
// logs on failure and leaves the running engine untouched.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	if s == nil || s.m == nil {
		return agent.WebSearchOpts{}
	}
	o := s.m.WebSearchOpts()
	if s.m.pg == nil {
		o.Enabled = false
		return o
	}
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	var prov llm.Provider
	// A persisted active profile must use the same cached provider as task chains
	// and Agent bindings, otherwise each path owns a separate rate limiter.
	if active, _ := s.m.pg.ActiveProfile(); active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			prov, _, _ = s.providerForProfile(active.ID)
		}
	}
	if prov == nil {
		var err error
		prov, err = cfg.NewProvider()
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).SetBodyMode(s.m.LLMRecordBodyMode)
		prov = bindSideProvider(prov, cfg, 0, profName)
		prov = llmpool.WrapWithPacer(s.llmPacer, 0, prov)
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// LLM 轮询(默认关):把激活配置包进故障转移链,当前配置不可用时自动切下一个。
	// 只影响「走全局激活配置」的这条路径——agent 绑定 / 任务 pin 的走 providerForProfile,
	// 默认仍然独占该配置(见 poolForBinding)。关闭或无备选时返回原 provider,行为不变。
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. 对话始终用激活配置。
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetProxyAuth(s.m.AuthenticatedProxyAddr())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(每 run 读)
	s.chatAgent.SetVision(func() bool { return cfg.Vision })
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
	agent.SetGlobalLLMRepairHook(s.buildLLMRepairHook())
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

func (s *Server) buildLLMRepairHook() remediation.LLMRepairFunc {
	return func(ctx context.Context, req remediation.LLMRepairRequest) (string, error) {
		prov, _, ok := s.globalProvider()
		if !ok || prov == nil {
			for _, roleKey := range []string{"static_research", "worker", "planner"} {
				if p, _, pok := s.agentBindingProvider(roleKey); pok && p != nil {
					prov, ok = p, true
					break
				}
			}
		}
		if (!ok || prov == nil) && s.m != nil && s.m.pg != nil {
			if profiles, err := s.m.pg.ListProfiles(); err == nil {
				for _, prof := range profiles {
					if prof == nil {
						continue
					}
					if p, _, pok := s.providerForProfile(prof.ID); pok && p != nil {
						prov, ok = p, true
						break
					}
				}
			}
		}
		if !ok || prov == nil {
			return "", fmt.Errorf("llm provider not configured")
		}
		orig := truncateUTF8Bytes(req.OriginalCode, 12000)
		diag := truncateUTF8Bytes(req.Diagnostics, 3000)
		lang := inferRepairLangForPrompt(req)
		var promptBuf strings.Builder
		fmt.Fprintf(&promptBuf, "Target File: %s\nLanguage: %s\nVulnerability Class: %s\nFault Line: %d\nAttempt: %d\n",
			req.SourceFile, lang, req.VulnClass, req.FaultLine, req.Attempt)
		if strings.TrimSpace(req.ProjectDir) != "" {
			fmt.Fprintf(&promptBuf, "Project Root: %s\n", req.ProjectDir)
		}
		if strings.TrimSpace(diag) != "" {
			fmt.Fprintf(&promptBuf, "\nPrevious Diagnostics:\n%s\n", diag)
		}
		if cpg := truncateUTF8Bytes(strings.TrimSpace(req.CPGContext), 4000); cpg != "" {
			fmt.Fprintf(&promptBuf, "\nCPG / Root-Cause Context:\n%s\n", cpg)
		}
		fmt.Fprintf(&promptBuf, "\nOriginal Source (%s):\n```%s\n%s\n```\n", req.SourceFile, lang, orig)
		if len(req.RelatedFiles) > 0 {
			relKeys := make([]string, 0, len(req.RelatedFiles))
			for k := range req.RelatedFiles {
				relKeys = append(relKeys, k)
			}
			sort.Strings(relKeys)
			promptBuf.WriteString("\nRelated Project Files:\n")
			totalRel := 0
			for _, rk := range relKeys {
				if totalRel >= 12000 {
					break
				}
				snippet := truncateUTF8Bytes(req.RelatedFiles[rk], 4000)
				totalRel += len(snippet)
				rLang := inferLangFromFilename(rk)
				fmt.Fprintf(&promptBuf, "File: %s\n```%s\n%s\n```\n", rk, rLang, snippet)
			}
		}
		if strings.TrimSpace(req.ProjectDir) != "" || len(req.RelatedFiles) > 0 || strings.TrimSpace(req.CPGContext) != "" {
			promptBuf.WriteString("\nOutput ONLY a valid unified diff patch (`--- a/<path>` / `+++ b/<path>`; multi-file unified diffs are supported when fixing callers/callees/headers across files) fixing the vulnerability without breaking benign functionality.")
		} else {
			promptBuf.WriteString("\nOutput ONLY a valid unified diff patch (`--- a/...` / `+++ b/...`) fixing the vulnerability without breaking benign functionality.")
		}
		callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		msg, _, _, err := prov.Complete(callCtx, llm.CompletionRequest{
			System:    []string{"You are a multi-language automated program repair engine generating minimal, surgical single-file or multi-file unified diffs verified by compile/test + PoV neutralization."},
			Messages:  []llm.Message{llm.UserText(promptBuf.String())},
			MaxTokens: 3000,
			Thinking:  "disabled",
		})
		if err != nil {
			return "", err
		}
		raw := strings.TrimSpace(msg.Text())
		// Strip Markdown fences if the model wrapped the unified diff.
		if strings.HasPrefix(raw, "```") {
			lines := strings.Split(raw, "\n")
			if len(lines) >= 2 {
				lines = lines[1:]
				if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "```" {
					lines = lines[:len(lines)-1]
				}
				raw = strings.Join(lines, "\n")
			}
		} else if idx := strings.Index(raw, "\ndiff --git "); idx >= 0 && !strings.HasPrefix(raw, "--- ") && !strings.HasPrefix(raw, "diff --git ") {
			raw = raw[idx+1:]
		} else if idx := strings.Index(raw, "\n--- "); idx >= 0 && !strings.HasPrefix(raw, "--- ") && !strings.HasPrefix(raw, "diff --git ") {
			raw = raw[idx+1:]
		}
		return strings.TrimSpace(raw), nil
	}
}

func inferRepairLangForPrompt(req remediation.LLMRepairRequest) string {
	if l := strings.TrimSpace(req.Language); l != "" {
		return l
	}
	return inferLangFromFilename(req.SourceFile)
}

func inferLangFromFilename(path string) string {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".c", ".h":
		return "c"
	case ".cpp", ".cc", ".cxx", ".hpp":
		return "cpp"
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".java":
		return "java"
	case ".kt":
		return "kotlin"
	case ".rs":
		return "rust"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".cs":
		return "csharp"
	case ".swift":
		return "swift"
	case ".sh":
		return "bash"
	default:
		return "text"
	}
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.Vision = profileVision(p)
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" && !agent.IsLocalAuthlessEndpoint(cfg.BaseURL, cfg.Model) {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
		if strings.HasPrefix(agentKey, "worker_") {
			if w, _ := s.m.pg.GetAgentByKey("worker"); w != nil && w.LLMProfileID != nil {
				return w.LLMProfileID
			}
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM 未配置" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "尚未配置 LLM：请到 系统 → LLM 配置 添加一个配置"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "没有已激活的 LLM 配置：请到 系统 → LLM 配置 激活一个，或在本对话为该会话指定一个配置"
		}
	}
	return "LLM 未就绪，无法对话：请检查 系统 → LLM 配置是否有可用且已激活的配置"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with this profile's name, plus anti-block pacer.
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).SetBodyMode(s.m.LLMRecordBodyMode)
		prov = bindSideProvider(prov, cfg, id, p.Name)
	}
	prov = llmpool.WrapWithPacer(s.llmPacer, id, prov)
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// providerForAgentProfile resolves a provider for profile id applying any per-agent
// ReasoningEffort override while sharing the same per-profile rate limiter (s.llmPacer).
// When no agent-specific effort override differs from the profile baseline, delegates
// directly to providerForProfile(id) with zero duplicate cache entry.
func (s *Server) providerForAgentProfile(agentKey string, id int64) (llm.Provider, agent.Config, bool) {
	key := strings.TrimSpace(agentKey)
	if key == "" || s.m == nil || s.m.pg == nil {
		return s.providerForProfile(id)
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return s.providerForProfile(id)
	}
	eff, src := s.resolveEffort(key, p)
	if src == string(EffortSourceUnset) && strings.HasPrefix(key, "worker_") {
		eff, src = s.resolveEffort("worker", p)
	}
	if eff == "" || eff == cfg.ReasoningEffort {
		return s.providerForProfile(id)
	}
	cacheKey := fmt.Sprintf("%s#%d", key, id)
	s.provCacheMu.Lock()
	if e := s.provByAgentEffort[cacheKey]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()

	cfg = applyEffortToConfig(cfg, eff)
	prov, berr := cfg.NewProvider()
	if berr != nil {
		log.Printf("[engine] build provider for agent %s profile %d (effort=%s) failed: %v", key, id, eff, berr)
		return s.providerForProfile(id)
	}
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).SetBodyMode(s.m.LLMRecordBodyMode)
	prov = bindSideProvider(prov, cfg, id, p.Name)
	prov = llmpool.WrapWithPacer(s.llmPacer, id, prov)

	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForAgentProfile(key, id)
	}
	if s.provByAgentEffort == nil {
		s.provByAgentEffort = map[string]*provEntry{}
	}
	if e := s.provByAgentEffort[cacheKey]; e != nil {
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByAgentEffort[cacheKey] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built effort-overridden provider for agent %s -> profile %d (%s / effort=%s)", key, id, cfg.Model, eff)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetProxyAuth(s.m.AuthenticatedProxyAddr())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(每 run 读)
	ca.SetVision(func() bool { return cfg.Vision })
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provByAgentEffort = map[string]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth / auth handlers)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("GET /api/auth/session", s.authSession)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/logout", s.authLogout)
	mux.HandleFunc("POST /api/auth/logout-all", s.authLogoutAll)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("POST /api/auth/sse-ticket", s.authSSETicket)
	mux.HandleFunc("POST /api/sessions/revoke-all", s.authLogoutAll)
	mux.HandleFunc("POST /api/sessions/revoke-current", s.authLogout)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/version", s.version)
	mux.HandleFunc("GET /api/security/audit", s.securityAudit)
	mux.HandleFunc("GET /api/sandbox/status", s.sandboxStatus)
	mux.HandleFunc("POST /api/sandbox/verify", s.sandboxVerify)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// 页面一键更新。走的是默认的 JWT 鉴权（auth.go 只放行 /api/auth/* 和
	// /api/health），所以这几个改动程序自身的接口天然需要登录。
	mux.HandleFunc("GET /api/update/check", s.updateCheck)
	mux.HandleFunc("POST /api/update/apply", s.updateApply)
	mux.HandleFunc("POST /api/update/rollback", s.updateRollback)
	mux.HandleFunc("GET /api/update/stream", s.updateStream)
	mux.HandleFunc("POST /api/update/proxy-test", s.updateProxyTest)

	mux.HandleFunc("GET /api/vulnintel/status", s.vulnintelStatus)
	mux.HandleFunc("PUT /api/vulnintel/config", s.vulnintelSaveConfig)
	mux.HandleFunc("POST /api/vulnintel/sync", s.vulnintelSyncNow)
	mux.HandleFunc("POST /api/vulnintel/sync/cancel", s.vulnintelSyncCancel)
	mux.HandleFunc("POST /api/vulnintel/probe", s.vulnintelProbe)
	mux.HandleFunc("GET /api/vulnintel/search", s.vulnintelSearch)
	mux.HandleFunc("GET /api/vulnintel/recent", s.vulnintelRecent)
	mux.HandleFunc("GET /api/vulnintel/cves/{id}", s.vulnintelGetCVE)

	mux.HandleFunc("GET /api/program-taxonomies", s.getProgramTaxonomies)
	mux.HandleFunc("POST /api/tasks/credentials/preview-check", s.pgPreviewCheckTaskCredential)
	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	mux.HandleFunc("GET /api/tasks/{id}/program-profile", s.getTaskProgramProfile)
	mux.HandleFunc("PUT /api/tasks/{id}/program-profile", s.putTaskProgramProfile)
	mux.HandleFunc("GET /api/tasks/{id}/plan-review", s.planReviewGet)
	mux.HandleFunc("POST /api/tasks/{id}/plan-review", s.planReviewCreate)
	mux.HandleFunc("POST /api/tasks/{id}/autopilot", s.taskAutopilot)
	mux.HandleFunc("POST /api/tasks/{id}/auth-check", s.taskAuthCheck)
	mux.HandleFunc("GET /api/tasks/{id}/credentials", s.pgTaskCredentials)
	mux.HandleFunc("POST /api/tasks/{id}/credentials", s.pgCreateTaskCredential)
	mux.HandleFunc("PUT /api/tasks/{id}/credentials/{cid}", s.pgUpdateTaskCredential)
	mux.HandleFunc("DELETE /api/tasks/{id}/credentials/{cid}", s.pgDeleteTaskCredential)
	mux.HandleFunc("POST /api/tasks/{id}/credentials/{cid}/check", s.pgCheckTaskCredential)
	// 任务级资产拦截/允许规则
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	mux.HandleFunc("POST /api/tasks/batch", s.createTasksBatch)
	mux.HandleFunc("POST /api/tasks/{id}/restart", s.restartTask)
	mux.HandleFunc("GET /api/sidebar-status", s.sidebarStatus)
	mux.HandleFunc("GET /api/webshells", s.listWebshells)
	mux.HandleFunc("POST /api/webshells", s.createWebshell)
	mux.HandleFunc("POST /api/webshells/probe-all", s.probeAllWebshells)
	mux.HandleFunc("PUT /api/webshells/{id}", s.updateWebshell)
	mux.HandleFunc("DELETE /api/webshells/{id}", s.deleteWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/exec", s.execWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/probe", s.probeWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/register-asset", s.registerWebshellAsset)
	mux.HandleFunc("GET /api/webshells/{id}/audit", s.webshellAudit)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)

	// 工作空间文件管理器（针对 workDir）
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // 目标管理:列出本任务全部目标
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // 目标管理:人工新增目标(复活任务)
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // 目标管理:修改目标(复活任务)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // 目标管理:硬删除目标(不复活)
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // 约束管理:列出本任务操作约束
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // 约束管理:新增约束(不通知 planner)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // 约束管理:修改约束
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // 约束管理:删除约束
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts", s.listTaskArtifacts)
	mux.HandleFunc("PATCH /api/tasks/{id}/artifacts/{aid}", s.patchTaskArtifact)
	mux.HandleFunc("DELETE /api/tasks/{id}/artifacts/{aid}", s.deleteTaskArtifact)
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/scan", s.scanTaskArtifacts)
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/auto-bind", s.autoBindArtifacts)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/export", s.exportTaskArtifacts)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}", s.serveTaskArtifact)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}/preview/{page}", s.serveArtifactPreview)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}/data-preview", s.serveArtifactDataPreview)
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/{aid}/preview", s.regenerateArtifactPreview)
	mux.HandleFunc("GET /api/tasks/{id}/crs", s.taskCRSOverview)
	mux.HandleFunc("POST /api/tasks/{id}/crs/blackboard/breakthrough", s.taskCRSBreakthrough)
	mux.HandleFunc("POST /api/tasks/{id}/crs/blackboard/promote", s.taskCRSPromoteChain)
	mux.HandleFunc("PUT /api/tasks/{id}/bounty-scope", s.taskUpdateBountyScope)
	mux.HandleFunc("POST /api/tasks/{id}/crs/fuzz/{sessionID}/stop", s.taskCRSStopFuzzSession)
	mux.HandleFunc("POST /api/tasks/{id}/crs/api-fuzz/{sessionID}/stop", s.taskCRSStopAPIFuzzSession)
	mux.HandleFunc("PUT /api/tasks/{id}/playwright-profile", s.taskSetPlaywrightProfile)
	mux.HandleFunc("GET /api/tasks/{id}/computer/state", s.taskComputerState)
	mux.HandleFunc("POST /api/tasks/{id}/computer/open", s.taskComputerOpen)
	mux.HandleFunc("POST /api/tasks/{id}/computer/control", s.taskComputerControl)
	mux.HandleFunc("POST /api/tasks/{id}/computer/sync", s.taskComputerSync)
	mux.HandleFunc("POST /api/tasks/{id}/computer/tab", s.taskComputerSelectTab)
	mux.HandleFunc("POST /api/tasks/{id}/computer/burp-chain", s.taskComputerBurpChain)
	mux.HandleFunc("POST /api/tasks/{id}/computer/challenge/resolve", s.taskComputerResolveChallenge)
	mux.HandleFunc("GET /api/tasks/{id}/computer/ws", s.taskComputerWS)
	mux.HandleFunc("GET /api/tasks/{id}/crs/burp/status", s.taskCRSBurpStatus)
	mux.HandleFunc("POST /api/tasks/{id}/crs/burp/sync-scope", s.taskCRSBurpSyncScope)
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("PUT /api/tasks/{id}/capability", s.updateTaskCapability)
	mux.HandleFunc("GET /api/capability/schema", s.getCapabilitySchema)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // 重跑单条 blocked/exhausted/stopped 意图
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // 批量重跑本任务全部 blocked 意图
	mux.HandleFunc("POST /api/active", s.setActive)

	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)
	mux.HandleFunc("GET /api/tokens/cost", s.pgUsageCost)
	mux.HandleFunc("GET /api/tools/inventory", s.toolsInventory)
	mux.HandleFunc("GET /api/tools/extension-browsers", s.extensionBrowsersMatrix)
	mux.HandleFunc("GET /api/hexstrike/status", s.hexstrikeStatus)
	mux.HandleFunc("GET /api/agents/{key}/llm-prompt-overrides", s.pgAgentPromptOverrides)
	mux.HandleFunc("PUT /api/agents/{key}/llm-prompt-overrides/{profile_id}", s.pgSaveAgentPromptOverride)
	mux.HandleFunc("DELETE /api/agents/{key}/llm-prompt-overrides/{profile_id}", s.pgDeleteAgentPromptOverride)
	mux.HandleFunc("GET /api/agents/{key}/llm-route", s.pgAgentLLMRoute)
	mux.HandleFunc("POST /api/llm/vision-probe", s.llmVisionProbe)
	mux.HandleFunc("POST /api/llm/context-probe", s.llmContextProbe)
	mux.HandleFunc("POST /api/llm/thinking-probe", s.llmThinkingProbe)
	mux.HandleFunc("GET /api/llm/quotas", s.listLLMQuotas)
	mux.HandleFunc("POST /api/llm/quotas/refresh", s.refreshAllLLMQuotas)
	mux.HandleFunc("POST /api/llm/profiles/{id}/quota", s.saveLLMQuota)
	mux.HandleFunc("POST /api/llm/profiles/{id}/quota/refresh", s.refreshLLMQuotaHandler)
	mux.HandleFunc("GET /api/llm/presets", s.llmPresets)
	mux.HandleFunc("GET /api/llm/model-meta", s.llmModelMeta)
	mux.HandleFunc("POST /api/llm/check", s.llmCheck)
	mux.HandleFunc("POST /api/llm/url-hint", s.llmURLHint)
	mux.HandleFunc("POST /api/llm/probe", s.llmProbe)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("GET /api/exploration/findings/groups", s.findingGroups)
	mux.HandleFunc("GET /api/exploration/findings/asset-tree", s.findingAssetTree)
	mux.HandleFunc("GET /api/exploration/findings/stats", s.findingStats)
	mux.HandleFunc("GET /api/exploration/findings/export", s.findingsExport)
	mux.HandleFunc("GET /api/report/export", s.exportTaskDocx)
	mux.HandleFunc("GET /api/findings/{id}/export", s.exportFindingDocx)
	mux.HandleFunc("POST /api/findings/{id}/report/regenerate", s.regenerateFindingReport)
	mux.HandleFunc("GET /api/findings/{id}/regression", s.findingRegression)
	mux.HandleFunc("POST /api/findings/{id}/regression/check", s.checkFindingRegression)
	s.registerFindingTraffic(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/lineage", s.findingLineage)
	mux.HandleFunc("POST /api/exploration/findings/{id}/deepen", s.deepenFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("GET /api/exploration/findings/retests/active", s.listActiveFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/retests", s.startFindingRetest)
	mux.HandleFunc("GET /api/tasks/{id}/retest-candidates", s.listTaskRetestCandidates)
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", s.patchFinding)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}", s.deleteFinding)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/nodes", s.explorationNodes)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/history", s.activityHistory)
	mux.HandleFunc("GET /api/exploration/main-sessions", s.mainSessions)
	mux.HandleFunc("POST /api/exploration/main-session/new", s.newMainSession)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)
	mux.HandleFunc("GET /api/tokens/usage", s.pgUsageStats) // 全局 llm_usage 聚合（仪表盘新版视图）

	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("GET /api/traffic/retention", s.getTrafficRetention)
	mux.HandleFunc("POST /api/traffic/retention", s.runTrafficRetentionHandler)
	mux.HandleFunc("GET /api/cleanup/jobs", s.listCleanupJobs)
	mux.HandleFunc("POST /api/cleanup/jobs/{id}/retry", s.retryCleanupJob)
	mux.HandleFunc("GET /api/diagnostics/export", s.handleDiagnosticsExport)
	mux.HandleFunc("GET /api/resource", s.resourceGet)
	mux.HandleFunc("PUT /api/resource", s.resourcePut)
	mux.HandleFunc("POST /api/resource/retune", s.resourceRetune)
	mux.HandleFunc("GET /api/hostenv/status", s.hostenvStatus)
	mux.HandleFunc("PUT /api/hostenv/sources", s.hostenvSaveSources)
	mux.HandleFunc("POST /api/hostenv/install", s.hostenvInstall)
	mux.HandleFunc("POST /api/hostenv/install-batch", s.hostenvInstallBatch)
	mux.HandleFunc("GET /api/hostenv/jobs/{id}", s.hostenvJob)
	mux.HandleFunc("POST /api/hostenv/jobs/{id}/cancel", s.hostenvCancel)
	mux.HandleFunc("POST /api/hostenv/proxy-check", s.hostenvProxyCheck)
	mux.HandleFunc("GET /api/hostenv/fix", s.hostFixGet)
	mux.HandleFunc("POST /api/hostenv/fix", s.hostFixCreate)
	mux.HandleFunc("GET /api/c2/config", s.c2ConfigGet)
	mux.HandleFunc("PUT /api/c2/config", s.c2ConfigPut)
	mux.HandleFunc("GET /api/listeners", s.listenerList)
	mux.HandleFunc("POST /api/listeners", s.listenerStart)
	mux.HandleFunc("GET /api/listeners/{name}", s.listenerSessions)
	mux.HandleFunc("POST /api/listeners/{name}/stop", s.listenerStop)
	mux.HandleFunc("GET /api/c2n/capabilities", s.c2GetCapabilities)
	mux.HandleFunc("GET /api/c2n/listeners", s.c2ListListeners)
	mux.HandleFunc("POST /api/c2n/listeners", s.c2CreateListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/start", s.c2StartListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/stop", s.c2StopListener)
	mux.HandleFunc("DELETE /api/c2n/listeners/{id}", s.c2DeleteListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/payload", s.c2GeneratePayload)
	mux.HandleFunc("GET /api/c2n/sessions", s.c2ListSessions)
	mux.HandleFunc("POST /api/c2n/sessions/{id}/approve", s.c2SessionApprove)
	mux.HandleFunc("GET /api/c2n/sessions/{id}/tasks", s.c2SessionTasks)
	mux.HandleFunc("POST /api/c2n/sessions/{id}/tasks", s.c2SessionTasks)
	mux.HandleFunc("POST /api/c2n/tasks/{id}/approve", s.c2TaskApprove)
	mux.HandleFunc("POST /api/c2n/tasks/{id}/cancel", s.c2TaskCancel)
	mux.HandleFunc("GET /api/c2n/events", s.c2ListEvents)
	mux.HandleFunc("GET /api/payload-lab/templates", s.payloadLabTemplates)
	mux.HandleFunc("POST /api/payload-lab/build", s.payloadLabBuild)
	mux.HandleFunc("GET /api/payload-lab/builds", s.payloadLabBuilds)
	mux.HandleFunc("GET /api/payload-lab/builds/{id}/download", s.payloadLabDownload)
	mux.HandleFunc("POST /api/payload-lab/scan", s.payloadLabScan)
	mux.HandleFunc("GET /api/payloads/patt/status", s.pattStatus)
	mux.HandleFunc("POST /api/payloads/patt/sync", s.pattSync)
	mux.HandleFunc("GET /api/payloads/patt/categories", s.pattCategories)
	mux.HandleFunc("GET /api/payloads/patt/search", s.pattSearch)
	mux.HandleFunc("GET /api/payloads/patt/file", s.pattFile)
	mux.HandleFunc("GET /api/tasks/{id}/egress", s.taskEgress)
	mux.HandleFunc("GET /api/tls/status", s.tlsStatus)
	mux.HandleFunc("PUT /api/tls/settings", s.tlsSaveSettings)
	mux.HandleFunc("POST /api/tls/import", s.tlsImport)
	mux.HandleFunc("POST /api/tls/selfsigned", s.tlsSelfSigned)
	mux.HandleFunc("POST /api/tls/acme", s.tlsACMECreate)
	mux.HandleFunc("POST /api/tls/acme/cancel", s.tlsACMECancel)
	mux.HandleFunc("GET /api/tls/ca.pem", s.tlsCA)
	mux.HandleFunc("POST /api/tls/restart", s.tlsRestart)
	mux.HandleFunc("GET /api/proxypool", s.proxyPoolGet)
	mux.HandleFunc("PUT /api/proxypool", s.proxyPoolPut)
	mux.HandleFunc("POST /api/proxypool/bulk", s.proxyPoolBulk)
	mux.HandleFunc("POST /api/proxypool/check", s.proxyPoolCheck)
	mux.HandleFunc("POST /api/proxypool/detect-local", s.proxyPoolDetectLocal)
	mux.HandleFunc("POST /api/proxypool/subscription/fetch", s.proxyPoolSubscriptionFetch)
	mux.HandleFunc("GET /api/proxypool/mihomo", s.proxyPoolMihomoStatus)
	mux.HandleFunc("POST /api/proxypool/mihomo/install", s.proxyPoolMihomoInstall)
	mux.HandleFunc("POST /api/proxypool/mihomo/start", s.proxyPoolMihomoStart)
	mux.HandleFunc("POST /api/proxypool/mihomo/delays", s.proxyPoolMihomoDelays)
	mux.HandleFunc("POST /api/proxypool/mihomo/switch", s.proxyPoolMihomoSwitch)
	mux.HandleFunc("POST /api/proxypool/mihomo/stop", s.proxyPoolMihomoStop)
	mux.HandleFunc("GET /api/egress/ssh", s.listSSHProviders)
	mux.HandleFunc("POST /api/egress/ssh", s.createSSHProvider)
	mux.HandleFunc("DELETE /api/egress/ssh/{id}", s.deleteSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/start", s.startSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/stop", s.stopSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/use", s.useSSHProvider)
	mux.HandleFunc("GET /api/commands", s.pgListCommands)
	mux.HandleFunc("GET /api/commands/stats", s.pgToolStats) // 按工具聚合调用次数
	mux.HandleFunc("GET /api/llm/records", s.pgListLLMRecords)
	mux.HandleFunc("DELETE /api/llm/records", s.pgDeleteLLMRecords)
	mux.HandleFunc("GET /api/llm/records/tasks", s.pgLLMTasks)
	mux.HandleFunc("GET /api/llm/records/by-model", s.pgTokenByModel) // 按模型聚合本任务 token 用量
	mux.HandleFunc("GET /api/llm/records/{id}", s.pgGetLLMRecord)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("GET /api/settings/schema", s.getSettingsSchema)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	// 漏洞 IM 推送。渠道是「多实例 + 各自过滤规则」的资源，因此独立成一组
	// REST 接口，而不是塞进扁平的 /api/settings 键值里。
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	mux.HandleFunc("GET /api/notify/channels", s.notifyListChannels)
	mux.HandleFunc("POST /api/notify/channels", s.notifyCreateChannel)
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.notifyUpdateChannel)
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyDeleteChannel)
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyTestChannel)
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyListDeliveries)
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("GET /api/chat/mentions", s.searchChatMentions)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/chat/upload", s.chatUpload) // 方式1 文件上传:落到会话/任务工作目录 uploads/
	mux.HandleFunc("GET /api/tasks/{id}/chat/status", s.taskChatStatus)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)

	// --- 管理后台 API (PostgreSQL 数据源; 新版数据库与管理后台方案) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/prompt/chain", s.pgAgentPromptChain)
	mux.HandleFunc("GET /api/agents/{key}/llm-effort-overrides", s.pgAgentEffortOverrides)
	mux.HandleFunc("PUT /api/agents/{key}/llm-effort-overrides/{profile_id}", s.pgSaveAgentEffortOverride)
	mux.HandleFunc("DELETE /api/agents/{key}/llm-effort-overrides/{profile_id}", s.pgDeleteAgentEffortOverride)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// 内置工具目录（描述/参数默认值可改、按 agent 绑定；key 与 handler 在代码层）
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("GET /api/settings/burp", s.getBurpSettings)
	mux.HandleFunc("PUT /api/settings/burp", s.putBurpSettings)
	mux.HandleFunc("POST /api/settings/burp/test", s.testBurpSettings)
	mux.HandleFunc("GET /api/settings/android-lab", s.getAndroidLabSettings)
	mux.HandleFunc("PUT /api/settings/android-lab", s.putAndroidLabSettings)
	mux.HandleFunc("POST /api/settings/android-lab/test", s.testAndroidLabSettings)
	mux.HandleFunc("POST /api/settings/android-lab/discover", s.discoverAndroidLabDevices)
	mux.HandleFunc("POST /api/settings/android-lab/pair", s.pairAndroidLabDevice)
	mux.HandleFunc("POST /api/settings/android-lab/sync", s.syncAndroidLab)
	mux.HandleFunc("GET /api/settings/android-lab/actions", s.getAndroidLabDeviceActions)
	mux.HandleFunc("POST /api/settings/android-lab/actions/push", s.pushAndroidLabDeviceActions)
	mux.HandleFunc("POST /api/settings/android-lab/snapshot", s.androidLabSnapshotAction)
	mux.HandleFunc("POST /api/settings/android-lab/proxy", s.androidLabProxyAction)
	mux.HandleFunc("GET /api/android-lab/events", s.androidLabEvents)
	mux.HandleFunc("GET /api/android-lab/playbook", s.androidLabPlaybook)
	mux.HandleFunc("POST /api/android-lab/playground", s.androidLabPlaygroundRun)
	mux.HandleFunc("GET /api/android-lab/ws", s.androidLabWS)
	mux.HandleFunc("GET /api/tasks/{id}/android-lab/ws", s.taskAndroidLabWS)
	mux.HandleFunc("GET /api/tasks/{id}/android-lab/playbook", s.androidLabPlaybook)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp/presets", s.mcpGetPresets)
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	mux.HandleFunc("POST /api/mcp/{id}/test", s.pgTestMCP)
	mux.HandleFunc("POST /api/mcp/{id}/approve", s.pgApproveMCP)
	// 资产同步 — ScopeSentry 数据源
	mux.HandleFunc("GET /api/sync/scopesentry/status", s.syncSSStatus)
	mux.HandleFunc("POST /api/sync/scopesentry/datasource", s.syncSSDatasource)
	mux.HandleFunc("GET /api/sync/scopesentry/projects", s.syncSSProjects)
	mux.HandleFunc("GET /api/sync/scopesentry/tasks", s.syncSSTasks)
	mux.HandleFunc("POST /api/sync/scopesentry/sync", s.syncSSRun)
	mux.HandleFunc("GET /api/sync/scopesentry/schedule", s.getSSSyncSchedule)
	mux.HandleFunc("PUT /api/sync/scopesentry/schedule", s.putSSSyncSchedule)
	// Continuous Patch Watch, Semantic Diff, Version Recon & Draft A/B Execution
	mux.HandleFunc("GET /api/patch-watch/sources", s.listOrCreatePatchWatchSources)
	mux.HandleFunc("POST /api/patch-watch/sources", s.listOrCreatePatchWatchSources)
	mux.HandleFunc("PATCH /api/patch-watch/sources/{id}", s.patchOrDeleteWatchSource)
	mux.HandleFunc("DELETE /api/patch-watch/sources/{id}", s.patchOrDeleteWatchSource)
	mux.HandleFunc("POST /api/patch-watch/sources/{id}/poll", s.pollPatchWatchSource)
	mux.HandleFunc("POST /api/patch-watch/{id}/webhook", s.handlePatchWatchWebhook)
	mux.HandleFunc("GET /api/patch-watch/events", s.listPatchDiffEvents)
	mux.HandleFunc("GET /api/patch-watch/events/{id}", s.getPatchDiffEventDetail)
	mux.HandleFunc("POST /api/patch-watch/analyze", s.analyzeAdhocPatchDiff)
	mux.HandleFunc("POST /api/patch-watch/events/{id}/draft", s.draftPatchDiffEvent)
	mux.HandleFunc("POST /api/patch-watch/events/{id}/execute", s.executePatchDiffEvent)
	mux.HandleFunc("POST /api/patch-watch/resolve-upstream", s.resolveUpstreamPatchDiff)
	mux.HandleFunc("GET /api/patch-watch/settings", s.getPatchWatchSettings)
	mux.HandleFunc("PUT /api/patch-watch/settings", s.putPatchWatchSettings)
	mux.HandleFunc("GET /api/tasks/{id}/version-recon", s.taskVersionRecon)
	mux.HandleFunc("POST /api/tasks/{id}/version-recon", s.taskVersionRecon)
	// Skill CRUD (文件系统)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)   // 未命中(想调但不存在)的 skill 名
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // 单个 skill 的最近调用
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP 资源侧可见性（更具体的 skill 路由会优先匹配）
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// Skill 可见性（按名称，更具体，优先于上面的通配路由）
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM 多 profile
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	mux.HandleFunc("GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy)
	mux.HandleFunc("POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgLLMPoolReset)
	mux.HandleFunc("POST /api/llm/models", s.pgListModels)

	// 拦截规则管理
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)

	// 资产拦截规则管理（全局黑名单：域名/IP/URL/CIDR）
	mux.HandleFunc("GET /api/asset-intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/asset-intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/asset-intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/asset-intercept/rules/{id}", s.assetInterceptDeleteRule)
	mux.HandleFunc("POST /api/asset-intercept/rules/{id}/toggle", s.assetInterceptToggleRule)

	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/history/{id}", s.interceptDetail)
	mux.HandleFunc("GET /api/intercept/history/{id}/execution", s.interceptExecution)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/judge/usage", s.interceptJudgeUsage) // 兜底审批累计 token 用量

	// Playwright 交互式浏览器登录与 Auth StorageState 会话控制台
	mux.HandleFunc("GET /api/playwright/sessions", s.pwListSessions)
	mux.HandleFunc("POST /api/playwright/sessions", s.pwCreateSession)
	mux.HandleFunc("GET /api/playwright/sessions/{id}/snapshot", s.pwSnapshot)
	mux.HandleFunc("POST /api/playwright/sessions/{id}/action", s.pwAction)
	mux.HandleFunc("DELETE /api/playwright/sessions/{id}/actions", s.pwClearActions)
	mux.HandleFunc("POST /api/playwright/sessions/{id}/save", s.pwSaveSessionState)
	mux.HandleFunc("DELETE /api/playwright/sessions/{id}", s.pwCloseSession)
	mux.HandleFunc("GET /api/playwright/states/{name}", s.pwGetState)
	mux.HandleFunc("POST /api/playwright/states", s.pwImportState)
	mux.HandleFunc("DELETE /api/playwright/states/{name}", s.pwDeleteState)

	// 知识库（KB v2）：管理页列表/统计/facets + 检索质量摘要。
	mux.HandleFunc("GET /api/knowledge", s.kbList)
	mux.HandleFunc("POST /api/knowledge", s.kbCreate)
	mux.HandleFunc("GET /api/knowledge/stats", s.kbStats)
	mux.HandleFunc("GET /api/knowledge/facets", s.kbFacets)
	mux.HandleFunc("GET /api/knowledge/retrieval-stats", s.kbRetrievalStats)
	mux.HandleFunc("PATCH /api/knowledge/{id}", s.kbUpdate)
	mux.HandleFunc("DELETE /api/knowledge/{id}", s.kbDelete)

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (public — auth is enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := cors(s.requireAuth(mux))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/", s.webuiHandler())
	return securityHeaders(root)
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ok": true, "service": "artex"}
	if tok := extractToken(r); tok != "" && s.verifySessionJWT(tok) {
		out["version"] = BuildVersion
		out["web_build"] = BuildWeb
	}
	writeJSON(w, 200, out)
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"service": "artex", "version": BuildVersion, "web_build": BuildWeb})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	inFlight := 0
	goalsTotal := st["goal"]
	goalsMet := 0
	if s.m != nil && s.m.pg != nil && t.Store != nil && t.Store.ID() > 0 {
		_ = s.m.pg.QueryRowContext(r.Context(), `
SELECT
  COUNT(*) FILTER (WHERE kind='intent' AND state='running'),
  COUNT(*) FILTER (WHERE kind='goal'),
  COUNT(*) FILTER (WHERE kind='goal' AND state='met')
FROM exploration_nodes
WHERE exploration_id=$1`, t.Store.ID()).Scan(&inFlight, &goalsTotal, &goalsMet)
	} else {
		inFlight = st["intent_running"]
		goalsMet = st["goal_met"]
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"peak_hold":     t.lifecycleSnapshot().PeakHold,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   goalsTotal,
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, _ := s.m.PG().TaskListMetricsAll()
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for run-duration display.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	s.m.SyncBrowserMCP()
	// resume the engine for the opened task (idempotent — no-op if already running).
	// 排队/暂停/峰谷挂起中的任务:仅设为活跃可查看,不启动引擎(维持并发上限与暂停屏障)。
	if t, ok := s.m.Task(req.ID); ok {
		lc := t.lifecycleSnapshot()
		if !lc.Queued && !lc.Paused && !lc.PeakHold {
			s.engine.Run(s.ctx, t)
		}
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法控制意图")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // cancel(删除)时必填:删除原因
		Mode   string `json:"mode"`   // cancel 专用:soft(默认,假删除)| hard(真删除,级联移除独占子孙)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent 重跑一条没跑成功的意图(blocked/exhausted/stopped):把它置回 open,worker
// 会重新认领、从头再跑(已写回图谱的 fact/finding/asset 保留);若任务已终态/暂停则顺带复活。
// 用于「出错的 work 点击继续运行」——网络/LLM 抖动导致 blocked 后可一键重试。
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "该意图不是可重跑状态(仅 blocked/exhausted/stopped 可重跑)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s 意图 #%d 已重开(重跑)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked 批量重跑本任务全部 blocked 意图(适合一次网络/LLM 断连导致多条 blocked 后
// 一键全部重试),置回 open 并复活任务;返回重开的条数。
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	before := make([]*db.Node, 0)
	if s.m != nil && s.m.pg != nil && t.Store != nil && t.Store.ID() > 0 {
		rows, qerr := s.m.pg.QueryContext(r.Context(), `
SELECT id, COALESCE(blocked_reason, '')
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='blocked'`, t.Store.ID())
		if qerr != nil {
			writeErr(w, 500, qerr.Error())
			return
		}
		for rows.Next() {
			var nid int64
			var br string
			if serr := rows.Scan(&nid, &br); serr != nil {
				rows.Close()
				writeErr(w, 500, serr.Error())
				return
			}
			before = append(before, &db.Node{ID: nid, State: "blocked", BlockedReason: br})
		}
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			writeErr(w, 500, rerr.Error())
			return
		}
		rows.Close()
	} else {
		intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, intent := range intents {
			if intent.State == "blocked" {
				cp := *intent
				before = append(before, &cp)
			}
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s 批量重开 %d 条 blocked 意图", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		AllowInternal   bool    `json:"allow_internal"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = model-inferred/default; cap at MaxContextWindowK (2048K)
		if k > agent.MaxContextWindowK {
			k = agent.MaxContextWindowK
		}
		cfg.ContextWindowK = k
	}
	usedStoredKey := false
	var storedBase, storedProxy string
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep existing key if not re-entered
		storedBase = s.llmCfg.BaseURL
		storedProxy = s.llmCfg.Proxy
		s.cfgMu.Unlock()
		usedStoredKey = cfg.APIKey != ""
	}
	if usedStoredKey {
		reqBase := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
		boundBase := strings.TrimRight(strings.TrimSpace(storedBase), "/")
		if reqBase != "" && boundBase != "" && !strings.EqualFold(reqBase, boundBase) {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked setLLM stored-key base_url override req=%q", reqBase))
			writeErr(w, 403, "安全限制：不能将已保存的 API Key 发送到不同的 BaseURL；如需更换端点请显式输入 api_key")
			return
		}
		reqProxy := strings.TrimSpace(cfg.Proxy)
		boundProxy := strings.TrimSpace(storedProxy)
		if reqProxy != "" && reqProxy != boundProxy {
			guard.RecordSecurityEvent("ssrf", "high", "blocked setLLM stored-key proxy override")
			writeErr(w, 403, "安全限制：不能将已保存的 API Key 通过未绑定的自定义代理转发；如需更改代理请显式输入 api_key")
			return
		}
	}
	if s != nil && s.m != nil {
		controlPorts := s.activeControlPorts()
		if baseTrim := strings.TrimSpace(cfg.BaseURL); baseTrim != "" {
			if err := validateServiceEndpointURL(r.Context(), baseTrim, req.AllowInternal, controlPorts...); err != nil {
				guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked setLLM base_url=%q err=%v", baseTrim, err))
				writeErr(w, 400, "base_url 被安全策略拦截: "+err.Error())
				return
			}
		}
		if proxyTrim := strings.TrimSpace(cfg.Proxy); proxyTrim != "" {
			if err := validateProxyURL(r.Context(), proxyTrim, controlPorts...); err != nil {
				guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked setLLM proxy err=%v", err))
				writeErr(w, 400, "proxy 被安全策略拦截: "+err.Error())
				return
			}
		}
	}
	if cfg.APIKey == "" && !isProbeAuthlessLocal(cfg.BaseURL, cfg.Model) {
		writeErr(w, 400, "api_key required")
		return
	}
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	if _, ok := s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string `json:"provider"`
		Model            string `json:"model"`
		BaseURL          string `json:"base_url"`
		Proxy            string `json:"proxy"`
		APIKey           string `json:"api_key"`
		ThinkingType     string `json:"thinking_type"`
		ReasoningEffort  string `json:"reasoning_effort"`
		ProfileID        *int64 `json:"profile_id"`         // 测已存 profile 时传入：api_key 为空则用它存的 key
		Streaming        *bool  `json:"streaming"`          // 省略=流式，与保存 profile 时同一套默认
		SessionHeaderKey string `json:"session_header_key"` // 非空=测试时也带该自定义会话头，值为一次性随机 session id
		UserAgent        string `json:"user_agent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	cfg.SessionHeaderKey = req.SessionHeaderKey
	cfg.UserAgent = req.UserAgent
	usedStoredKey := false
	boundBaseURL := ""
	boundProxy := ""
	if req.ProfileID != nil && (cfg.APIKey == "" || cfg.SessionHeaderKey == "" || cfg.UserAgent == "") {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if cfg.APIKey == "" {
				cfg.APIKey = p.APIKey
				usedStoredKey = true
				boundBaseURL = strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
				boundProxy = strings.TrimSpace(p.Proxy)
			}
			if cfg.SessionHeaderKey == "" {
				cfg.SessionHeaderKey = p.SessionHeaderKey
			}
			if cfg.UserAgent == "" {
				cfg.UserAgent = p.UserAgent
			}
		}
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		if s.llmCfg.APIKey != "" {
			cfg.APIKey = s.llmCfg.APIKey
			usedStoredKey = true
			boundBaseURL = strings.TrimRight(strings.TrimSpace(s.llmCfg.BaseURL), "/")
			boundProxy = strings.TrimSpace(s.llmCfg.Proxy)
		}
		s.cfgMu.Unlock()
	}
	if usedStoredKey {
		reqBase := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
		reqProxy := strings.TrimSpace(req.Proxy)
		if reqBase != "" && boundBaseURL != "" && !strings.EqualFold(reqBase, boundBaseURL) {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testLLM stored-key base_url override req=%q", reqBase))
			writeErr(w, 403, "安全限制：不能将已保存的 API Key 发送到其他 BaseURL；如需更换端点请显式输入 api_key")
			return
		}
		if reqProxy != "" && reqProxy != boundProxy {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testLLM stored-key proxy override"))
			writeErr(w, 403, "安全限制：不能将已保存的 API Key 通过未绑定的自定义代理转发；如需更改代理请显式输入 api_key")
			return
		}
	}
	if cfg.BaseURL != "" {
		if err := sandbox.ValidateExternalURL(r.Context(), cfg.BaseURL, false, false, s.activeControlPorts()...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testLLM base_url=%q err=%v", cfg.BaseURL, err))
			writeErr(w, 400, "base_url 被安全策略拦截: "+err.Error())
			return
		}
	}
	if cfg.Proxy != "" {
		if err := validateProxyURL(r.Context(), cfg.Proxy, s.activeControlPorts()...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testLLM proxy=%q err=%v", cfg.Proxy, err))
			writeErr(w, 400, "proxy 被安全策略拦截: "+err.Error())
			return
		}
	}
	if cfg.APIKey == "" && !agent.IsLocalAuthlessEndpoint(cfg.BaseURL, cfg.Model) {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "未提供 API Key"})
		return
	}
	if !usedStoredKey && cfg.BaseURL != "" {
		if norm := llmpresets.NormalizeBaseURL(cfg.Provider(), cfg.BaseURL); norm.Confident && norm.Normalized != "" {
			cfg.BaseURL = norm.Normalized
		}
	}
	// 重试参数【不】带进连接测试:测试有 30s 硬超时,把配置的重试次数/长间隔叠上去
	// 只会让一个本来能用的端点测成"超时失败"。测试看的是"这个端点通不通",重试节奏
	// 是跑起来之后的事。
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// 回传模型实际回复，让"测试通过"有据可查：看得见它确实说了话，而不只是 HTTP 200。
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type createTaskTargetArtifactReq struct {
	Kind            string   `json:"kind"` // web | android | extension
	URL             string   `json:"url,omitempty"`
	Path            string   `json:"path,omitempty"`
	PackageName     string   `json:"package_name,omitempty"`
	BrowserEngines  []string `json:"browser_engines,omitempty"`
	InstallToDevice bool     `json:"install_to_device,omitempty"`
}

type createTaskReq struct {
	Name                 string   `json:"name,omitempty"` // 可选任务名称;省略/空=未命名
	CategoryID           *int64   `json:"category_id,omitempty"`
	Description          string   `json:"description"`
	Goal                 string   `json:"goal"`
	LLMProfileID         *int64   `json:"llm_profile_id,omitempty"`    // 指定运行本任务的 LLM 配置;省略/null=用激活配置
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"`   // 有序任务级配置链;第一项初始生效
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"`   // 仅直接、只读继承的来源任务
	CompanyIDs           []int64  `json:"company_ids,omitempty"`       // 关联企业范围并快照关联当前企业资产;不复制资产或强制生成意图
	TimeoutSeconds       int      `json:"timeout_seconds"`             // 任务级超时(秒);0/省略=不限时
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds"`      // planner 心跳触发间隔(秒);0/省略=默认600(10min);下限=默认=600,低于自动抬到600
	SeedFirstIntent      *bool    `json:"seed_first_intent,omitempty"` // 创建时直接下发一条种子意图(内容=描述+目标),让 worker 免等首轮 planner 直接开跑;省略/null=默认关闭,走标准先规划再执行。显式传 true 才开(CTF 常一 work 解决时可省掉开跑前的 planner 轮)。
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"`  // 资产覆盖度功能;省略/null=默认开(true)。false=关闭覆盖度计算/展示/自动累积范围+隐藏 add_task_scope/list_untested_assets。company 关联不受影响。
	// InterceptRules 任务级资产拦截/允许规则(创建时录入,存 task_intercept_rules,不进全局表)。
	InterceptRules      []taskInterceptRuleReq        `json:"intercept_rules,omitempty"`
	ProgramProfile      *db.ProgramProfile            `json:"program_profile,omitempty"`
	Credentials         []createTaskCredentialReq     `json:"credentials,omitempty"`
	VerifyCredentials   bool                          `json:"verify_credentials,omitempty"`
	TargetArtifacts     []createTaskTargetArtifactReq `json:"target_artifacts,omitempty"`
	CapabilityLevel     *int                          `json:"capability_level,omitempty"` // 0/nil=inherit, 1..22 override
	CapabilityOverrides *db.CapabilityOverrides       `json:"capability_overrides,omitempty"`
	StealthMode         *string                       `json:"stealth_mode,omitempty"` // inherit/""/off/balanced/strict
}

func (s *Server) extensionBrowsersMatrix(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	res, err := agent.DetectExtensionBrowsers(ctx)
	if err != nil {
		writeJSON(w, 200, map[string]any{"status": "error", "error": err.Error(), "available_engines": []string{}, "engines": []any{}})
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) migrateTaskStagingUploads(taskID int64, artifacts []createTaskTargetArtifactReq) bool {
	if s == nil || s.m == nil || s.m.dir == "" || taskID <= 0 || len(artifacts) == 0 {
		return false
	}
	draftsRoot := filepath.Join(s.m.dir, "drafts")
	taskUploadDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "uploads")
	changed := false
	for i := range artifacts {
		raw := strings.TrimSpace(artifacts[i].Path)
		if raw == "" {
			continue
		}
		cleanSlash := filepath.ToSlash(raw)
		if !strings.Contains(cleanSlash, "drafts/") {
			continue
		}
		var srcAbs string
		if filepath.IsAbs(raw) {
			srcAbs = filepath.Clean(raw)
		} else {
			srcAbs = filepath.Clean(filepath.Join(s.m.dir, filepath.FromSlash(strings.TrimLeft(cleanSlash, "/"))))
		}
		rel, err := filepath.Rel(draftsRoot, srcAbs)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			continue
		}
		if _, serr := os.Stat(srcAbs); serr != nil {
			continue
		}
		if mkErr := os.MkdirAll(taskUploadDir, 0o770); mkErr != nil {
			continue
		}
		_ = os.Chmod(taskUploadDir, 0o2770)
		dest := uniqueUploadPath(taskUploadDir, filepath.Base(srcAbs))
		if mvErr := os.Rename(srcAbs, dest); mvErr != nil {
			// Cross-filesystem fallback: copy and remove staging source.
			inF, oErr := os.Open(srcAbs)
			if oErr != nil {
				continue
			}
			outF, cErr := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o660)
			if cErr != nil {
				_ = inF.Close()
				continue
			}
			_, cpErr := io.Copy(outF, inF)
			_ = outF.Close()
			_ = inF.Close()
			if cpErr != nil {
				_ = os.Remove(dest)
				continue
			}
			_ = os.Remove(srcAbs)
		}
		_ = os.Chmod(dest, 0o660)
		artifacts[i].Path = "uploads/" + filepath.Base(dest)
		changed = true
	}
	return changed
}

func formatTargetArtifactsBlock(artifacts []createTaskTargetArtifactReq) string {
	var lines []string
	for _, a := range artifacts {
		kind := strings.ToLower(strings.TrimSpace(a.Kind))
		u := strings.TrimSpace(a.URL)
		p := strings.TrimSpace(a.Path)
		pkg := strings.TrimSpace(a.PackageName)
		if u == "" && p == "" && pkg == "" {
			continue
		}
		switch kind {
		case "android":
			var parts []string
			if p != "" {
				parts = append(parts, "apk_path="+p)
			}
			if u != "" {
				parts = append(parts, "apk_url="+u)
			}
			if pkg != "" {
				parts = append(parts, "package="+pkg)
			}
			if a.InstallToDevice {
				parts = append(parts, "auto_install=true")
			}
			lines = append(lines, "- [Android] "+strings.Join(parts, " · "))
		case "extension":
			var parts []string
			if p != "" {
				parts = append(parts, "source="+p)
			}
			if u != "" {
				parts = append(parts, "source_url="+u)
			}
			if len(a.BrowserEngines) > 0 {
				parts = append(parts, "engines="+strings.Join(a.BrowserEngines, ","))
			}
			lines = append(lines, "- [BrowserExtension] "+strings.Join(parts, " · "))
		default:
			if u != "" {
				lines = append(lines, "- [Web/API] url="+u)
			} else if p != "" {
				lines = append(lines, "- [Artifact] path="+p)
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n【结构化目标产物（已自动写入 CRS 队列）】\n" + strings.Join(lines, "\n") + "\n"
}

func (s *Server) getProgramTaxonomies(w http.ResponseWriter, _ *http.Request) {
	taxonomies := db.PlatformTaxonomies()
	platformLabels := make(map[string]string, len(taxonomies)+1)
	for _, t := range taxonomies {
		platformLabels[t.Platform] = t.DisplayName
	}
	platformLabels["hackerone"] = "HackerOne"

	sevKeys := []string{"exceptional", db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow, "none"}
	severityMap := make(map[string]map[string]string, 4)
	for _, plat := range []string{"intigriti", "yeswehack", "hackerone", "bugcrowd"} {
		m := make(map[string]string, len(sevKeys))
		for _, k := range sevKeys {
			m[k] = db.PlatformSeverityLabel(plat, k)
		}
		severityMap[plat] = m
	}

	writeJSON(w, 200, map[string]any{
		"taxonomies":      taxonomies,
		"platform_labels": platformLabels,
		"severity_map":    severityMap,
	})
}

func (s *Server) getCapabilitySchema(w http.ResponseWriter, _ *http.Request) {
	spec := db.CapabilitySchema()
	type capabilityTierSchema struct {
		Tier        string               `json:"tier"`
		LevelMin    int                  `json:"level_min"`
		LevelMax    int                  `json:"level_max"`
		SampleLevel int                  `json:"sample_level"`
		Sample      db.CapabilityProfile `json:"sample"`
	}
	var tiers []capabilityTierSchema
	var cur *capabilityTierSchema
	for lvl := spec.MinLevel; lvl <= db.MaxCapabilityLevel; lvl++ {
		prof := db.ResolveCapabilityProfile(lvl, db.StealthOff)
		if cur == nil || cur.Tier != prof.Tier {
			if cur != nil {
				tiers = append(tiers, *cur)
			}
			cur = &capabilityTierSchema{
				Tier:        prof.Tier,
				LevelMin:    lvl,
				LevelMax:    lvl,
				SampleLevel: lvl,
				Sample:      prof,
			}
		} else {
			cur.LevelMax = lvl
			cur.SampleLevel = lvl
			cur.Sample = prof
		}
	}
	if cur != nil {
		tiers = append(tiers, *cur)
	}
	writeJSON(w, 200, map[string]any{
		"default_level":     spec.DefaultLevel,
		"min_level":         spec.MinLevel,
		"max_slider_level":  spec.MaxSliderLevel,
		"finite_max_level":  spec.FiniteMaxLevel,
		"unlimited_level":   spec.UnlimitedLevel,
		"tiers":             tiers,
		"knobs":             spec.Knobs,
		"stealth_presets":   spec.StealthPresets,
		"stealth_bounds":    spec.StealthBounds,
		"protection_bounds": spec.ProtectionBounds,
	})
}

func (s *Server) getSettingsSchema(w http.ResponseWriter, _ *http.Request) {
	plan := resource.PlanNow()
	workersDef := plan.Workers
	if workersDef <= 0 {
		workersDef = defaultConcurrencyLimit
	}
	writeJSON(w, 200, map[string]any{
		"workers_default":     workersDef,
		"concurrency_default": defaultConcurrencyLimit,
		"budget_limits": map[string]any{
			"task_tokens":    map[string]any{"min": 100_000, "max": 2_000_000_000, "allow_zero": true},
			"task_usd":       map[string]any{"min": 0.0, "max": 1_000_000.0, "allow_zero": true},
			"task_minutes":   map[string]any{"min": 0, "max": 10080, "allow_zero": true},
			"task_warn_pct":  map[string]any{"min": 50, "max": 95},
			"intent_tokens":  map[string]any{"min": minIntentBudgetTokens, "max": maxIntentBudgetTokens, "allow_zero": true},
			"intent_minutes": map[string]any{"min": 0, "max": 240, "allow_zero": true},
			"intent_modes":   []string{"soft", "hard"},
		},
		"retention_limits": map[string]any{
			"traffic_retention_days":        map[string]any{"min": 0, "max": maxTrafficRetentionDays},
			"traffic_evidence_window_hours": map[string]any{"min": 0, "max": maxTrafficEvidenceHours},
			"traffic_evidence_max_gb":       map[string]any{"min": 0, "max": maxTrafficEvidenceMaxGB},
			"storage_llm_keep_days":         map[string]any{"min": 0, "max": maxStorageLLMKeepDays},
			"storage_llm_max_rows":          map[string]any{"min": 0, "max": maxStorageLLMMaxRows},
			"compaction_max_tokens":         map[string]any{"min": 0, "max": 200000},
			"compaction_timeout_seconds":    map[string]any{"min": 0, "max": 7200},
			"compaction_max_members":        map[string]any{"min": 0, "max": 500},
		},
		"autopilot_limits": map[string]any{
			"stall_minutes":    map[string]any{"min": 3, "max": 120},
			"max_extensions":   map[string]any{"min": 0, "max": 100},
			"extend_waves":     map[string]any{"min": 0, "max": 100},
			"intent_max_hours": map[string]any{"min": 0, "max": 24},
		},
		"resource_limits": plan,
	})
}

func (s *Server) c2GetCapabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"kinds":   []string{"http", "https", "tcp"},
		"os":      []string{"linux", "windows", "macos"},
		"formats": []string{"bash", "powershell", "python"},
	})
}

func (s *Server) mcpGetPresets(w http.ResponseWriter, _ *http.Request) {
	dataDir := ""
	if s != nil {
		if strings.TrimSpace(s.dataDir) != "" {
			dataDir = s.dataDir
		} else if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
			dataDir = s.m.dir
		}
	}
	if dataDir == "" {
		dataDir = "/opt/artex/data"
	}
	burpCfg := agent.ResolveBurpConfig()
	burpMCPURL := strings.TrimSpace(burpCfg.MCPURL)
	if burpMCPURL == "" {
		burpMCPURL = "http://127.0.0.1:9876/sse"
	}
	burpRestURL := strings.TrimSpace(burpCfg.RestURL)
	if burpRestURL == "" {
		burpRestURL = "http://127.0.0.1:1337"
	}
	burpProxyURL := strings.TrimSpace(burpCfg.ProxyURL)
	if burpProxyURL == "" {
		burpProxyURL = "http://127.0.0.1:8080"
	}
	hexURL := strings.TrimSpace(os.Getenv("ARTEX_HEXSTRIKE_URL"))
	if hexURL == "" {
		hexURL = "http://127.0.0.1:8888"
	}

	type mcpPresetDTO struct {
		Name        string   `json:"name"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Transport   string   `json:"transport"`
		Command     string   `json:"command,omitempty"`
		Args        string   `json:"args,omitempty"`
		URL         string   `json:"url,omitempty"`
		Requires    string   `json:"requires,omitempty"`
		Env         string   `json:"env,omitempty"`
		Tools       []string `json:"tools,omitempty"`
	}
	presets := []mcpPresetDTO{
		{
			Name:        "playwright",
			Title:       "Playwright 浏览器",
			Description: "浏览器自动化：真实渲染页面、截图、读取 DOM、填表单。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "@playwright/mcp@latest --headless --no-sandbox",
			Requires:    "镜像已内置；裸机需 node ≥ 20",
		},
		{
			Name:        "chrome-devtools",
			Title:       "Chrome DevTools",
			Description: "Chrome 原生调试协议：性能追踪、网络请求、控制台与 DOM 检查。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "chrome-devtools-mcp@latest --headless",
			Requires:    "需本机 Chrome/Chromium",
		},
		{
			Name:        "burp",
			Title:       "Burp Suite 官方 MCP",
			Description: "直连 Burp Suite Pro 官方 MCP 扩展（proxy history、Scanner、Repeater、Sitemap）。",
			Transport:   "sse",
			URL:         burpMCPURL,
			Requires:    fmt.Sprintf("需 Burp 安装官方 MCP 扩展并开启 %s；亦可在「系统配置 → Burp Suite Pro」配置 Vault 密钥与自动级联代理", burpMCPURL),
		},
		{
			Name:        "burp-bridge",
			Title:       "Burp Suite Pro 智能桥 (REST+MCP)",
			Description: "ARTEX 三通道桥接：主动扫描、BCheck 管理、Organizer 入队、JWT/GraphQL/Intruder 与双向作用域同步。",
			Transport:   "stdio",
			Command:     "python3",
			Args:        "skills/web-hunter/scripts/burp_mcp_server.py",
			Requires:    fmt.Sprintf("REST=%s / MCP=%s / Proxy=%s（可在「系统配置 → Burp Suite Pro」统一配置）", burpRestURL, burpMCPURL, burpProxyURL),
		},
		{
			Name:        "fetch",
			Title:       "Fetch 网页抓取",
			Description: "抓取网页并把正文转成 Markdown 供分析（外部资料、文档）。",
			Transport:   "stdio",
			Command:     "uvx",
			Args:        "mcp-server-fetch",
			Requires:    "需 uv（pip install uv）",
		},
		{
			Name:        "sequential-thinking",
			Title:       "Sequential Thinking",
			Description: "分步推理草稿板：把复杂问题拆成可回退的思考链。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "@modelcontextprotocol/server-sequential-thinking",
			Requires:    "需 node ≥ 18",
		},
		{
			Name:        "memory",
			Title:       "Memory 知识库",
			Description: "跨会话持久化的实体/关系记忆（本地 JSON）。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "@modelcontextprotocol/server-memory",
			Requires:    "需 node ≥ 18",
		},
		{
			Name:        "filesystem",
			Title:       "Filesystem 文件访问",
			Description: "读写指定目录下的文件（默认限定任务数据目录）。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "@modelcontextprotocol/server-filesystem " + dataDir,
			Requires:    "需 node ≥ 18；路径按需修改",
		},
		{
			Name:        "fofa",
			Title:       "FOFA 资产测绘",
			Description: "按域名/证书/端口/指纹搜资产（内置 one-fox 通道与多账号轮换）。",
			Transport:   "stdio",
			Command:     "uv",
			Args:        "--directory mcp-servers/fofa run python fofa.py",
			Requires:    "需 uv（--with-tools 已装）；环境变量填 FOFA_EMAIL/FOFA_KEY",
		},
		{
			Name:        "quake",
			Title:       "Quake 资产测绘",
			Description: "360 Quake 官方 MCP：按 DSL 搜 IP/端口/域名/服务资产，聚合统计、企业与单位资产查询、扫描任务历史。",
			Transport:   "http",
			URL:         "https://quake.360.net/mcp/",
			Requires:    "请求头填 X-QuakeToken=<个人中心 API Token>；按平台积分计费",
			Env:         "X-QuakeToken=",
			Tools:       []string{"quake_service_data", "quake_service_aggregation", "compound_expand", "compound_expand_status", "compound_expand_result", "scan_task_history", "runtime_scan_result", "scan_target", "quake_company_asset_search", "quake_company_asset_aggregation", "quake_company_unit_search", "quake_company_unit_aggregation", "quake_company_business_info_search"},
		},
		{
			Name:        "censys",
			Title:       "Censys 资产测绘",
			Description: "Censys 官方托管 MCP：自然语言转 CenQL 搜互联网资产、主机暴露面分析、CVE 影响排查与查询语法辅助。",
			Transport:   "http",
			URL:         "https://mcp.platform.censys.io/platform/mcp/",
			Requires:    "请求头填 Authorization=Bearer <个人访问令牌> 与 X-Organization-ID=<组织ID>；该 server 列工具也要认证，填好后点「刷新」",
			Env:         "Authorization=Bearer \nX-Organization-ID=",
			Tools:       []string{"investigate_host", "discover_attack_surface", "retrieve_cve_details", "investigate_cve", "validate_censys_query", "generate_query", "generate_and_search_query", "search_field_help", "get_query_examples", "list_available_data_definition_groups", "list_available_data_definitions", "get_data_definition"},
		},
		{
			Name:        "zoomeye",
			Title:       "ZoomEye 资产测绘",
			Description: "知道创宇 ZoomEye 官方 MCP：按 dork 搜主机/Web 资产（IPv4/IPv6/网站），附漏洞库按编号或关键词查询。",
			Transport:   "stdio",
			Command:     "uvx",
			Args:        "mcp-server-zoomeye",
			Requires:    "需 uv（--with-tools 已装，首次 uvx 自动拉包）；环境变量填 ZOOMEYE_API_KEY",
			Env:         "ZOOMEYE_API_KEY=",
			Tools:       []string{"zoomeye_search", "zoomeye_vuldb_by_id", "zoomeye_vuldb_by_keyword"},
		},
		{
			Name:        "context7",
			Title:       "Context7 文档检索",
			Description: "按库名检索最新官方文档与用法（写 PoC 时查 API）。",
			Transport:   "stdio",
			Command:     "npx",
			Args:        "@upstash/context7-mcp",
			Requires:    "需 node ≥ 18；高频使用可在环境变量填 API_KEY",
		},
	}
	if _, statErr := os.Stat(filepath.Join("mcp-servers", "hexstrike-ai", "hexstrike_mcp.py")); statErr == nil {
		presets = append(presets, mcpPresetDTO{
			Name:        "hexstrike",
			Title:       "HexStrike 工具桥",
			Description: "桥接 150+ 安全工具（nmap/sqlmap/metasploit/nuclei/ghidra…），AI 统一调度。",
			Transport:   "stdio",
			Command:     "python3",
			Args:        "mcp-servers/hexstrike-ai/hexstrike_mcp.py --server " + hexURL,
			Requires:    "先把 hexstrike-ai 克隆到 mcp-servers/ 并启动 hexstrike_server.py (" + hexURL + ")",
		})
	}
	writeJSON(w, 200, map[string]any{
		"os":       runtime.GOOS,
		"data_dir": dataDir,
		"presets":  presets,
	})
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "未命名任务"
	}
	if block := formatTargetArtifactsBlock(req.TargetArtifacts); block != "" && !strings.Contains(req.Description, "【结构化目标产物") {
		req.Description = strings.TrimRight(req.Description, "\r\n") + block
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "关联任务 id 无效或重复")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("关联任务 #%d 不存在", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("关联企业无效：最多选择 %d 个有效企业", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "任务级拦截规则无效："+err.Error())
		return
	}
	if req.ProgramProfile != nil {
		if err := req.ProgramProfile.Normalize(); err != nil {
			writeErr(w, 400, "program_profile 非法："+err.Error())
			return
		}
	}
	normalizedCreds := make([]createTaskCredentialReq, 0, len(req.Credentials))
	seenCredRoles := map[string]bool{}
	for _, rawCred := range req.Credentials {
		if rawCred.Config == nil {
			continue
		}
		role := strings.TrimSpace(rawCred.Role)
		if !taskCredentialRoleRE.MatchString(role) {
			writeErr(w, 400, fmt.Sprintf("凭据 role %q 无效：需以字母开头，仅含字母/数字/_/-，最多 32 字符", role))
			return
		}
		roleKey := strings.ToLower(role)
		if seenCredRoles[roleKey] {
			writeErr(w, 400, fmt.Sprintf("凭据 role %q 重复", role))
			return
		}
		cfg := *rawCred.Config
		if !cfg.Enabled {
			continue
		}
		if err := cfg.Normalize(); err != nil {
			writeErr(w, 400, fmt.Sprintf("凭据 %s 配置无效：%v", role, err))
			return
		}
		seenCredRoles[roleKey] = true
		normalizedCreds = append(normalizedCreds, createTaskCredentialReq{Role: role, Config: &cfg})
	}
	capLevel := 0
	if req.CapabilityLevel != nil {
		if *req.CapabilityLevel < 0 || *req.CapabilityLevel > db.MaxCapabilityLevel {
			writeErr(w, 400, "capability_level 必须在 0–22 之间（0=继承全局，21=Finite Max，22=Unlimited）")
			return
		}
		capLevel = *req.CapabilityLevel
	}
	normCapOv, ovErr := db.NormalizeCapabilityOverrides(req.CapabilityOverrides)
	if ovErr != nil {
		writeErr(w, 400, "capability_overrides 非法："+ovErr.Error())
		return
	}
	stealthMode := ""
	if req.StealthMode != nil {
		normSt, stErr := db.ValidateStealthModeInput(*req.StealthMode, true)
		if stErr != nil {
			writeErr(w, 400, stErr.Error())
			return
		}
		stealthMode = normSt
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:     req.CoverageEnabled,
		InterceptRules:      interceptRules,
		ProgramProfile:      req.ProgramProfile,
		CapabilityLevel:     capLevel,
		CapabilityOverrides: normCapOv,
		StealthMode:         stealthMode,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "任务分类不存在或无效")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "关联企业不存在或无效")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if req.ProgramProfile != nil && !req.ProgramProfile.IsZero() {
		if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
			agent.RegisterTaskProgramProfile(tid, req.ProgramProfile)
			agent.ConfigureProgramRPS(tid, req.ProgramProfile.RPS)
		}
	}
	if len(req.TargetArtifacts) > 0 {
		if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
			if migrated := s.migrateTaskStagingUploads(tid, req.TargetArtifacts); migrated {
				// Update stored description with rewritten uploads/ paths after moving staging artifacts.
				if idx := strings.Index(t.Description, "\n\n【结构化目标产物"); idx >= 0 {
					baseDesc := t.Description[:idx]
					updatedDesc := baseDesc + formatTargetArtifactsBlock(req.TargetArtifacts)
					t.Description = updatedDesc
					if pg := s.m.PG(); pg != nil {
						_, _ = pg.Exec(`UPDATE tasks SET description=$2 WHERE id=$1`, tid, updatedDesc)
					}
				}
			}
			s.seedTaskTargetArtifacts(tid, req.TargetArtifacts)
		}
	}
	if len(normalizedCreds) > 0 && s.m.PG() != nil {
		if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
			for _, item := range normalizedCreds {
				cred, cerr := s.m.PG().CreateTaskCredential(r.Context(), tid, item.Role, item.Config)
				if cerr != nil {
					log.Printf("[task] 创建任务 #%s 写入凭据 %s 失败: %v", t.ID, item.Role, cerr)
					continue
				}
				if req.VerifyCredentials && cred != nil && cred.Config != nil && cred.Config.Enabled {
					res := runAuthCheck(cred.Config, s.m.AuthenticatedProxyAddrForTask(tid), s.m.ProxyCACert())
					fail := !res.OK && (res.StatusCode == 401 || res.StatusCode == 403 ||
						(cred.Config.SuccessContains != "" && !res.Matched) ||
						(cred.Config.SuccessStatus > 0 && res.StatusCode != cred.Config.SuccessStatus))
					_, _ = s.applyTaskCredentialOutcome(r.Context(), cred, res.OK, fail, res.Detail)
				}
			}
			s.invalidateTaskAgents()
		}
	}
	log.Printf("[task] 新建任务 #%s «%s» 目标: %s", t.ID, req.Description, req.Goal)
	if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
		s.refreshTaskScopeEngine(tid)
	}
	// 共享的建后流程(seed + 种子意图 + 后台目标分解 + engine.Run),与 spawn_task 复用同一段。
	// launchTask 内部异步,不阻塞 UI —— 目标分解在后台可见地进行。
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("LLM 配置 id 无效或重复")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM 配置 #%d 不存在或未设置 API Key", id)
		}
	}
	return nil
}

func (s *Server) updateTaskCapability(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		CapabilityLevel     *int            `json:"capability_level"`
		StealthMode         *string         `json:"stealth_mode"`
		CapabilityOverrides json.RawMessage `json:"capability_overrides"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	lvl := t.CapabilityLevel
	if req.CapabilityLevel != nil {
		if *req.CapabilityLevel < 0 || *req.CapabilityLevel > db.MaxCapabilityLevel {
			writeErr(w, 400, "capability_level 必须在 0–22 之间（0=继承全局，21=Finite Max，22=Unlimited）")
			return
		}
		lvl = *req.CapabilityLevel
	}
	stealth := t.StealthMode
	if req.StealthMode != nil {
		normSt, stErr := db.ValidateStealthModeInput(*req.StealthMode, true)
		if stErr != nil {
			writeErr(w, 400, stErr.Error())
			return
		}
		stealth = normSt
	}
	rawOv := strings.TrimSpace(string(req.CapabilityOverrides))
	updateOv := rawOv != ""
	var ovPtr *db.CapabilityOverrides
	if updateOv && rawOv != "null" && rawOv != "{}" {
		var parsed db.CapabilityOverrides
		if err := json.Unmarshal([]byte(rawOv), &parsed); err != nil {
			writeErr(w, 400, "capability_overrides 格式错误: "+err.Error())
			return
		}
		normOv, oerr := db.NormalizeCapabilityOverrides(&parsed)
		if oerr != nil {
			writeErr(w, 400, "capability_overrides 非法: "+oerr.Error())
			return
		}
		ovPtr = normOv
	}
	updated, err := s.m.UpdateTaskCapability(t.ID, lvl, stealth, ovPtr, updateOv)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated.Notify()
	writeJSON(w, 200, taskDTO(updated, s.resolvedTaskStatus(updated)))
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 任何生命周期状态(含终态)都可以改链:任务结束后主 Agent 对话仍走这条链,
	// 模型不可用时不换链就等于把已完成任务的交互一起锁死。
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: 未能从 %q 解析出目标 host/IP，不创建站点（请手动配置 scope）", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: 目标 %q 是 LLM 网关，拒绝作为渗透目标", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "由任务描述或目标初始化", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: 目标站点 %s", t.ID, u)
	// 不在这里 Notify:首轮是否触发统一由 engine.Run 的 HasActiveIntent 决定(种子意图任务
	// 跳过首轮)。seed 早于 Run 执行,若在此 Notify 会 buffered 到通道、被 plannerLoop 启动时
	// 消费掉而绕过 Run 的门控 → 种子任务仍误触发首轮。
}

// seedFirstIntent writes ONE open intent (summary = 描述+目标) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("完成任务目标：%s（任务：%s）", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: 下发种子意图失败: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: 已下发种子意图 #%d", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	if dto.ProgramProfile == nil && s.m.PG() != nil {
		if pp, found, err := s.m.PG().GetTaskProgramProfile(t.ID); err == nil && found && pp != nil && !pp.IsZero() {
			dto.ProgramProfile = pp
		}
	}
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	// 资产覆盖度功能关闭 → 短路返回 {enabled:false}，前端据此隐藏覆盖度卡片/进度。
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	writeJSON(w, 200, cov)
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (每种类型) + 连接用的根域名/公司节点, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — powers the coverage-graph node drawer's「关联意图 / 关联事实」。
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "需要 asset_id")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.refreshTaskScopeEngine(taskID)
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	s.refreshTaskScopeEngine(taskID)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// 无 task 参数 → 全局「发现」页：从独立 findings 表读取（任务删除后 finding 依然保留）。
	// 带 task 参数 → 仅该任务（任务概览/发现 Tab 用），从 exploration_nodes 读（任务在则节点在）。
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// 带 page/limit → 服务端分页 {items,total,...}；不带 → 裸数组（dashboard 汇总用，
		// 与 intents 端点的兼容策略一致）。筛选/排序统一下推到 SQL。
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				out = append(out, findingFromDB(f, assets))
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// for the paginated 发现 page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// findingsExport 导出发现页的漏洞。
//
//	scope   = filtered（沿用页面筛选）| all（全部）| selected（勾选的 ids）
//	format  = md-single（整合一份 .md）| md-zip（一漏洞一 .md,打包 zip）
//	          | csv | json
//	ids     = 逗号分隔的 finding id（scope=selected 时必填）
//	筛选参数 severity/status/vulnclass/task_id/q/sort 与列表接口一致（scope=filtered 用）。
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// 空 filter = 不加任何条件。
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	stage, err := os.MkdirTemp("", "artex-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}

	langOverride := strings.TrimSpace(q.Get("lang"))
	exportOpt := s.renderOptionsForFindings(fs, filter.TaskID, langOverride)

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdownWithOptions(fs, now, exportOpt)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZipWithOptions(path, fs, stage, now, exportOpt); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "docx-zip":
		for _, f := range fs {
			fCopy := *f
			names := s.reportAssetNames([]*db.DBFinding{&fCopy})
			retests, _ := s.m.pg.ListFindingRetests(fCopy.ID)
			customer := ""
			classification := ""
			var itemPP *db.ProgramProfile
			var itemArts map[int64]string
			if fCopy.TaskID != nil && *fCopy.TaskID > 0 {
				taskIDStr := strconv.FormatInt(*fCopy.TaskID, 10)
				itemPP = s.taskProgramProfileByID(*fCopy.TaskID)
				itemArts = s.reportArtifactNames(taskIDStr)
				if tt := s.m.ResolveTask(taskIDStr); tt != nil {
					customer = s.taskCustomerNames(tt)
				}
			}
			itemLang := report.ResolveLang(langOverride, itemPP, &fCopy)
			if customer != "" {
				if itemLang == db.ReportLangEN {
					classification = "Confidential · Authorized Engagement Only"
				} else {
					classification = "内部资料 · 仅限授权方"
				}
			}
			doc := report.BuildFindingDocx(report.FindingDocxInput{
				Finding:        &fCopy,
				GeneratedAt:    now,
				AssetNameMap:   names,
				ArtifactNames:  itemArts,
				Retests:        retests,
				Customer:       customer,
				Classification: classification,
				ProgramProfile: itemPP,
				Lang:           langOverride,
				ArtifactImage: func() func(int64) ([]byte, string, bool) {
					if fCopy.TaskID == nil || *fCopy.TaskID <= 0 {
						return nil
					}
					return s.artifactImageResolver(strconv.FormatInt(*fCopy.TaskID, 10), fCopy.ID)
				}(),
			})
			fname := fmt.Sprintf("artex-finding-%d-%s.docx", fCopy.ID, now.Format("20060102"))
			docFile := filepath.Join(stage, fname)
			file, err := os.Create(docFile)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			if err = doc.Encode(file); err != nil {
				file.Close()
				writeErr(w, 500, err.Error())
				return
			}
			file.Close()
		}
		zipPath := filepath.Join(stage, "findings-word-"+stamp+".zip")
		if err := zipDocxFiles(stage, zipPath); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(zipPath)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-word-"+stamp+".zip")
		http.ServeContent(w, r, "findings-word.zip", now, file)
	case "csv":
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSVWithOptions(fs, exportOpt))
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(f, assets))
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of {status, severity}.
// The id is the standalone findings-table id (DTO finding_id). Severity edits are
// mirrored onto the originating exploration node so the per-task view stays in
// sync. Returns the updated finding DTO.
func (s *Server) renderOptionsForFindings(fs []*db.DBFinding, filterTaskID, langOverride string) report.RenderOptions {
	opt := report.RenderOptions{Lang: langOverride}
	if s == nil || s.m == nil {
		return opt
	}
	artNames := map[int64]string{}
	taskSeen := map[int64]bool{}
	var soleTaskID int64
	if strings.TrimSpace(filterTaskID) != "" {
		if tid, err := strconv.ParseInt(strings.TrimSpace(filterTaskID), 10, 64); err == nil && tid > 0 {
			soleTaskID = tid
			opt.ProgramProfile = s.taskProgramProfileByID(tid)
			for k, v := range s.reportArtifactNames(strconv.FormatInt(tid, 10)) {
				artNames[k] = v
			}
			taskSeen[tid] = true
		}
	}
	for _, f := range fs {
		if f.TaskID == nil || *f.TaskID <= 0 || taskSeen[*f.TaskID] {
			continue
		}
		taskSeen[*f.TaskID] = true
		if soleTaskID == 0 {
			soleTaskID = *f.TaskID
		}
		for k, v := range s.reportArtifactNames(strconv.FormatInt(*f.TaskID, 10)) {
			artNames[k] = v
		}
	}
	if opt.ProgramProfile == nil && len(taskSeen) == 1 && soleTaskID > 0 {
		opt.ProgramProfile = s.taskProgramProfileByID(soleTaskID)
	}
	if len(artNames) > 0 {
		opt.ArtifactNames = artNames
	}
	return opt
}

func (s *Server) regenerateFindingReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	var req struct {
		Lang string `json:"lang"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	var taskID int64
	var pp *db.ProgramProfile
	taskDesc, taskGoal := f.TaskDescription, ""
	if f.TaskID != nil && *f.TaskID > 0 {
		taskID = *f.TaskID
		pp = s.taskProgramProfileByID(taskID)
		if t := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); t != nil {
			taskDesc = t.Description
			taskGoal = t.Goal
		}
	}
	targetLang := report.ResolveLang(req.Lang, pp, f)
	if norm, ok := db.NormalizeReportLanguage(req.Lang); ok {
		targetLang = norm
		_ = s.m.pg.UpdateFindingMetadataByID(r.Context(), f.ID, db.FindingMetadataPatch{ReportLang: norm})
	}
	nodeID := int64(0)
	if f.NodeID != nil && *f.NodeID > 0 {
		nodeID = *f.NodeID
	}
	targetID := f.ID
	if nodeID > 0 {
		targetID = nodeID
	}
	platformLabel := "default"
	if pp != nil && strings.TrimSpace(pp.Platform) != "" {
		platformLabel = pp.Platform
	}
	var msg string
	if targetLang == db.ReportLangEN {
		msg = fmt.Sprintf("[Manual Report Regeneration] Rewrite the detailed report for finding #%d (node/update_id=%d, severity=%s, title=%q) in professional English. "+
			"Platform: %s. First inspect existing traffic via get_finding_traffic(finding_id=%d) (and get_task_node_detail if node_id=%d > 0), then save a clean 8-section Markdown report starting strictly at `## Executive Summary` and ending at `## Remediation Guidance` via update_finding_report(finding_id=%d, report=..., evidence_version=..., report_lang=\"en\", taxonomy_entry=..., vulnerable_part=..., cvss_vector=..., cwe_id=..., metric_rationale=..., target_endpoint=..., http_method=..., parameter=..., preconditions=...). "+
			"Do NOT embed any Triage Scorecard table, internal verification markers (povverify:/validate:), literal root_cause_key text, Verification/Retest section, or raw evidence dumps.",
			f.ID, targetID, f.Severity, f.Name, platformLabel, f.ID, nodeID, targetID)
	} else {
		msg = fmt.Sprintf("【手动重生成报告】请用专业中文重写漏洞 #%d（更新 ID=%d，严重度=%s，标题=%q）的详细报告（目标平台=%s）。"+
			"请先调用 get_finding_traffic(finding_id=%d) 读取现有流量证据及 version（若 node_id=%d > 0 可辅以 get_task_node_detail），然后调用 update_finding_report(finding_id=%d, report=<从 ## 漏洞概述 开始的 8 节干净中文 Markdown>, evidence_version=..., report_lang=\"zh\", taxonomy_entry=..., vulnerable_part=..., cvss_vector=..., cwe_id=..., metric_rationale=..., target_endpoint=..., http_method=..., parameter=..., preconditions=...) 保存。"+
			"正文严禁出现分诊评分卡表、内部验证标记（povverify:/validate:）、root_cause_key 字样、复测记录小节或原始证据大段堆砌。",
			f.ID, targetID, f.Severity, f.Name, platformLabel, f.ID, nodeID, targetID)
	}
	s.StartTriggeredRun("reporter", fmt.Sprintf("报告重写 · finding#%d (%s)", f.ID, targetLang), msg, taskID, false, taskDesc, taskGoal)
	writeJSON(w, 202, map[string]any{
		"queued":     true,
		"finding_id": f.ID,
		"lang":       targetLang,
	})
}

func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status         *string `json:"status"`
		Severity       *string `json:"severity"`
		Name           *string `json:"name"`
		VulnClass      *string `json:"vulnclass"`
		ReportLang     *string `json:"report_lang"`
		CVSSVector     *string `json:"cvss_vector"`
		CWEID          *string `json:"cwe_id"`
		TaxonomyEntry  *string `json:"taxonomy_entry"`
		TargetEndpoint *string `json:"target_endpoint"`
		HTTPMethod     *string `json:"http_method"`
		Parameter      *string `json:"parameter"`
		VulnerablePart *string `json:"vulnerable_part"`
		Preconditions  *string `json:"preconditions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	hasMeta := body.ReportLang != nil || body.CVSSVector != nil || body.CWEID != nil || body.TaxonomyEntry != nil ||
		body.TargetEndpoint != nil || body.HTTPMethod != nil || body.Parameter != nil || body.VulnerablePart != nil || body.Preconditions != nil
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil && !hasMeta {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/metadata")
		return
	}
	if body.Status != nil {
		if !db.ValidFindingStatus(*body.Status) {
			writeErr(w, 400, "bad status: "+*body.Status)
			return
		}
		// 走带通知的版本：状态更新与「状态变更推送事件」在同一事务里落库，
		// 避免出现状态已改而推送事件丢失的窗口。事件登记失败不影响状态更新，
		// 所以只记日志、不向调用方报错。
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] 状态变更事件未登记 finding=%d %s→%s（状态已更新）", id, from, *body.Status)
		}
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if hasMeta {
		var patch db.FindingMetadataPatch
		if body.ReportLang != nil {
			norm, ok := db.NormalizeReportLanguage(*body.ReportLang)
			if !ok {
				writeErr(w, 400, "bad report_lang: expected en or zh")
				return
			}
			patch.ReportLang = norm
		}
		if body.CVSSVector != nil {
			vec := db.ExtractCVSS31Vector(*body.CVSSVector)
			if vec == "" && strings.TrimSpace(*body.CVSSVector) != "" {
				writeErr(w, 400, "bad cvss_vector")
				return
			}
			patch.CVSSVector = vec
			if res, cerr := db.ParseAndScoreCVSS31(vec, ""); cerr == nil && res != nil {
				patch.CVSSScore = res.Score
			}
		}
		if body.CWEID != nil {
			patch.CWEID = strings.TrimSpace(*body.CWEID)
		}
		if body.TaxonomyEntry != nil {
			patch.TaxonomyEntry = strings.TrimSpace(*body.TaxonomyEntry)
		}
		if body.TargetEndpoint != nil {
			patch.TargetEndpoint = strings.TrimSpace(*body.TargetEndpoint)
		}
		if body.HTTPMethod != nil {
			patch.HTTPMethod = strings.TrimSpace(*body.HTTPMethod)
		}
		if body.Parameter != nil {
			patch.Parameter = strings.TrimSpace(*body.Parameter)
		}
		if body.VulnerablePart != nil {
			patch.VulnerablePart = strings.TrimSpace(*body.VulnerablePart)
		}
		if body.Preconditions != nil {
			patch.Preconditions = strings.TrimSpace(*body.Preconditions)
		}
		if err := s.m.pg.UpdateFindingMetadataByID(r.Context(), id, patch); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)))
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes serves the 播报板: this task's own exploration nodes as a
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	nodes, total, err := t.Store.NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the 播报板 — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	sendSSE := func(a db.Activity) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
		flusher.Flush()
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	for {
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			sendSSE(a)
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			sendSSE(a)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{
			"enabled":       false,
			"total":         0,
			"status_counts": map[string]int{"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
			"exchanges":     []any{},
		})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	pq := traffic.PageQuery{
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}
	ex, matched, _ := tr.Page(pq, page, size)
	count, _ := tr.Count() // global total, for the stat card
	statusCounts := trafficStatusCounts(tr, pq)
	writeJSON(w, 200, map[string]any{
		"enabled":       s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":         s.m.ProxyAddr(),
		"count":         count,        // total recorded (unfiltered)
		"total":         matched,      // rows matching the current filter (for pagination)
		"status_counts": statusCounts, // aggregated 2xx/3xx/4xx/5xx bucket counts
		"page":          page,
		"size":          size,
		"exchanges":     trafficDTOs(ex),
	})
}

func trafficStatusCounts(tr *traffic.Traffic, f traffic.PageQuery) map[string]int {
	out := map[string]int{"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
	if tr == nil || tr.DB() == nil {
		return out
	}
	escapeLike := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `%`, `\%`)
		s = strings.ReplaceAll(s, `_`, `\_`)
		return s
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(f.Host); h != "" {
		add(`host LIKE ? ESCAPE '\'`, "%"+escapeLike(h)+"%")
	}
	if m := strings.TrimSpace(f.Method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if p := strings.TrimSpace(f.Path); p != "" {
		add(`url_template LIKE ? ESCAPE '\'`, "%"+escapeLike(p)+"%")
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		if len(st) == 3 && st[0] >= '1' && st[0] <= '5' && st[1] == 'x' && st[2] == 'x' {
			base := int(st[0]-'0') * 100
			add("status>=? AND status<?", base, base+100)
		} else if n, err := strconv.Atoi(st); err == nil {
			add("status=?", n)
		}
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if qStr := strings.TrimSpace(f.Query); qStr != "" {
		like := "%" + escapeLike(qStr) + "%"
		add(`(host LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR url_template LIKE ? ESCAPE '\' OR method LIKE ? ESCAPE '\' OR content_type LIKE ? ESCAPE '\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\')`, like, like, like, like, like, like)
	}
	if bodyStr := strings.TrimSpace(f.Body); len([]rune(bodyStr)) >= 3 {
		var ftsExist int
		if err := tr.DB().QueryRow(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='ex_fts'`).Scan(&ftsExist); err == nil && ftsExist == 1 {
			add(`rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, `"`+strings.ReplaceAll(bodyStr, `"`, `""`)+`"`)
		}
	}
	var c2, c3, c4, c5 int
	err := tr.DB().QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN status>=200 AND status<300 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status>=300 AND status<400 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status>=400 AND status<500 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status>=500 AND status<600 THEN 1 ELSE 0 END), 0)
	FROM exchanges`+where, args...).Scan(&c2, &c3, &c4, &c5)
	if err == nil {
		out["2xx"] = c2
		out["3xx"] = c3
		out["4xx"] = c4
		out["5xx"] = c5
	}
	return out
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] 下载 blob %s 中断：%v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // 关闭时也回显一个合理默认值给 UI
	}
	pvCfg := s.loadPeakValleySettings()
	pvResolvedTZ, pvLoc := resolvePeakLocation(pvCfg.Timezone)
	now := time.Now()
	gCapLvl := s.m.pg.GlobalCapabilityLevel()
	gStealth := s.m.pg.GlobalStealthMode()
	gOverrides := s.m.pg.GlobalCapabilityOverrides()
	gProt := s.m.pg.GlobalProtectionConfig()
	effGlobalCap := db.ResolveCapabilityProfileFull(gCapLvl, gStealth, gOverrides, &gProt)
	updProxySaved, updProxyEff, updProxySrc := s.updateProxyInfo()
	updMirrorsSaved, _, _ := s.m.pg.GetSetting(settingUpdateMirrors)
	instProxySaved, _, _ := s.m.pg.GetSetting(settingInstallProxy)
	compTokens, compTimeout, compMembers := s.m.CompactionSettings()
	return map[string]any{
		"traffic_capture":                s.m.TrafficEnabled(),
		"traffic_mode":                   s.m.TrafficMode(),
		"traffic_direct_record_fallback": s.m.pg.GetBool(settingEgressDirectFallback, false),
		"traffic_retention_days":         s.trafficRetentionDays(),
		"traffic_evidence_window_hours":  s.trafficEvidenceHours(),
		"traffic_evidence_max_gb":        s.trafficEvidenceMaxGB(),
		"storage_llm_keep_days":          s.llmKeepDays(),
		"storage_llm_max_rows":           s.llmMaxRows(),
		"agent_traffic_binding":          s.m.pg.GetBool(settingAgentTrafficBinding, false),
		"llm_record":                     s.m.LLMRecordEnabled(),
		"llm_record_body_mode":           s.m.LLMRecordBodyMode(),
		"web_search_enabled":             on,
		"web_search_backend":             backend,
		"brave_key_set":                  strings.TrimSpace(braveKey) != "",
		"tavily_key_set":                 strings.TrimSpace(tavilyKey) != "",
		"web_search_proxy":               proxy,             // 独立出口代理(http/https/socks5)，空=直连
		"global_proxy":                   s.m.GlobalProxy(), // 全局出口代理(http/https/socks5)，所有目标流量走它，空=直连
		"install_proxy":                  strings.TrimSpace(instProxySaved),
		"update_proxy":                   updProxySaved,
		"update_mirrors":                 strings.TrimSpace(updMirrorsSaved),
		"update_proxy_effective":         updProxyEff,
		"update_proxy_source":            updProxySrc,
		"update_mirrors_effective":       s.updateMirrors(),
		"python_interpreter":             strings.TrimSpace(pyStored), // 用户/自动设的值(空=用运行时检测)
		"workers":                        s.m.Workers(),               // 并发工作 agent 数(默认5)；对之后启动的任务生效
		"compaction_max_tokens":          compTokens,
		"compaction_timeout_seconds":     compTimeout,
		"compaction_max_members":         compMembers,
		"compactor_profile_id":           s.m.CompactorProfileID(),
		"finding_evidence_verify":        evidenceVerifyModeFromPG(s.m.pg).String(),
		"tool_output_injection_guard":    injectionGuardFromPG(s.m.pg),
		"intent_budget_enabled":          intentBudgetFromPG(s.m.pg).Enabled,
		"intent_budget_tokens":           intentBudgetFromPG(s.m.pg).Tokens,
		"intent_budget_minutes":          intentBudgetFromPG(s.m.pg).Minutes,
		"intent_budget_mode": func() string {
			if intentBudgetFromPG(s.m.pg).HardMode {
				return "hard"
			}
			return "soft"
		}(),
		"task_concurrency_enabled": concOn,    // 任务并发上限开关(默认关)
		"task_concurrency_limit":   concLimit, // 同时运行任务上限(开启后默认5)
		// LLM 轮询(故障转移)。默认关；开启后走全局激活配置的 agent 在当前配置不可用时
		// 自动切到下一个配置。bind_fallback 仅在轮询开启时有意义(默认关)。
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// 操作约束注入范围(默认都开):把本任务的 allow/deny 约束拼进对应 agent 的系统提示。
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent 由 noa
		// 接管上下文压缩,取代内置 compaction;每 run 读一次,对之后启动的 run 生效。
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// 漏洞 IM 推送的全局项。渠道本身是独立资源，走 /api/notify/* 管理；
		// 这里只放「作用于全部渠道」的三项。
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		"playbook_inject_enabled":    playbookInjectFromPG(s.m.pg),
		"variant_intents_enabled":    variantIntentsFromPG(s.m.pg),
		"artifact_max_count":         func() int { c, _ := s.m.pg.ArtifactQuota(); return c }(),
		"artifact_max_bytes":         func() int64 { _, b := s.m.pg.ArtifactQuota(); return b }(),
		"autopilot_default":          autopilotDefaultFromPG(s.m.pg),
		"autopilot_stall_minutes":    autopilotConfigFromPG(s.m.pg).StallMinutes,
		"autopilot_max_extensions":   autopilotConfigFromPG(s.m.pg).MaxExtensions,
		"autopilot_extend_waves":     autopilotExtendWavesFromPG(s.m.pg),
		"autopilot_relentless":       autopilotRelentlessFromPG(s.m.pg),
		"autopilot_intent_max_hours": autopilotIntentMaxHoursFromPG(s.m.pg),
		"depth_nudge_enabled":        s.m.pg.GetBool("depth_nudge_enabled", true),
		"patt_auto_sync":             s.m.pg.GetBool("patt_auto_sync", false),
		"task_budget_tokens":         taskBudgetFromPG(s.m.pg).Tokens,
		"task_budget_usd":            taskBudgetFromPG(s.m.pg).USD,
		"task_budget_minutes":        taskBudgetFromPG(s.m.pg).Minutes,
		"task_budget_warn_pct":       taskBudgetFromPG(s.m.pg).WarnPct,
		"peak_valley_enabled":        pvCfg.Enabled,
		"peak_start":                 pvCfg.Start,
		"peak_end":                   pvCfg.End,
		"peak_timezone":              pvCfg.Timezone,
		"peak_resolved_timezone":     pvResolvedTZ,
		"peak_utc_offset":            db.FormatUTCOffset(pvLoc, now),
		"peak_active_now":            isPeakNowAt(pvCfg, now),
		"server_utc_now":             now.UTC().Format(time.RFC3339),
		"auto_resume_on_restart":     s.autoResumeRestart(),
		"egress_hint":                egressHint(s.m.pg),
		"egress_port_map":            egressPortMap(s.m.pg),
		"capability_level":           gCapLvl,
		"capability_tier":            effGlobalCap.Tier,
		"is_unlimited":               effGlobalCap.IsUnlimited,
		"stealth_mode":               gStealth,
		"capability_overrides":       gOverrides,
		"capability_protection":      gProt,
		"capability_profile":         effGlobalCap,
	}
}

// notifyPublicBaseURL 读推送回链用的外部地址。
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin 读汇总周期（分钟），非法或未配置时回落到默认值。
// 回显默认值而不是空串，UI 才能把当前生效值填进输入框。
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "未检测到 python(python3/python 均不在 PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture           *bool   `json:"traffic_capture"`
		TrafficMode              *string `json:"traffic_mode"`
		TrafficDirectFallback    *bool   `json:"traffic_direct_record_fallback"`
		TrafficRetentionDays     *int    `json:"traffic_retention_days"`
		TrafficEvidenceHours     *int    `json:"traffic_evidence_window_hours"`
		TrafficEvidenceMaxGB     *int    `json:"traffic_evidence_max_gb"`
		StorageLLMKeepDays       *int    `json:"storage_llm_keep_days"`
		StorageLLMMaxRows        *int    `json:"storage_llm_max_rows"`
		AgentTrafficBinding      *bool   `json:"agent_traffic_binding"`
		LLMRecord                *bool   `json:"llm_record"` // LLM 录制开关（默认关）；即时生效，无需重建 agent
		LLMRecordBodyMode        *string `json:"llm_record_body_mode"`
		FindingEvidenceVerify    *string `json:"finding_evidence_verify"`
		ToolOutputInjectionGuard *bool   `json:"tool_output_injection_guard"`
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled  *bool   `json:"web_search_enabled"`
		WebSearchBackend  *string `json:"web_search_backend"`
		BraveKey          *string `json:"brave_search_api_key"`
		TavilyKey         *string `json:"tavily_search_api_key"`
		WebSearchProxy    *string `json:"web_search_proxy"` // 独立出口代理(http/https/socks5)；null=不改，""=清空
		GlobalProxy       *string `json:"global_proxy"`     // 全局出口代理(http/https/socks5)；null=不改，""=清空(直连)
		InstallProxy      *string `json:"install_proxy"`
		UpdateProxy       *string `json:"update_proxy"`
		UpdateMirrors     *string `json:"update_mirrors"`
		UpdateGHKey       *string `json:"update_github_token"`
		PythonInterp      *string `json:"python_interpreter"` // 自定义脚本工具的 python 解释器路径
		Workers           *int    `json:"workers"`            // 并发工作 agent 数(>0)；对之后启动的任务生效
		CompactionTokens  *int    `json:"compaction_max_tokens"`
		CompactionTimeout *int    `json:"compaction_timeout_seconds"`
		CompactionMembers *int    `json:"compaction_max_members"`
		CompactorProfile  *int64  `json:"compactor_profile_id"`
		// 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM 轮询(故障转移)开关 + 「绑定配置失败也兜底回轮询链」开关。两者都需要
		// 重建 provider 链才生效，走下面的 changed → applyLLM 路径。
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// 操作约束注入范围开关(默认都开);即时生效(planner/worker 每轮读),无需重建 agent。
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// 实验功能:noa 上下文压缩开关(默认关);每 run 读,对之后启动的 run 生效,无需重建 agent。
		NoaCompaction *bool `json:"noa_compaction"`
		// 漏洞 IM 推送的全局项。三者都由投递引擎每轮读一次，改完即时生效，
		// 不需要重建 agent 或重启。
		NotifyEnabled           *bool                     `json:"notify_enabled"`
		NotifyBaseURL           *string                   `json:"notify_public_base_url"`
		NotifyDigestMins        *int                      `json:"notify_digest_interval_min"`
		PlaybookInject          *bool                     `json:"playbook_inject_enabled"`
		VariantIntents          *bool                     `json:"variant_intents_enabled"`
		ArtifactMaxCount        *int                      `json:"artifact_max_count"`
		ArtifactMaxBytes        *int64                    `json:"artifact_max_bytes"`
		AutopilotDefault        *bool                     `json:"autopilot_default"`
		AutopilotStallMinutes   *int                      `json:"autopilot_stall_minutes"`
		AutopilotMaxExtensions  *int                      `json:"autopilot_max_extensions"`
		AutopilotExtendWaves    *int                      `json:"autopilot_extend_waves"`
		AutopilotRelentless     *bool                     `json:"autopilot_relentless"`
		AutopilotIntentMaxHours *int                      `json:"autopilot_intent_max_hours"`
		DepthNudgeEnabled       *bool                     `json:"depth_nudge_enabled"`
		PattAutoSync            *bool                     `json:"patt_auto_sync"`
		TaskBudgetTokens        *int64                    `json:"task_budget_tokens"`
		TaskBudgetUSD           *float64                  `json:"task_budget_usd"`
		TaskBudgetMinutes       *int                      `json:"task_budget_minutes"`
		TaskBudgetWarnPct       *int                      `json:"task_budget_warn_pct"`
		IntentBudgetEnabled     *bool                     `json:"intent_budget_enabled"`
		IntentBudgetTokens      *int64                    `json:"intent_budget_tokens"`
		IntentBudgetMinutes     *int                      `json:"intent_budget_minutes"`
		IntentBudgetMode        *string                   `json:"intent_budget_mode"`
		PeakValleyEnabled       *bool                     `json:"peak_valley_enabled"`
		PeakStart               *string                   `json:"peak_start"`
		PeakEnd                 *string                   `json:"peak_end"`
		PeakTimezone            *string                   `json:"peak_timezone"`
		AutoResumeRestart       *bool                     `json:"auto_resume_on_restart"`
		EgressHint              *string                   `json:"egress_hint"`
		EgressPortMap           *string                   `json:"egress_port_map"`
		CapabilityLevel         *int                      `json:"capability_level"`
		StealthMode             *string                   `json:"stealth_mode"`
		CapabilityOverrides     json.RawMessage           `json:"capability_overrides"`
		CapabilityProtection    *db.ProtectionGuardConfig `json:"capability_protection"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Pre-validate every field BEFORE committing any change so invalid inputs never produce partial writes.
	if req.IntentBudgetTokens != nil {
		toks := *req.IntentBudgetTokens
		if toks != 0 && (toks < minIntentBudgetTokens || toks > maxIntentBudgetTokens) {
			writeErr(w, 400, fmt.Sprintf("intent_budget_tokens 必须为 0（不限）或 %d–%d 之间", minIntentBudgetTokens, maxIntentBudgetTokens))
			return
		}
	}
	if req.IntentBudgetMinutes != nil && (*req.IntentBudgetMinutes < 0 || *req.IntentBudgetMinutes > 240) {
		writeErr(w, 400, "intent_budget_minutes 必须在 0–240 分钟之间（0=关）")
		return
	}
	if req.IntentBudgetMode != nil {
		mode := strings.TrimSpace(*req.IntentBudgetMode)
		if mode != "soft" && mode != "hard" {
			writeErr(w, 400, "intent_budget_mode 仅支持 soft 或 hard")
			return
		}
	}
	if req.PeakStart != nil {
		if _, err := normalizeHHMM(*req.PeakStart); err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_start 格式无效（需 HH:MM）：%v", err))
			return
		}
	}
	if req.PeakEnd != nil {
		if _, err := normalizeHHMM(*req.PeakEnd); err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_end 格式无效（需 HH:MM）：%v", err))
			return
		}
	}
	if req.PeakTimezone != nil {
		if _, _, err := db.ResolveTimezone(*req.PeakTimezone); err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_timezone 时区无效：%v", err))
			return
		}
	}
	if req.AutopilotStallMinutes != nil && (*req.AutopilotStallMinutes < 3 || *req.AutopilotStallMinutes > 120) {
		writeErr(w, 400, "autopilot_stall_minutes 必须在 3–120 之间")
		return
	}
	if req.AutopilotMaxExtensions != nil && (*req.AutopilotMaxExtensions < 0 || *req.AutopilotMaxExtensions > 100) {
		writeErr(w, 400, "autopilot_max_extensions 必须在 0–100 之间（0=不延长）")
		return
	}
	if req.AutopilotExtendWaves != nil && (*req.AutopilotExtendWaves < 0 || *req.AutopilotExtendWaves > 100) {
		writeErr(w, 400, "autopilot_extend_waves 必须在 0–100 之间（0=关闭续杯）")
		return
	}
	if req.AutopilotIntentMaxHours != nil && (*req.AutopilotIntentMaxHours < 0 || *req.AutopilotIntentMaxHours > 24) {
		writeErr(w, 400, "autopilot_intent_max_hours 必须在 0–24 之间（0=不限）")
		return
	}
	if req.TaskBudgetTokens != nil && *req.TaskBudgetTokens != 0 && (*req.TaskBudgetTokens < 100_000 || *req.TaskBudgetTokens > 2_000_000_000) {
		writeErr(w, 400, "task_budget_tokens 必须为 0（不限）或 100000–2000000000")
		return
	}
	if req.TaskBudgetUSD != nil && (math.IsNaN(*req.TaskBudgetUSD) || math.IsInf(*req.TaskBudgetUSD, 0) || *req.TaskBudgetUSD < 0 || *req.TaskBudgetUSD > 1_000_000) {
		writeErr(w, 400, "task_budget_usd 必须在 0–1000000（0=不限）")
		return
	}
	if req.TaskBudgetMinutes != nil && (*req.TaskBudgetMinutes < 0 || *req.TaskBudgetMinutes > 10080) {
		writeErr(w, 400, "task_budget_minutes 必须在 0–10080（0=不限）")
		return
	}
	if req.TaskBudgetWarnPct != nil && (*req.TaskBudgetWarnPct < 50 || *req.TaskBudgetWarnPct > 95) {
		writeErr(w, 400, "task_budget_warn_pct 必须在 50–95")
		return
	}
	if req.CapabilityLevel != nil && (*req.CapabilityLevel < db.MinCapabilityLevel || *req.CapabilityLevel > db.MaxCapabilityLevel) {
		writeErr(w, 400, "capability_level 必须在 1–22 之间（21=Finite Max，22=Unlimited）")
		return
	}
	if req.StealthMode != nil {
		if _, stErr := db.ValidateStealthModeInput(*req.StealthMode, false); stErr != nil {
			writeErr(w, 400, stErr.Error())
			return
		}
	}
	if rawOv := strings.TrimSpace(string(req.CapabilityOverrides)); rawOv != "" && rawOv != "null" && rawOv != "{}" {
		var parsed db.CapabilityOverrides
		if err := json.Unmarshal([]byte(rawOv), &parsed); err != nil {
			writeErr(w, 400, "capability_overrides 格式无效: "+err.Error())
			return
		}
		if _, err := db.NormalizeCapabilityOverrides(&parsed); err != nil {
			writeErr(w, 400, "capability_overrides 非法: "+err.Error())
			return
		}
	}
	if req.ArtifactMaxCount != nil && *req.ArtifactMaxCount <= 0 {
		writeErr(w, 400, "artifact_max_count 必须大于 0")
		return
	}
	if req.ArtifactMaxBytes != nil && *req.ArtifactMaxBytes <= 0 {
		writeErr(w, 400, "artifact_max_bytes 必须大于 0")
		return
	}
	if req.NotifyBaseURL != nil {
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "回链地址需以 http:// 或 https:// 开头")
			return
		}
	}
	if req.NotifyDigestMins != nil && (*req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60) {
		writeErr(w, 400, "汇总周期需在 1 到 1440 分钟之间")
		return
	}
	if req.Workers != nil && *req.Workers <= 0 {
		writeErr(w, 400, "workers 必须 >0")
		return
	}
	if req.LLMRecordBodyMode != nil {
		bm := strings.ToLower(strings.TrimSpace(*req.LLMRecordBodyMode))
		if bm != "off" && bm != "errors" && bm != "full" {
			writeErr(w, 400, "llm_record_body_mode 仅支持 off / errors / full")
			return
		}
	}
	if req.TrafficRetentionDays != nil && (*req.TrafficRetentionDays < 0 || *req.TrafficRetentionDays > maxTrafficRetentionDays) {
		writeErr(w, 400, fmt.Sprintf("traffic_retention_days 必须在 0–%d 之间", maxTrafficRetentionDays))
		return
	}
	if req.TrafficEvidenceHours != nil && (*req.TrafficEvidenceHours < 0 || *req.TrafficEvidenceHours > maxTrafficEvidenceHours) {
		writeErr(w, 400, fmt.Sprintf("traffic_evidence_window_hours 必须在 0–%d 之间", maxTrafficEvidenceHours))
		return
	}
	if req.TrafficEvidenceMaxGB != nil && (*req.TrafficEvidenceMaxGB < 0 || *req.TrafficEvidenceMaxGB > maxTrafficEvidenceMaxGB) {
		writeErr(w, 400, fmt.Sprintf("traffic_evidence_max_gb 必须在 0–%d 之间", maxTrafficEvidenceMaxGB))
		return
	}
	if req.StorageLLMKeepDays != nil && (*req.StorageLLMKeepDays < 0 || *req.StorageLLMKeepDays > maxStorageLLMKeepDays) {
		writeErr(w, 400, fmt.Sprintf("storage_llm_keep_days 必须在 0–%d 之间", maxStorageLLMKeepDays))
		return
	}
	if req.StorageLLMMaxRows != nil && (*req.StorageLLMMaxRows < 0 || *req.StorageLLMMaxRows > maxStorageLLMMaxRows) {
		writeErr(w, 400, fmt.Sprintf("storage_llm_max_rows 必须在 0–%d 之间", maxStorageLLMMaxRows))
		return
	}
	if req.CompactionTokens != nil && (*req.CompactionTokens < 0 || *req.CompactionTokens > 200000) {
		writeErr(w, 400, "compaction_max_tokens 必须在 0–200000 之间")
		return
	}
	if req.CompactionTimeout != nil && (*req.CompactionTimeout < 0 || *req.CompactionTimeout > 7200) {
		writeErr(w, 400, "compaction_timeout_seconds 必须在 0–7200 之间")
		return
	}
	if req.CompactionMembers != nil && (*req.CompactionMembers < 0 || *req.CompactionMembers > 500) {
		writeErr(w, 400, "compaction_max_members 必须在 0–500 之间")
		return
	}
	if req.FindingEvidenceVerify != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.FindingEvidenceVerify))
		if mode != "off" && mode != "warn" && mode != "block" {
			writeErr(w, 400, "finding_evidence_verify 仅支持 off / warn / block")
			return
		}
	}
	if req.InstallProxy != nil {
		if p := strings.TrimSpace(*req.InstallProxy); p != "" {
			if err := validateProxyURL(r.Context(), p, s.activeControlPorts()...); err != nil {
				writeErr(w, 400, "install_proxy 无效: "+err.Error())
				return
			}
		}
	}
	if req.UpdateProxy != nil {
		if p := strings.TrimSpace(*req.UpdateProxy); p != "" {
			if err := validateProxyURL(r.Context(), p, s.activeControlPorts()...); err != nil {
				writeErr(w, 400, "update_proxy 无效: "+err.Error())
				return
			}
		}
	}
	if req.TrafficMode != nil {
		tm := strings.ToLower(strings.TrimSpace(*req.TrafficMode))
		if tm != "off" && tm != "evidence" && tm != "full" {
			writeErr(w, 400, "traffic_mode 必须是 off/evidence/full")
			return
		}
	}
	if req.GlobalProxy != nil {
		if s.proxyLoopsToRecorder(*req.GlobalProxy) {
			writeErr(w, 400, "全局出口代理不能指向录制代理自身（会形成请求回环，表现为 502/录不到流量）")
			return
		}
		if gp := strings.TrimSpace(*req.GlobalProxy); gp != "" {
			if _, err := traffic.ValidateProxyURL(gp); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	if req.WebSearchProxy != nil {
		if wp := strings.TrimSpace(*req.WebSearchProxy); wp != "" {
			if err := validateProxyURL(r.Context(), wp, s.activeControlPorts()...); err != nil {
				writeErr(w, 400, "web_search_proxy 无效: "+err.Error())
				return
			}
		}
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// 每 run 读的解析器,切换即时对之后启动的 run 生效,无需 applyLLM 重建。
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 推送全局项:投递引擎每轮重新读取,所以即时生效、无需重启。
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetEnabled != nil {
		if err := s.m.pg.SetBool(settingIntentBudgetEnabled, *req.IntentBudgetEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetTokens != nil {
		toks := *req.IntentBudgetTokens
		if toks != 0 && (toks < minIntentBudgetTokens || toks > maxIntentBudgetTokens) {
			writeErr(w, 400, fmt.Sprintf("intent_budget_tokens 必须为 0（不限）或 %d–%d 之间", minIntentBudgetTokens, maxIntentBudgetTokens))
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetTokens, strconv.FormatInt(toks, 10)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetMinutes != nil {
		mins := *req.IntentBudgetMinutes
		if mins < 0 || mins > 240 {
			writeErr(w, 400, "intent_budget_minutes 必须在 0–240 分钟之间（0=关）")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetMinutes, strconv.Itoa(mins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetMode != nil {
		mode := strings.TrimSpace(*req.IntentBudgetMode)
		if mode != "soft" && mode != "hard" {
			writeErr(w, 400, "intent_budget_mode 仅支持 soft 或 hard")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetMode, mode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	peakChanged := false
	if req.PeakValleyEnabled != nil {
		if err := s.m.pg.SetBool(settingPeakValleyEnabled, *req.PeakValleyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		peakChanged = true
	}
	if req.PeakStart != nil {
		normStart, err := normalizeHHMM(*req.PeakStart)
		if err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_start 格式无效（需 HH:MM）：%v", err))
			return
		}
		if err := s.m.pg.SetSetting(settingPeakStart, normStart); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		peakChanged = true
	}
	if req.PeakEnd != nil {
		normEnd, err := normalizeHHMM(*req.PeakEnd)
		if err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_end 格式无效（需 HH:MM）：%v", err))
			return
		}
		if err := s.m.pg.SetSetting(settingPeakEnd, normEnd); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		peakChanged = true
	}
	if req.PeakTimezone != nil {
		canonTZ, _, err := db.ResolveTimezone(*req.PeakTimezone)
		if err != nil {
			writeErr(w, 400, fmt.Sprintf("peak_timezone 时区无效：%v", err))
			return
		}
		if canonTZ == "" {
			canonTZ = "UTC"
		}
		if err := s.m.pg.SetSetting(settingPeakTimezone, canonTZ); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		peakChanged = true
	}
	if req.AutoResumeRestart != nil {
		if err := s.m.pg.SetBool(settingAutoResumeRestart, *req.AutoResumeRestart); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EgressHint != nil {
		if err := s.m.pg.SetSetting("egress_hint", strings.TrimSpace(*req.EgressHint)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EgressPortMap != nil {
		if err := s.m.pg.SetSetting("egress_port_map", strings.TrimSpace(*req.EgressPortMap)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotDefault != nil {
		if err := s.m.pg.SetBool(settingAutopilotDefault, *req.AutopilotDefault); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotStallMinutes != nil {
		if *req.AutopilotStallMinutes < 3 || *req.AutopilotStallMinutes > 120 {
			writeErr(w, 400, "autopilot_stall_minutes 必须在 3–120 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotStallMinutes, strconv.Itoa(*req.AutopilotStallMinutes)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotMaxExtensions != nil {
		if *req.AutopilotMaxExtensions < 0 || *req.AutopilotMaxExtensions > 100 {
			writeErr(w, 400, "autopilot_max_extensions 必须在 0–100 之间（0=不延长）")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotMaxExtensions, strconv.Itoa(*req.AutopilotMaxExtensions)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotExtendWaves != nil {
		if *req.AutopilotExtendWaves < 0 || *req.AutopilotExtendWaves > 100 {
			writeErr(w, 400, "autopilot_extend_waves 必须在 0–100 之间（0=关闭续杯）")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotExtendWaves, strconv.Itoa(*req.AutopilotExtendWaves)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotRelentless != nil {
		if err := s.m.pg.SetBool("autopilot_relentless", *req.AutopilotRelentless); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotIntentMaxHours != nil {
		if *req.AutopilotIntentMaxHours < 0 || *req.AutopilotIntentMaxHours > 24 {
			writeErr(w, 400, "autopilot_intent_max_hours 必须在 0–24 之间（0=不限）")
			return
		}
		if err := s.m.pg.SetSetting("autopilot_intent_max_hours", strconv.Itoa(*req.AutopilotIntentMaxHours)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.DepthNudgeEnabled != nil {
		if err := s.m.pg.SetBool("depth_nudge_enabled", *req.DepthNudgeEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PattAutoSync != nil {
		if err := s.m.pg.SetBool("patt_auto_sync", *req.PattAutoSync); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficDirectFallback != nil {
		if err := s.m.pg.SetBool(settingEgressDirectFallback, *req.TrafficDirectFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if s.m.traffic != nil {
			s.m.traffic.SetDirectRecordFallback(*req.TrafficDirectFallback)
		}
	}
	if req.TaskBudgetTokens != nil {
		if *req.TaskBudgetTokens != 0 && (*req.TaskBudgetTokens < 100_000 || *req.TaskBudgetTokens > 2_000_000_000) {
			writeErr(w, 400, "task_budget_tokens 必须为 0（不限）或 100000–2000000000")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetTokens, strconv.FormatInt(*req.TaskBudgetTokens, 10)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetUSD != nil {
		if *req.TaskBudgetUSD < 0 || *req.TaskBudgetUSD > 1_000_000 {
			writeErr(w, 400, "task_budget_usd 必须在 0–1000000（0=不限）")
			return
		}
		usdStr := "0"
		if *req.TaskBudgetUSD > 0 {
			usdStr = strconv.FormatFloat(*req.TaskBudgetUSD, 'f', -1, 64)
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetUSD, usdStr); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetMinutes != nil {
		if *req.TaskBudgetMinutes < 0 || *req.TaskBudgetMinutes > 10080 {
			writeErr(w, 400, "task_budget_minutes 必须在 0–10080（0=不限）")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetMinutes, strconv.Itoa(*req.TaskBudgetMinutes)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetWarnPct != nil {
		if *req.TaskBudgetWarnPct < 50 || *req.TaskBudgetWarnPct > 95 {
			writeErr(w, 400, "task_budget_warn_pct 必须在 50–95")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetWarnPct, strconv.Itoa(*req.TaskBudgetWarnPct)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	capOrProtChanged := false
	if req.CapabilityLevel != nil {
		if *req.CapabilityLevel < db.MinCapabilityLevel || *req.CapabilityLevel > db.MaxCapabilityLevel {
			writeErr(w, 400, "capability_level 必须在 1–22 之间（21=Finite Max，22=Unlimited）")
			return
		}
		if err := s.m.pg.SetGlobalCapabilityLevel(*req.CapabilityLevel); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		capOrProtChanged = true
	}
	if req.StealthMode != nil {
		if _, stErr := db.ValidateStealthModeInput(*req.StealthMode, false); stErr != nil {
			writeErr(w, 400, stErr.Error())
			return
		}
		if err := s.m.pg.SetGlobalStealthMode(*req.StealthMode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		capOrProtChanged = true
	}
	if rawOv := strings.TrimSpace(string(req.CapabilityOverrides)); rawOv != "" {
		if rawOv == "null" || rawOv == "{}" {
			if err := s.m.pg.SetGlobalCapabilityOverrides(nil); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		} else {
			var parsed db.CapabilityOverrides
			if err := json.Unmarshal([]byte(rawOv), &parsed); err != nil {
				writeErr(w, 400, "capability_overrides 格式无效: "+err.Error())
				return
			}
			if err := s.m.pg.SetGlobalCapabilityOverrides(&parsed); err != nil {
				writeErr(w, 400, "capability_overrides 非法: "+err.Error())
				return
			}
		}
		capOrProtChanged = true
	}
	if req.CapabilityProtection != nil {
		if err := s.m.pg.SetGlobalProtectionConfig(req.CapabilityProtection); err != nil {
			writeErr(w, 400, "capability_protection 非法: "+err.Error())
			return
		}
		capOrProtChanged = true
	}
	if capOrProtChanged {
		s.applyProtectionConfig()
		if pts, lErr := s.m.pg.ListTasks(); lErr == nil {
			for _, pt := range pts {
				if pt != nil && pt.ID > 0 {
					agent.SyncTaskStealthRPS(pt.ID)
				}
			}
		}
	}
	if req.PlaybookInject != nil {
		if err := s.m.pg.SetSetting(settingPlaybookInject, strconv.FormatBool(*req.PlaybookInject)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.VariantIntents != nil {
		if err := s.m.pg.SetSetting(settingVariantIntents, strconv.FormatBool(*req.VariantIntents)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ArtifactMaxCount != nil {
		if *req.ArtifactMaxCount <= 0 {
			writeErr(w, 400, "artifact_max_count 必须大于 0")
			return
		}
		if err := s.m.pg.SetSetting(db.SettingArtifactMaxCount, strconv.Itoa(*req.ArtifactMaxCount)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ArtifactMaxBytes != nil {
		if *req.ArtifactMaxBytes <= 0 {
			writeErr(w, 400, "artifact_max_bytes 必须大于 0")
			return
		}
		if err := s.m.pg.SetSetting(db.SettingArtifactMaxBytes, strconv.FormatInt(*req.ArtifactMaxBytes, 10)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// 统一裁掉尾部斜杠:回链拼接用的是 fmt.Sprintf("%s/function/..."),
		// 留着尾部斜杠会产出 "//function/..." 这种双斜杠路径。
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "回链地址需以 http:// 或 https:// 开头")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// 下限 1 分钟:更短的周期等于实时推送,那样应该直接把渠道改成 realtime 模式。
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "汇总周期需在 1 到 1440 分钟之间")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// 部分 PUT:未给的字段用当前值兜底,避免只改一个把另一个重置。
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// 立即协调一次:关闭时放行全部排队,调高上限时补位启动,不必等下一个 tick。
		go s.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		sandbox.InvalidatePythonCache()
		sandbox.InvalidateEnvCache()
		hosttools.InvalidateProbeCache()
	}
	if req.LLMRecord != nil {
		// 录制器每次调用读取该标志，切换即时生效，无需 applyLLM 重建。
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecordBodyMode != nil {
		if err := s.m.SetLLMRecordBodyMode(*req.LLMRecordBodyMode); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.TrafficRetentionDays != nil {
		if *req.TrafficRetentionDays < 0 || *req.TrafficRetentionDays > maxTrafficRetentionDays {
			writeErr(w, 400, fmt.Sprintf("traffic_retention_days 必须在 0–%d 之间", maxTrafficRetentionDays))
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficRetentionDays, strconv.Itoa(*req.TrafficRetentionDays)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficEvidenceHours != nil {
		if *req.TrafficEvidenceHours < 0 || *req.TrafficEvidenceHours > maxTrafficEvidenceHours {
			writeErr(w, 400, fmt.Sprintf("traffic_evidence_window_hours 必须在 0–%d 之间", maxTrafficEvidenceHours))
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficEvidenceHours, strconv.Itoa(*req.TrafficEvidenceHours)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficEvidenceMaxGB != nil {
		if *req.TrafficEvidenceMaxGB < 0 || *req.TrafficEvidenceMaxGB > maxTrafficEvidenceMaxGB {
			writeErr(w, 400, fmt.Sprintf("traffic_evidence_max_gb 必须在 0–%d 之间", maxTrafficEvidenceMaxGB))
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficEvidenceMaxGB, strconv.Itoa(*req.TrafficEvidenceMaxGB)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.StorageLLMKeepDays != nil {
		if *req.StorageLLMKeepDays < 0 || *req.StorageLLMKeepDays > maxStorageLLMKeepDays {
			writeErr(w, 400, fmt.Sprintf("storage_llm_keep_days 必须在 0–%d 之间", maxStorageLLMKeepDays))
			return
		}
		if err := s.m.pg.SetSetting(settingStorageLLMKeepDays, strconv.Itoa(*req.StorageLLMKeepDays)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.StorageLLMMaxRows != nil {
		if *req.StorageLLMMaxRows < 0 || *req.StorageLLMMaxRows > maxStorageLLMMaxRows {
			writeErr(w, 400, fmt.Sprintf("storage_llm_max_rows 必须在 0–%d 之间", maxStorageLLMMaxRows))
			return
		}
		if err := s.m.pg.SetSetting(settingStorageLLMMaxRows, strconv.Itoa(*req.StorageLLMMaxRows)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CompactionTokens != nil {
		if *req.CompactionTokens < 0 || *req.CompactionTokens > 200000 {
			writeErr(w, 400, "compaction_max_tokens 必须在 0–200000 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingCompactionMaxTokens, strconv.Itoa(*req.CompactionTokens)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CompactionTimeout != nil {
		if *req.CompactionTimeout < 0 || *req.CompactionTimeout > 7200 {
			writeErr(w, 400, "compaction_timeout_seconds 必须在 0–7200 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingCompactionTimeoutSec, strconv.Itoa(*req.CompactionTimeout)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CompactionMembers != nil {
		if *req.CompactionMembers < 0 || *req.CompactionMembers > 500 {
			writeErr(w, 400, "compaction_max_members 必须在 0–500 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingCompactionMaxMembers, strconv.Itoa(*req.CompactionMembers)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CompactorProfile != nil {
		if err := s.m.SetCompactorProfileID(*req.CompactorProfile); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.FindingEvidenceVerify != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.FindingEvidenceVerify))
		if mode != "off" && mode != "warn" && mode != "block" {
			writeErr(w, 400, "finding_evidence_verify 仅支持 off / warn / block")
			return
		}
		if err := s.m.pg.SetSetting(settingEvidenceVerify, mode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ToolOutputInjectionGuard != nil {
		if err := s.m.pg.SetBool(settingInjectionGuard, *req.ToolOutputInjectionGuard); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.InstallProxy != nil {
		p := strings.TrimSpace(*req.InstallProxy)
		if p != "" {
			if err := validateProxyURL(r.Context(), p, s.activeControlPorts()...); err != nil {
				writeErr(w, 400, "install_proxy 无效: "+err.Error())
				return
			}
		}
		if err := s.m.pg.SetSetting(settingInstallProxy, p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		llmpresets.SetModelsDevProxy(s.maintenanceProxy())
	}
	if req.UpdateProxy != nil {
		p := strings.TrimSpace(*req.UpdateProxy)
		if p != "" {
			if err := validateProxyURL(r.Context(), p, s.activeControlPorts()...); err != nil {
				writeErr(w, 400, "update_proxy 无效: "+err.Error())
				return
			}
		}
		if err := s.m.pg.SetSetting(settingUpdateProxy, p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		relCache.invalidate()
	}
	if req.UpdateMirrors != nil {
		if err := s.m.pg.SetSetting(settingUpdateMirrors, strings.TrimSpace(*req.UpdateMirrors)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.UpdateGHKey != nil {
		tok := strings.TrimSpace(*req.UpdateGHKey)
		if tok != "" {
			config.RegisterSecret(tok)
		}
		if err := s.m.pg.SetSetting("update_github_token", tok); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		relCache.invalidate()
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.TrafficMode != nil {
		if err := s.m.SetTrafficMode(*req.TrafficMode); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		if s.proxyLoopsToRecorder(*req.GlobalProxy) {
			writeErr(w, 400, "全局出口代理不能指向录制代理自身（会形成请求回环，表现为 502/录不到流量）")
			return
		}
		// Validation failure (bad scheme/host) is a client error, not a 500.
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		llmpresets.SetModelsDevProxy(s.maintenanceProxy())
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	if peakChanged && s.engine != nil {
		s.peakValleyTick()
	}
	if req.ConstraintsInjectPlanner != nil || req.ConstraintsInjectWorker != nil ||
		req.IntentBudgetEnabled != nil || req.IntentBudgetTokens != nil || req.IntentBudgetMinutes != nil || req.IntentBudgetMode != nil ||
		req.AutopilotDefault != nil || req.AutopilotStallMinutes != nil || req.AutopilotMaxExtensions != nil ||
		req.AutopilotExtendWaves != nil || req.AutopilotRelentless != nil || req.AutopilotIntentMaxHours != nil ||
		req.DepthNudgeEnabled != nil || req.PattAutoSync != nil ||
		req.TaskBudgetTokens != nil || req.TaskBudgetUSD != nil || req.TaskBudgetMinutes != nil || req.TaskBudgetWarnPct != nil ||
		capOrProtChanged || req.PlaybookInject != nil || req.VariantIntents != nil ||
		req.FindingEvidenceVerify != nil || req.ToolOutputInjectionGuard != nil ||
		req.PythonInterp != nil || req.Workers != nil ||
		req.CompactionTokens != nil || req.CompactionTimeout != nil || req.CompactionMembers != nil || req.CompactorProfile != nil ||
		changed {
		config.UpdateSnapshot(nil)
		agent.ReloadRuntimeConfig()
		InvalidateToolSnapshot()
		InvalidateAssemblySnapshot()
		s.invalidateTaskAgents()
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, storedProxy := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	controlPorts := s.activeControlPorts()
	if proxy != "" {
		if proxy != strings.TrimSpace(storedProxy) && ((strings.TrimSpace(req.BraveKey) == "" && storedBraveKey != "") || (strings.TrimSpace(req.TavilyKey) == "" && storedTavilyKey != "")) {
			guard.RecordSecurityEvent("ssrf", "high", "blocked testWebSearch stored-key proxy override")
			writeErr(w, 403, "安全限制：不能将已保存的搜索 API Key 通过未保存的新代理发送；如需更改代理请显式输入对应 api_key")
			return
		}
		if err := validateProxyURL(r.Context(), proxy, controlPorts...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testWebSearch proxy=%q err=%v", proxy, err))
			writeErr(w, 400, "web_search_proxy 被安全策略拦截: "+err.Error())
			return
		}
	}
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	// deepseek 的凭据不在表单里，来自当前激活的 LLM 配置；同时它每次搜索都跑一次
	// 模型推理，30s 的通用上限偏紧，单独放宽。这里不预判配置能不能用——测这一下
	// 本来就是给用户自己确认的手段，真跑不通时下面的报错比预判更有信息量。
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		if dsBase := strings.TrimSpace(cfg.DeepSeekBaseURL); dsBase != "" {
			if err := validateServiceEndpointURL(r.Context(), dsBase, false, controlPorts...); err != nil {
				guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked testWebSearch deepseek base_url=%q err=%v", dsBase, err))
				writeErr(w, 400, "deepseek base_url 被安全策略拦截: "+err.Error())
				return
			}
		}
		wall = 120 * time.Second
		// 搜索词由 DeepSeek 端的模型自行决定，"test" 太空泛会让它跳过搜索直接作答。
		probeQuery = "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "搜索返回 0 条结果（可能被限流或代理不通）", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under 主 Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "任务正在删除，无法新建会话")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "任务正在删除，无法发送新消息")
		return
	}
	// 注意:任务暂停(paused)不拦截主 Agent 对话。主 Agent 编排会话独立于 planner/
	// worker 的暂停,暂停中仍可继续对话(暂停只终止其正在进行的那一轮,见 control())。
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // 方式1 上传的文件(路径相对任务工作目录)
		Seg         *int             `json:"seg,omitempty"`         // 目标主会话分段;缺省=最新段
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		writeErr(w, 409, "任务正在删除，无法发送新消息")
		return
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		writeErr(w, 409, "主 Agent 正在处理上一条消息，请稍候")
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: req.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if req.Seg != nil && *req.Seg >= 0 {
		mainSeg = *req.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the 主 Agent 编排会话 survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT r.Context()): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			defer func() {
				s.finishTaskChat(t.ID, cancel)
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // set_goals 新增目标 → 把任务拉回 running
			// 把上传附件的【绝对路径】清单拼进发给 agent 的消息,它据此用 Read/Bash 打开文件。
			// taskDir = agent 的工作目录(CWD),与 chatUpload 落盘、ensureRunDir 一致。
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			agentMsg := composeAgentMessage(agentMessage, req.Attachments, taskDir)
			s.engine.BeginLLMCall(t.ID)
			_, err := ma.Chat(ctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			if err != nil && ctx.Err() == nil {
				s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "（主 Agent 出错：" + err.Error() + "）", MainSeg: segPtr})
			}
		}()
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple命令 + 态势摘要.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "意图") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "意图"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "已注入一条高优先级意图：" + text
	case strings.HasPrefix(m, "提示") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "提示"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "已记录提示，规划者下次会读到：" + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fndCount, _ := t.Store.CountByKind(db.KindFinding)
		openCount, _ := t.Store.CountOpenIntents()
		return fmt.Sprintf("（规则模式，未配置 LLM）当前态势：资产 %d，待领意图 %d，确认发现 %d。\n可用指令：以\"意图 ...\"注入意图，\"提示 ...\"给规划者提示。", assets, openCount, fndCount)
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	dbFindings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID, ExcludeStatuses: exportExcludeStatuses}, nil)
	if err != nil {
		dbFindings = nil
	}
	var nodeFindings []*db.Node
	if len(dbFindings) == 0 {
		nodeFindings, _ = t.Store.ListByKind(db.KindFinding, 1000)
	}
	counts, _ := s.exportTaskAssetsByType(t)
	if counts == nil {
		counts = map[string]int{}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 1000)
	var pp *db.ProgramProfile
	if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
		pp = s.taskProgramProfileByID(tid)
	}
	md := report.Markdown(report.Input{
		Title:          t.Description,
		Goal:           t.Goal,
		GeneratedAt:    time.Now(),
		AssetCounts:    counts,
		Findings:       nodeFindings,
		DBFindings:     dbFindings,
		Goals:          report.GoalLines(goals),
		Coverage:       s.reportCoverage(t),
		ProgramProfile: pp,
		AssetNames:     s.reportAssetNames(dbFindings),
		ArtifactNames:  s.reportArtifactNames(t.ID),
		Lang:           strings.TrimSpace(r.URL.Query().Get("lang")),
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc prunes dangling asset/exploration links, stale deleted-task ID references,
// and expired temporary CRS/session build files older than ttl seconds (default 86400).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	ttlSec := atoiDefault(r.URL.Query().Get("ttl"), 86400)
	if ttlSec < 60 {
		ttlSec = 60
	}
	cutoff := time.Now().Add(-time.Duration(ttlSec) * time.Second)

	var stats db.GCStats
	if as := s.m.Assets(); as != nil {
		if st, err := as.GCOrphans(); err == nil {
			stats = st
		}
	}

	var tempRemoved int64
	pruneDirOlderThan := func(root string, skipSubdir string) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if skipSubdir != "" && entry.Name() == skipSubdir {
				continue
			}
			full := filepath.Join(root, entry.Name())
			info, statErr := entry.Info()
			if statErr != nil {
				continue
			}
			if info.ModTime().Before(cutoff) {
				if entry.IsDir() {
					if os.RemoveAll(full) == nil {
						tempRemoved++
					}
				} else if os.Remove(full) == nil {
					tempRemoved++
				}
			}
		}
	}

	pruneDirOlderThan(filepath.Join(os.TempDir(), "artex_sessions"), "")
	artexBuildDir := ".artex_build"
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		artexBuildDir = filepath.Join(s.m.dir, ".artex_build")
	}
	pruneDirOlderThan(artexBuildDir, "auth_states")

	total := stats.LinksRemoved + stats.AnchorsRemoved + stats.AssetsTrimmed + tempRemoved
	writeJSON(w, 200, map[string]any{
		"removed":            total,
		"links_removed":      stats.LinksRemoved,
		"anchors_removed":    stats.AnchorsRemoved,
		"assets_trimmed":     stats.AssetsTrimmed,
		"temp_files_removed": tempRemoved,
		"ttl_seconds":        ttlSec,
	})
}

// --- utils ---

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
		if tlsHSTS.Load() && isHTTPSRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func allowedCORSOrigins() map[string]bool {
	out := map[string]bool{}
	if BuildVersion == "dev" {
		out["http://localhost:3000"] = true
		out["http://127.0.0.1:3000"] = true
	}
	for _, part := range strings.Split(os.Getenv("ARTEX_CORS_ORIGINS"), ",") {
		if orig := strings.TrimRight(strings.TrimSpace(part), "/"); orig != "" {
			out[orig] = true
		}
	}
	return out
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		allowed := allowedCORSOrigins()
		if origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Setup-Token")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !allowed[origin] {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	safeMsg := config.RedactSecrets(msg)
	if code >= http.StatusInternalServerError {
		log.Printf("[api] http %d: %s", code, safeMsg)
		safeMsg = "服务器内部错误"
	}
	writeJSON(w, code, map[string]any{"error": safeMsg})
}

// writeInternalError returns a generic 5xx message to the caller and logs the real
// cause server-side: database/driver details must not reach the browser.
func writeInternalError(w http.ResponseWriter, scope string, err error) {
	log.Printf("[api] %s: %v", scope, err)
	writeErr(w, http.StatusInternalServerError, "服务器内部错误")
}

// Close releases process-scoped resources owned by Server (safe to call repeatedly).
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.c2native != nil {
		s.c2native.StopAll()
	}
	s.stopAllTaskBrowsers()
	s.Shutdown()
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// taskAutopilot 开启/关闭单任务的「自主推进」。
func (s *Server) taskAutopilot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
		Resume  bool  `json:"resume"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		writeErr(w, 400, "enabled 必填（true|false）")
		return
	}
	ls := t.lifecycleSnapshot()
	if *req.Enabled && req.Resume && isTerminalStatus(ls.Status) {
		writeErr(w, 409, "任务已结束，请先复跑意图或新增目标恢复后再开启自主推进")
		return
	}
	updated, err := s.m.SetTaskAutopilot(id, *req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resumed := false
	status := ls.Status
	if updated != nil {
		status = updated.lifecycleSnapshot().Status
		if *req.Enabled {
			if cur := updated.lifecycleSnapshot(); req.Resume && (cur.Paused || cur.Queued) {
				if _, err := s.applyTaskControl(updated, "resume"); err != nil {
					writeErr(w, 409, err.Error())
					return
				}
				resumed = true
				status = updated.lifecycleSnapshot().Status
			}
			updated.Notify()
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "autopilot": *req.Enabled, "resumed": resumed, "status": status,
	})
}

// lookupActiveTaskByHostCached resolves a running task ID matching host from
// in-memory Manager tasks and active CRS endpoints using a short TTL cache,
// avoiding PostgreSQL ListTasks queries on the hot proxy-block callback path.
func (s *Server) lookupActiveTaskByHostCached(host string) int64 {
	if s == nil || s.m == nil {
		return 0
	}
	hostLow := strings.ToLower(strings.TrimSpace(host))
	if hostLow == "" {
		return 0
	}
	now := time.Now()
	s.proxyTaskCacheMu.Lock()
	if s.proxyTaskByHost != nil && now.Sub(s.proxyTaskCacheAt) < 5*time.Second {
		if tid, ok := s.proxyTaskByHost[hostLow]; ok {
			s.proxyTaskCacheMu.Unlock()
			return tid
		}
	} else {
		s.proxyTaskByHost = make(map[string]int64, 32)
		s.proxyTaskCacheAt = now
	}
	s.proxyTaskCacheMu.Unlock()

	var matched int64
	for _, tk := range s.m.List() {
		if tk == nil || tk.lifecycleSnapshot().Status != "running" {
			continue
		}
		tid, err := strconv.ParseInt(tk.ID, 10, 64)
		if err != nil || tid <= 0 {
			continue
		}
		if rt := agent.PeekTaskCRSRuntime(tid); rt != nil {
			for _, ep := range rt.SnapshotEndpoints() {
				if strings.Contains(strings.ToLower(ep.URL), hostLow) {
					matched = tid
					break
				}
			}
			if matched > 0 {
				break
			}
		}
		if strings.Contains(strings.ToLower(tk.Description), hostLow) || strings.Contains(strings.ToLower(tk.Goal), hostLow) {
			matched = tid
			break
		}
	}

	s.proxyTaskCacheMu.Lock()
	if s.proxyTaskByHost == nil || len(s.proxyTaskByHost) >= 256 {
		s.proxyTaskByHost = make(map[string]int64, 32)
		s.proxyTaskCacheAt = now
	}
	s.proxyTaskByHost[hostLow] = matched
	s.proxyTaskCacheMu.Unlock()
	return matched
}

// closeAllPWSessions closes and removes any Playwright sessions bound to s.
func (s *Server) closeAllPWSessions() {
	if s == nil {
		return
	}
	pwMgrMu.Lock()
	m := pwMgrs[s]
	delete(pwMgrs, s)
	pwMgrMu.Unlock()
	if m == nil {
		return
	}
	m.mu.Lock()
	sessions := make([]*pwSession, 0, len(m.sessions))
	for id, sess := range m.sessions {
		if sess != nil {
			sessions = append(sessions, sess)
		}
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
}

// zipDocxFiles 打包 stage 目录下的 .docx 文件为 zip（批量 Word 导出）。
func zipDocxFiles(stage, zipPath string) (retErr error) {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	zipFile, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			_ = zipFile.Close()
			_ = os.Remove(zipPath)
		}
	}()
	zw := zip.NewWriter(zipFile)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".docx") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(stage, e.Name()))
		if err != nil {
			_ = zw.Close()
			return err
		}
		f, err := zw.Create(e.Name())
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = zw.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return zipFile.Close()
}
