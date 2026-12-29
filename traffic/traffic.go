// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/sirupsen/logrus"
	_ "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

CREATE TABLE IF NOT EXISTS evidence_pins (
  exchange_id TEXT PRIMARY KEY,
  pinned_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_pins_at ON evidence_pins(pinned_at);
`

// ftsSchema is applied separately from indexSchema: a driver build without FTS5
// must degrade to "no full-text search" rather than take the whole recorder down.
// trigram (not the default unicode61) is required for two reasons this subsystem
// depends on: it matches arbitrary substrings — "ssw0r" finds "P@ssw0rd" — and it
// handles CJK, which unicode61 does not tokenize. Contentless (content=”) keeps
// only the index, since the text itself lives in exchange_bodies; contentless_delete
// lets rows be deleted without replaying the original text back in.
const ftsSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`

const (
	exchangeMetaCols           = `id,COALESCE(ts,0),COALESCE(host,''),COALESCE(method,''),COALESCE(url_template,''),COALESCE(url,''),COALESCE(status,0),COALESCE(content_type,''),COALESCE(resp_len,0),COALESCE(path,'')`
	exchangeMetaColsWithReqLen = `id,COALESCE(ts,0),COALESCE(host,''),COALESCE(method,''),COALESCE(url_template,''),COALESCE(url,''),COALESCE(status,0),COALESCE(content_type,''),COALESCE(req_len,0),COALESCE(resp_len,0),COALESCE(path,'')`
	// maxInlineBody is the cutoff between a body stored inline (SQLite column) and
	// one spilled to the content-addressed blob store.
	maxInlineBody = 256 * 1024
	// blobPreview is how much of a spilled body stays inline so readers can tell
	// what it is (JSON shape, SQL dump header, ZIP magic) without fetching it.
	blobPreview = 8 * 1024
	// maxIndexBody caps a single body's contribution to the full-text index. Text
	// is indexed in full below this; binary never reaches the index at all.
	maxIndexBody = 4 * 1024 * 1024
	// minTrigram is the shortest term the trigram tokenizer can match; shorter
	// queries fall back to metadata LIKE.
	minTrigram = 3
	// maxBlobRead caps one traffic_blob read so paging through a large body never
	// floods the agent's context.
	maxBlobRead = 8 * 1024
	// autoVacuumIncremental is SQLite's numeric value for auto_vacuum=incremental.
	autoVacuumIncremental = 2
	// reclaimChunkPages bounds how much index space one locked step returns to the
	// filesystem (pages are 4KiB, so ~32MB). Reclamation holds the write lock, and
	// record() runs before go-mitmproxy replies to the client, so an unbounded
	// pass would stall the very requests being recorded.
	reclaimChunkPages = 8192
	// reclaimMergePages bounds the full-text merge done alongside each chunk.
	// Deleting from a contentless_delete index only writes tombstones; merging is
	// what discards them, and left undone the index grows on every deletion.
	reclaimMergePages = 256
	// reclaimMergeSteps bounds how many merges one reclamation performs. fts5
	// offers no way to ask whether an index has settled — its special INSERT
	// registers a row change of its own, so change counting cannot tell a real
	// merge from a no-op — so the budget is simply spent down, and whatever is
	// left over falls to the next deletion.
	reclaimMergeSteps = 16
	// reclaimMaxSteps backstops the loop. Both merging and incremental_vacuum are
	// documented to stop making progress eventually, but a reclamation that cannot
	// converge must give up rather than spin holding the write lock.
	reclaimMaxSteps = 512
	// reclaimBudget caps one background reclamation. Deleting a busy host can free
	// gigabytes, and the next deletion resumes wherever this one stopped.
	reclaimBudget = 5 * time.Minute
)

// TrafficSearchDescription is persisted into the tool catalog for new and
// upgraded installations. Keep it in the traffic package so the runtime tool
// and the catalog migration cannot drift apart.
const TrafficSearchDescription = "查询记录代理已抓取的目标流量（必须指定 host；支持裸主机、主机:端口或完整 URL，可再按 URL 子串或正文关键词过滤）。指定端口时只返回该服务的流量，避免同一 IP 的不同端口串包。body_contains 会在已抓取的请求/响应头与正文中做全文搜索，支持任意子串和中文（至少 3 个字符）。仅返回极轻量索引(id/method/url/status/resp_len)，不含响应内容；结果非空后必须用 traffic_get 逐条核实请求/响应，再把确实支持当前漏洞的 ID 交给 bind_finding_traffic。默认只返回 3 条、每页最多 10 条；结果多时用 page 翻页。"

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	dir       string
	addr      string
	db        *sql.DB
	wmu       sync.Mutex // serializes record() vs DeleteHost (SQLite writes)
	seq       atomic.Int64
	bootNonce uint32
	proxy     *mproxy.Proxy
	// fts reports whether the full-text index is available. False on a driver
	// build without FTS5: recording and metadata search still work, body search
	// degrades to unsupported rather than erroring.
	fts bool
	// reaping tracks background reclamation of legacy trees and index space, so
	// shutdown and tests can wait for it instead of racing it.
	reaping sync.WaitGroup
	// incrementalVacuum reports whether the index can return freed pages to the
	// filesystem on its own. False on a database created before this was the
	// default: PRAGMA incremental_vacuum is a silent no-op there, so deletions
	// reclaim nothing until an explicit full compaction converts the file.
	incrementalVacuum bool
	// reclaiming keeps a single background reclamation in flight. Concurrent ones
	// would only contend for wmu, never finish sooner.
	reclaiming atomic.Bool
	reclaimGen atomic.Int64
	// closed is shut by Close so a reclamation abandons its remaining budget
	// instead of holding shutdown open for minutes. Nil on the zero value, which
	// stopping() treats as "not closing".
	closed    chan struct{}
	closeOnce sync.Once
	running   atomic.Bool
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target — unrecorded — instead of being killed.
	pass sync.Map // hostname(string) -> struct{}
	// upstream is the global egress proxy every captured request is forwarded
	// through (nil = dial targets directly). Both the intercepted and the
	// transparent-passthrough paths honor it (go-mitmproxy's getUpstreamConn),
	// so no host escapes it. Hot-swappable at runtime via SetUpstreamProxy.
	upstream          atomic.Pointer[url.URL]
	upstreamBridgeMu  sync.Mutex
	upstreamBridgeLn  net.Listener
	upstreamBridgeURL atomic.Pointer[url.URL]

	pool                 atomic.Pointer[selector]
	poolSetMu            sync.Mutex
	poolBridges          sync.Map // upstreamURL(string) -> *poolTLSBridge
	strictEgress         atomic.Bool
	directRecordFallback atomic.Bool
	lastPickOnce         sync.Once
	lastPick             *shardedCache

	// Per-boot proxy credentials + control-plane port exclusions for SSRF defense.
	authMu       sync.RWMutex
	proxyUser    string
	proxyPass    string
	controlPorts []int

	// Adaptive proxy block callback notified when MITM observes WAF/429 blocks through a pool node.
	onProxyBlockMu       sync.RWMutex
	onProxyBlock         func(host string, status int, wafVendor string)
	onProxyBlockTask     func(taskID int64, host string, status int, wafVendor string)
	flowTaskByRemoteAddr sync.Map // client remoteAddr -> int64 taskID
	flowTaskCount        atomic.Int64
	flowStartTimes       sync.Map // *mproxy.Flow -> time.Time

	// Active in-flight blob pins (spill/export/import/evidence) so gcBlobs can walk outside wmu safely.
	blobPinMu sync.Mutex
	blobPins  map[string]int

	// Optional upstream CA bundle (e.g., host Burp Suite Pro CA PEM) and non-blocking record observer.
	upstreamCAPool atomic.Pointer[x509.CertPool]
	upstreamCAFile atomic.Value // string
	onRecordMu     sync.RWMutex
	onRecord       func(RecordSummary)

	// Async streaming Passive Offensive Analyzer state (zero lock overhead on wmu/proxy fast path).
	passiveHooks     atomic.Pointer[[]PassiveHook]
	hasPassive       atomic.Bool
	passiveOnce      sync.Once
	passiveStopOnce  sync.Once
	passiveCh        chan PassiveInput
	passiveStop      chan struct{}
	passiveWG        sync.WaitGroup
	passiveEnqueued  atomic.Int64
	passiveProcessed atomic.Int64
	passiveDropped   atomic.Int64
	passiveFindings  atomic.Int64
}

// RecordSummary describes a committed HTTP exchange without holding SQLite write locks.
type RecordSummary struct {
	ID          string
	Host        string
	Method      string
	URL         string
	Status      int
	ContentType string
}

func generateProxySecret() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("artex-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs"), filepath.Join(dir, "_ca")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		_ = os.Chmod(d, 0o700)
	}
	// busy_timeout is a per-connection setting, so it belongs in the DSN rather
	// than in a one-off Exec: the pool opens connections on demand, and an Exec
	// only configures whichever one happened to serve it — leaving every other
	// connection to fail instantly the moment a writer holds the database.
	// The driver splits the DSN at the first '?', so a data directory containing
	// one would silently name a different file; that path falls back to a bare
	// DSN, where initIndex still applies the pragmas to its own connection.
	index := filepath.Join(dir, "_index", "index.sqlite")
	absIndex, absErr := filepath.Abs(index)
	if absErr != nil {
		absIndex = index
	}
	dsn := index
	if !strings.ContainsRune(absIndex, '?') {
		p := filepath.ToSlash(absIndex)
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		u := url.URL{
			Scheme:   "file",
			Path:     p,
			RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)",
		}
		dsn = u.String()
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	pass := generateProxySecret()
	config.RegisterSecret(pass)
	var nonceBuf [4]byte
	var bootNonce uint32
	if _, rerr := rand.Read(nonceBuf[:]); rerr == nil {
		bootNonce = binary.BigEndian.Uint32(nonceBuf[:])
	} else {
		bootNonce = uint32(time.Now().UnixNano())
	}
	t := &Traffic{
		dir:          dir,
		addr:         addr,
		db:           db,
		bootNonce:    bootNonce,
		closed:       make(chan struct{}),
		proxyUser:    "artex",
		proxyPass:    pass,
		controlPorts: []int{8787, 5432},
	}
	if err := t.initIndex(); err != nil {
		db.Close()
		return nil, err
	}

	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: os.Getenv("ARTEX_TRAFFIC_SSL_INSECURE") == "1",
		CaRootPath:  filepath.Join(dir, "_ca"),
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Restrict MITM CA private key if created alongside cert.
	caKeyPath := filepath.Join(dir, "_ca", "mitmproxy-ca.pem")
	if _, statErr := os.Stat(caKeyPath); statErr == nil {
		if cerr := os.Chmod(caKeyPath, 0o600); cerr != nil {
			p.Close()
			db.Close()
			return nil, fmt.Errorf("restrict MITM CA key permissions %s: %w", caKeyPath, cerr)
		}
	}

	// Require per-boot Basic auth + enforce metadata/control-plane SSRF blocking on all proxy requests/CONNECTs.
	p.SetAuthProxy(t.authenticateAndFilterProxyRequest)
	// Upstream selection. By default (no global egress proxy set) targets are
	// dialed DIRECTLY: go-mitmproxy's own default upstream uses
	// http.ProxyFromEnvironment, so an HTTP_PROXY/HTTPS_PROXY in the environment
	// (a VPN/system proxy) would make it forward target requests through that
	// external proxy — which can't reach the target → 502. Returning nil forces
	// a direct dial. When a global egress proxy IS configured (SetUpstreamProxy),
	// every captured request — intercepted AND transparently tunneled — is
	// forwarded through it instead, so no host leaks the real source IP.
	p.SetUpstreamProxy(func(req *http.Request) (*url.URL, error) {
		if pool := t.pool.Load(); pool != nil {
			if u := pool.Pick(req.Host); u != nil {
				t.storeLastPick(hostOnly(req.Host), u.String())
				if strings.EqualFold(u.Scheme, "https") {
					if bu := t.poolTLSBridgeURL(u); bu != nil {
						return bu, nil
					}
				}
				return u, nil
			}
			if t.strictEgress.Load() && pool.Configured() {
				if t.directRecordFallback.Load() {
					return nil, nil
				}
				u, _ := url.Parse(strictBlockProxy)
				return u, nil
			}
		}
		if bu := t.upstreamBridgeURL.Load(); bu != nil {
			return bu, nil
		}
		return t.upstream.Load(), nil
	})
	// Fail-open: MITM every host by default, EXCEPT ones a prior request proved we
	// can't intercept without breaking (see maybePassthrough). Those are tunneled
	// transparently so the request still reaches the target instead of being killed.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		h := hostOnly(req.Host)
		v, ok := t.pass.Load(h)
		if !ok {
			return true
		}
		if exp, isTime := v.(time.Time); isTime && time.Now().After(exp) {
			t.pass.Delete(h)
			return true
		}
		return false
	})
	p.AddAddon(&sink{t: t})
	t.proxy = p
	return t, nil
}

// initIndex applies the schema on a single pinned connection. Pinning is what
// makes auto_vacuum reliable: it can only be set while the database still holds
// no tables, and only the VACUUM that follows writes it into the file header —
// two steps a pooled *sql.DB is free to route to different connections, which
// would silently drop the setting.
//
// auto_vacuum=incremental is what lets a deletion hand freed pages back to the
// filesystem. Without it SQLite merely chains them onto its freelist, so the
// index file never shrinks no matter how much traffic is deleted — and since
// every body below maxInlineBody lives in that file, plus a trigram index
// roughly twice the size of the text it covers, a capture-heavy install ends up
// holding gigabytes for traffic it no longer has. On a database that already has
// tables the pragma is a documented no-op, so installs created before this keep
// auto_vacuum=0 until a full compaction converts the file; incrementalVacuum
// records that so reclaim can say so instead of pretending to reclaim.
func (t *Traffic) initIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Re-applied rather than left to the DSN so the bare-DSN fallback in Open is
	// still correct: journal_mode persists in the file header, which is what every
	// later connection reads.
	for _, p := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			return err
		}
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		for _, p := range []string{`PRAGMA auto_vacuum=incremental`, `VACUUM`} {
			if _, err := conn.ExecContext(ctx, p); err != nil {
				return err
			}
		}
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	t.incrementalVacuum = mode == autoVacuumIncremental
	if !t.incrementalVacuum {
		log.Printf("[traffic] 索引库未启用增量回收（auto_vacuum=%d）：删除流量不会缩小 index.sqlite，需要执行一次存储压缩来转换", mode)
	}
	if _, err := conn.ExecContext(ctx, indexSchema); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, ftsSchema); err != nil {
		log.Printf("[traffic] 全文索引不可用，正文搜索将被禁用（元数据搜索不受影响）：%v", err)
		return nil
	}
	t.fts = true
	return nil
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ProxyAddr returns the credential-free address displayed in UI/prompts. A bare
// ":port" maps to loopback; when ARTEX_PROXY_ADVERTISE_HOST is configured (e.g.
// "artex" for split-container runners), its host replaces the listen host while
// preserving explicit non-loopback addresses when unset.
func (t *Traffic) ProxyAddr() string {
	if adv := strings.TrimSpace(os.Getenv("ARTEX_PROXY_ADVERTISE_HOST")); adv != "" {
		if _, port, err := net.SplitHostPort(t.addr); err == nil && port != "" {
			return "http://" + net.JoinHostPort(adv, port)
		}
	}
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

// AuthenticatedProxyAddr returns the proxy URL with per-boot credentials embedded
// for trusted agent/toolchain subprocesses (HTTP_PROXY / WebFetchProxy / Playwright).
func (t *Traffic) AuthenticatedProxyAddr() string {
	return t.AuthenticatedProxyAddrForTask(0)
}

// AuthenticatedProxyAddrForTask returns the authenticated proxy URL optionally
// tagged with +t<taskID> so per-task flows attribute accurately back to taskID.
func (t *Traffic) AuthenticatedProxyAddrForTask(taskID int64) string {
	base := t.ProxyAddr()
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	t.authMu.RLock()
	user, pass := t.proxyUser, t.proxyPass
	t.authMu.RUnlock()
	if user != "" && pass != "" {
		if taskID > 0 {
			user = fmt.Sprintf("%s+t%d", user, taskID)
		}
		u.User = url.UserPassword(user, pass)
	}
	return u.String()
}

// ProxyCredentials returns the per-boot Basic auth username and password.
func (t *Traffic) ProxyCredentials() (string, string) {
	t.authMu.RLock()
	defer t.authMu.RUnlock()
	return t.proxyUser, t.proxyPass
}

// SetControlPorts sets loopback ports (e.g. console 8787, PG 5432, runner port)
// that the proxy refuses to connect to, preventing local SSRF pivots.
func (t *Traffic) SetControlPorts(ports ...int) {
	t.authMu.Lock()
	defer t.authMu.Unlock()
	t.controlPorts = append([]int(nil), ports...)
}

func (t *Traffic) authenticateAndFilterProxyRequest(res http.ResponseWriter, req *http.Request) (bool, error) {
	t.authMu.RLock()
	wantUser := t.proxyUser
	wantPass := t.proxyPass
	ports := append([]int(nil), t.controlPorts...)
	t.authMu.RUnlock()

	authHdr := req.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(authHdr, "Basic ") {
		res.Header().Set("Proxy-Authenticate", `Basic realm="ARTEX"`)
		return false, errors.New("missing proxy authentication")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(authHdr, "Basic ")))
	if err != nil {
		res.Header().Set("Proxy-Authenticate", `Basic realm="ARTEX"`)
		return false, errors.New("malformed proxy authentication header")
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	baseUser, taskTag, hasTask := strings.Cut(user, "+t")
	if !ok ||
		subtle.ConstantTimeCompare([]byte(baseUser), []byte(wantUser)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass)) != 1 {
		res.Header().Set("Proxy-Authenticate", `Basic realm="ARTEX"`)
		return false, errors.New("invalid proxy credentials")
	}
	if req.RemoteAddr != "" {
		if hasTask {
			if tid, perr := strconv.ParseInt(strings.TrimSpace(taskTag), 10, 64); perr == nil && tid > 0 {
				if _, existed := t.flowTaskByRemoteAddr.Swap(req.RemoteAddr, tid); !existed {
					if t.flowTaskCount.Add(1) > 4096 {
						t.flowTaskByRemoteAddr.Range(func(k, _ any) bool {
							if k == req.RemoteAddr {
								return true
							}
							if _, loaded := t.flowTaskByRemoteAddr.LoadAndDelete(k); loaded {
								t.flowTaskCount.Add(-1)
								return false
							}
							return true
						})
					}
				}
			} else {
				if _, loaded := t.flowTaskByRemoteAddr.LoadAndDelete(req.RemoteAddr); loaded {
					t.flowTaskCount.Add(-1)
				}
			}
		} else {
			// Clear any previous keep-alive task binding when a reused connection sends
			// a request without a +t<taskID> tag so task IDs never bleed across flows.
			if _, loaded := t.flowTaskByRemoteAddr.LoadAndDelete(req.RemoteAddr); loaded {
				t.flowTaskCount.Add(-1)
			}
		}
	}

	// Never forward proxy credentials upstream to target servers.
	req.Header.Del("Proxy-Authorization")

	targetHost := strings.TrimSpace(req.Host)
	defPort := 80
	if strings.EqualFold(req.Method, http.MethodConnect) || (req.URL != nil && strings.EqualFold(req.URL.Scheme, "https")) {
		defPort = 443
	}
	if targetHost == "" && req.URL != nil {
		targetHost = req.URL.Host
	}
	if targetHost != "" {
		blockPrivate := os.Getenv("ARTEX_PROXY_BLOCK_PRIVATE") == "1"
		if err := sandbox.CheckHostPortSSRF(req.Context(), targetHost, defPort, blockPrivate, ports...); err != nil {
			res.Header().Set("X-Artex-Block-Reason", err.Error())
			return false, fmt.Errorf("blocked SSRF destination %s: %w", targetHost, err)
		}
	}
	return true, nil
}

// ProxyPoolEnabled reports whether the proxy pool is configured and running.
func (t *Traffic) ProxyPoolEnabled() bool {
	return t.pool.Load() != nil
}

// SetUpstreamProxy points every captured request at a global egress proxy
// (http/https/socks5, optional user:pass in the URL). An empty raw string clears
// it, restoring direct dialing. The change is atomic and takes effect on the next
// connection — no restart, no proxy rebuild. go-mitmproxy dials all three schemes
// itself, so socks5 works uniformly here regardless of the target tool.
func (t *Traffic) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		t.closeUpstreamBridge()
		t.upstream.Store(nil)
		return nil
	}
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return err
	}
	if _, selfPort, sErr := net.SplitHostPort(t.addr); sErr == nil && selfPort != "" && u.Port() == selfPort {
		h := strings.ToLower(u.Hostname())
		if h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0" {
			return fmt.Errorf("upstream proxy %q points to ARTEX MITM's own listen port :%s (proxy loop blocked)", raw, selfPort)
		}
	}
	if err := t.verifyUpstreamTLSIfHTTPS(u); err != nil {
		return err
	}
	if strings.EqualFold(u.Scheme, "https") {
		if err := t.startUpstreamTLSBridge(u); err != nil {
			return err
		}
	} else {
		t.closeUpstreamBridge()
	}
	t.upstream.Store(u)
	return nil
}

func (t *Traffic) closeUpstreamBridge() {
	t.upstreamBridgeMu.Lock()
	ln := t.upstreamBridgeLn
	t.upstreamBridgeLn = nil
	t.upstreamBridgeURL.Store(nil)
	t.upstreamBridgeMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (t *Traffic) startUpstreamTLSBridge(u *url.URL) error {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	targetAddr := net.JoinHostPort(u.Hostname(), port)
	serverName := u.Hostname()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("start verified upstream TLS bridge: %w", err)
	}
	bridgeURL := &url.URL{
		Scheme: "http",
		User:   u.User,
		Host:   ln.Addr().String(),
	}

	t.upstreamBridgeMu.Lock()
	prev := t.upstreamBridgeLn
	t.upstreamBridgeLn = ln
	t.upstreamBridgeURL.Store(bridgeURL)
	t.upstreamBridgeMu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer clientConn.Close()
				tlsCfg := &tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: serverName,
					RootCAs:    t.UpstreamCACertPool(),
				}
				d := &net.Dialer{Timeout: 10 * time.Second}
				upConn, derr := tls.DialWithDialer(d, "tcp", targetAddr, tlsCfg)
				if derr != nil {
					return
				}
				defer upConn.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(upConn, clientConn)
					if tc, ok := upConn.NetConn().(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(clientConn, upConn)
					if tc, ok := clientConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()
	return nil
}

// SetUpstreamCACert loads an optional PEM CA certificate (e.g., host Burp Suite Pro CA)
// so HTTPS upstream proxy validation and Chromium/Playwright combined CA bundles trust it cleanly.
func (t *Traffic) SetUpstreamCACert(pemPath string) error {
	if t == nil {
		return nil
	}
	clean := strings.TrimSpace(pemPath)
	combinedPath := filepath.Join(t.dir, "_ca", "combined-ca-cert.pem")
	if clean == "" {
		t.upstreamCAPool.Store(nil)
		t.upstreamCAFile.Store("")
		_ = os.Remove(combinedPath)
		return nil
	}
	rawPEM, err := os.ReadFile(clean)
	if err != nil {
		return fmt.Errorf("read upstream CA cert %q: %w", clean, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	parsed := 0
	rest := rawPEM
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			cert, cErr := x509.ParseCertificate(blk.Bytes)
			if cErr != nil {
				return fmt.Errorf("parse certificate in %q: %w", clean, cErr)
			}
			pool.AddCert(cert)
			parsed++
		}
	}
	if parsed == 0 {
		return fmt.Errorf("upstream CA file %q contains no valid X.509 CERTIFICATE blocks", clean)
	}
	t.upstreamCAPool.Store(pool)
	t.upstreamCAFile.Store(clean)
	t.refreshCombinedCACert()
	return nil
}

func (t *Traffic) refreshCombinedCACert() {
	if t == nil {
		return
	}
	caPath, ok := t.upstreamCAFile.Load().(string)
	if !ok || strings.TrimSpace(caPath) == "" {
		return
	}
	rawPEM, err := os.ReadFile(caPath)
	if err != nil || len(rawPEM) == 0 {
		return
	}
	baseCAPath := filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
	combinedPath := filepath.Join(t.dir, "_ca", "combined-ca-cert.pem")
	var combined bytes.Buffer
	if mitmPEM, mErr := os.ReadFile(baseCAPath); mErr == nil {
		combined.Write(mitmPEM)
		if !bytes.HasSuffix(mitmPEM, []byte("\n")) {
			combined.WriteByte('\n')
		}
	}
	combined.Write(rawPEM)
	_ = writeFileAtomic(combinedPath, combined.Bytes(), 0o644)
}

// UpstreamCACertPool returns the configured upstream CA pool, or nil if unset.
func (t *Traffic) UpstreamCACertPool() *x509.CertPool {
	if t == nil {
		return nil
	}
	return t.upstreamCAPool.Load()
}

func (t *Traffic) verifyUpstreamTLSIfHTTPS(u *url.URL) error {
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	if os.Getenv("ARTEX_TRAFFIC_SSL_INSECURE") == "1" {
		return nil
	}
	pool := t.UpstreamCACertPool()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: u.Hostname(),
		RootCAs:    pool,
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("upstream HTTPS proxy %s TLS verification failed (configure Burp CA PEM via SetUpstreamCACert): %w", addr, err)
	}
	_ = conn.Close()
	return nil
}

// SetOnRecord registers a non-blocking callback notified after an exchange commits.
func (t *Traffic) SetOnRecord(fn func(RecordSummary)) {
	if t == nil {
		return
	}
	t.onRecordMu.Lock()
	t.onRecord = fn
	t.onRecordMu.Unlock()
}

// UpstreamProxy returns the global egress proxy the MITM actually holds.
func (t *Traffic) UpstreamProxy() string {
	u := t.upstream.Load()
	if u == nil {
		return ""
	}
	return u.String()
}

// ValidateProxyURL parses and checks a proxy URL (http/https/socks5, optional
// user:pass), returning the parsed URL. Exposed so callers can validate a global
// proxy before persisting it even when the traffic proxy itself is disabled.
func ValidateProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("解析代理地址 %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Path == "/" {
		u.Path = ""
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	case "":
		return nil, fmt.Errorf("代理 %q 缺少协议(用 http://、https://、socks5:// 或 socks5h://)", raw)
	default:
		return nil, fmt.Errorf("不支持的代理协议 %q(用 http、https、socks5 或 socks5h)", u.Scheme)
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("代理 %q 不允许包含路径或查询参数", raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("代理 %q 缺少主机地址", raw)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("代理 %q 缺少主机地址", raw)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return nil, fmt.Errorf("代理 %q 的主机名含非法字符", raw)
	}
	if !isProxyHost(host) {
		return nil, fmt.Errorf("代理 %q 的主机名 %q 不是合法的 IP 或域名", raw, host)
	}
	p := u.Port()
	if p == "" {
		return nil, fmt.Errorf("代理 %q 缺少端口", raw)
	}
	portNum, perr := strconv.Atoi(p)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("代理 %q 的端口 %q 无效(必须在 1..65535 之间)", raw, p)
	}
	return u, nil
}

func isProxyHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.Contains(host, ":") {
		return net.ParseIP(host) != nil
	}
	for _, c := range host {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (go-mitmproxy writes it here on first start). If an upstream CA
// (e.g. Burp Suite Pro CA) is also configured, returns the combined PEM bundle path.
func (t *Traffic) CACertPath() string {
	base := filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
	combined := filepath.Join(t.dir, "_ca", "combined-ca-cert.pem")
	if v, ok := t.upstreamCAFile.Load().(string); ok && v != "" {
		if st, err := os.Stat(combined); err == nil && !st.IsDir() {
			if bst, berr := os.Stat(base); berr == nil && bst.ModTime().After(st.ModTime()) {
				t.refreshCombinedCACert()
			}
			return combined
		}
		t.refreshCombinedCACert()
		if st, err := os.Stat(combined); err == nil && !st.IsDir() {
			return combined
		}
	}
	return base
}

// Start runs the proxy (blocking); run in a goroutine.
func (t *Traffic) Start() error {
	t.refreshCombinedCACert()
	t.running.Store(true)
	err := t.proxy.Start()
	t.running.Store(false)
	return err
}

// Running reports whether the recording proxy is currently serving.
func (t *Traffic) Running() bool { return t.running.Load() }

// Close waits for background tree reclamation to finish before closing the
// index, so shutdown never leaves a goroutine unlinking files out from under a
// removed data directory. Index-space reclamation is signalled to stop first:
// it holds a whole minutes-long budget, and finishing it is never worth delaying
// shutdown for — the next deletion resumes it.
func (t *Traffic) Close() error {
	if t.closed != nil {
		t.closeOnce.Do(func() { close(t.closed) })
	}
	t.closeUpstreamBridge()
	t.closeUnusedPoolBridges(nil)
	if t.proxy != nil {
		_ = t.proxy.Close()
	}
	t.stopPassiveWorker()
	t.flowTaskByRemoteAddr.Range(func(k, _ any) bool {
		t.flowTaskByRemoteAddr.Delete(k)
		return true
	})
	t.flowTaskCount.Store(0)
	t.flowStartTimes.Range(func(k, _ any) bool {
		t.flowStartTimes.Delete(k)
		return true
	})
	t.reaping.Wait()
	return t.db.Close()
}

// stopping reports whether Close has been called. A nil channel (the zero value)
// is never ready, so this reads as "not closing" without a separate guard.
func (t *Traffic) stopping() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}
func (t *Traffic) DB() *sql.DB { return t.db }

// SetOnProxyBlock registers a callback notified when target HTTP responses through the
// recording proxy reveal rate limiting (429), WAF blocking (403/406), or proxy errors (502/503).
func (t *Traffic) SetOnProxyBlock(fn func(host string, status int, wafVendor string)) {
	if t == nil {
		return
	}
	t.onProxyBlockMu.Lock()
	t.onProxyBlock = fn
	t.onProxyBlockMu.Unlock()
}

// SetOnProxyBlockTask registers a per-flow task-aware proxy block callback so concurrent
// tasks share one proxy without cross-contaminating task blackboards.
func (t *Traffic) SetOnProxyBlockTask(fn func(taskID int64, host string, status int, wafVendor string)) {
	if t == nil {
		return
	}
	t.onProxyBlockMu.Lock()
	t.onProxyBlockTask = fn
	t.onProxyBlockMu.Unlock()
}

func classifyProxyResponseHealth(resp *mproxy.Response) (bad bool, triggerRotate bool, wafVendor string) {
	if resp == nil {
		return false, false, ""
	}
	st := resp.StatusCode
	if st == http.StatusTooManyRequests {
		return true, true, "rate_limited"
	}
	if st == http.StatusBadGateway || st == http.StatusServiceUnavailable {
		lowBody := strings.ToLower(string(resp.Body[:min(len(resp.Body), 1024)]))
		if strings.Contains(lowBody, "proxy") || strings.Contains(lowBody, "bad gateway") || strings.Contains(lowBody, "upstream") || strings.Contains(lowBody, "cloudflare") {
			return true, true, "proxy_gateway"
		}
		return false, false, ""
	}
	if st == http.StatusOK || st == http.StatusFound {
		hdr := resp.Header
		if hdr != nil {
			if strings.EqualFold(hdr.Get("CF-Mitigated"), "challenge") {
				return true, true, "cloudflare"
			}
			if hdr.Get("X-DataDome") != "" {
				return true, true, "datadome"
			}
			if hdr.Get("X-PX-Cookie") != "" || hdr.Get("X-PX-Blocked") != "" {
				return true, true, "perimeterx"
			}
		}
		ct := ""
		if hdr != nil {
			ct = strings.ToLower(hdr.Get("Content-Type"))
		}
		if ct == "" || strings.Contains(ct, "text/html") {
			lowBody := strings.ToLower(string(resp.Body[:min(len(resp.Body), 4096)]))
			for _, sig := range []struct{ pat, vendor string }{
				{"geo.captcha-delivery.com", "datadome"},
				{"datadome.co/captcha", "datadome"},
				{"/_px/", "perimeterx"},
				{"px-captcha", "perimeterx"},
				{"window._cf_chl_opt", "cloudflare"},
				{"cf-browser-verification", "cloudflare"},
				{"<title>just a moment...</title>", "cloudflare"},
			} {
				if strings.Contains(lowBody, sig.pat) {
					return true, true, sig.vendor
				}
			}
			if strings.Contains(lowBody, "kasada") && strings.Contains(lowBody, "ips.js") {
				return true, true, "kasada"
			}
		}
	}
	if st != http.StatusForbidden && st != http.StatusNotAcceptable {
		return false, false, ""
	}
	hdr := resp.Header
	if hdr != nil {
		srv := strings.ToLower(hdr.Get("Server"))
		switch {
		case hdr.Get("CF-Ray") != "" || strings.Contains(srv, "cloudflare"):
			return true, true, "cloudflare"
		case strings.Contains(srv, "akamaighost") || hdr.Get("X-Akamai-Transformed") != "":
			return true, true, "akamai"
		case hdr.Get("X-Sucuri-ID") != "" || strings.Contains(srv, "sucuri"):
			return true, true, "sucuri"
		case hdr.Get("X-Iinfo") != "" || strings.Contains(srv, "imperva") || strings.Contains(srv, "incapsula"):
			return true, true, "imperva"
		case strings.Contains(srv, "awselb") || hdr.Get("X-Amzn-Waf-Action") != "":
			return true, true, "awswaf"
		}
	}
	lowBody := strings.ToLower(string(resp.Body[:min(len(resp.Body), 2048)]))
	for _, sig := range []struct{ pat, vendor string }{
		{"attention required", "cloudflare"},
		{"cf-error-details", "cloudflare"},
		{"__cf_chl", "cloudflare"},
		{"request blocked", "generic_waf"},
		{"access denied", "generic_waf"},
		{"mod_security", "modsecurity"},
		{"awswaf", "awswaf"},
		{"incapsula incident", "imperva"},
	} {
		if strings.Contains(lowBody, sig.pat) {
			return true, true, sig.vendor
		}
	}
	if st == http.StatusNotAcceptable {
		return true, true, "http_406"
	}
	// Drive egress rotation on generic 403 WAF/IP blocks unless body clearly signals an app credential/token/CSRF/RBAC rejection.
	for _, authSig := range []string{
		"invalid_token", "token expired", "invalid credentials", "invalid_grant",
		"unauthorized", "insufficient_scope", "insufficient permissions",
		"invalid csrf", "csrf token", "xsrf", "session expired",
	} {
		if strings.Contains(lowBody, authSig) {
			return false, false, ""
		}
	}
	if hdr != nil && strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "application/json") {
		if strings.Contains(lowBody, `"permission denied"`) || strings.Contains(lowBody, `"access_denied"`) || strings.Contains(lowBody, `"forbidden"`) {
			return false, false, ""
		}
	}
	return true, true, "http_403"
}

// sink is the go-mitmproxy addon that records completed exchanges.
type sink struct {
	mproxy.BaseAddon
	t *Traffic
}

func (s *sink) ClientDisconnected(cc *mproxy.ClientConn) {
	if s == nil || s.t == nil || cc == nil || cc.Conn == nil {
		return
	}
	raddr := cc.Conn.RemoteAddr().String()
	if _, loaded := s.t.flowTaskByRemoteAddr.LoadAndDelete(raddr); loaded {
		s.t.flowTaskCount.Add(-1)
	}
}

func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f == nil {
		return
	}
	if s != nil && s.t != nil {
		s.t.flowStartTimes.Store(f, time.Now())
	}
	if f.Request != nil && f.Request.Header != nil {
		f.Request.Header.Del("Proxy-Authorization")
	}
}

func (s *sink) Response(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil {
		return
	}
	var elapsed time.Duration
	if startVal, ok := s.t.flowStartTimes.LoadAndDelete(f); ok {
		if st, ok := startVal.(time.Time); ok {
			elapsed = time.Since(st)
		}
	}
	bad, rotate, wafVendor := classifyProxyResponseHealth(f.Response)
	host := ""
	if f.Request.URL != nil {
		host = hostOnly(f.Request.URL.Host)
	}
	if pool := s.t.pool.Load(); pool != nil && host != "" {
		if raws, ok := s.t.lastPickCache().Get(host); ok {
			if bad {
				pool.ReportLatency(raws, elapsed, false)
				if rotate && (f.Response.StatusCode == http.StatusForbidden || f.Response.StatusCode == http.StatusTooManyRequests) {
					pool.SoftRotate(raws, host, 30*time.Second)
				}
			} else if f.Response.StatusCode > 0 && f.Response.StatusCode < 400 {
				pool.ReportLatency(raws, elapsed, true)
			}
		}
	}
	if rotate && host != "" {
		var flowTaskID int64
		if f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
			raddr := f.ConnContext.ClientConn.Conn.RemoteAddr().String()
			if rawTID, ok := s.t.flowTaskByRemoteAddr.Load(raddr); ok {
				flowTaskID, _ = rawTID.(int64)
			}
		}
		s.t.onProxyBlockMu.RLock()
		cb := s.t.onProxyBlock
		cbTask := s.t.onProxyBlockTask
		s.t.onProxyBlockMu.RUnlock()
		if cbTask != nil {
			go cbTask(flowTaskID, host, f.Response.StatusCode, wafVendor)
		} else if cb != nil {
			go cb(host, f.Response.StatusCode, wafVendor)
		}
	}
	s.t.record(f)
}

// RequestError fires when a request through an established MITM tunnel fails. If
// the failure looks proxy/protocol-caused (h2 quirks, HEAD-with-body, protocol
// errors) — not a plain target-unreachable error — we flag the host for
// transparent passthrough so future requests to it succeed instead of dying.
func (s *sink) RequestError(f *mproxy.Flow, err error) {
	if s != nil && s.t != nil && f != nil {
		s.t.flowStartTimes.Delete(f)
	}
	if pool := s.t.pool.Load(); pool != nil && f != nil && f.Request != nil && f.Request.URL != nil {
		host := hostOnly(f.Request.URL.Host)
		if raws, ok := s.t.lastPickCache().Get(host); ok {
			pool.ReportResult(raws, false)
		}
	}
	s.t.maybePassthrough(f, err)
}

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	const passthroughTTL = 10 * time.Minute
	exp := time.Now().Add(passthroughTTL)
	if prev, loaded := t.pass.Swap(host, exp); !loaded {
		log.Printf("[traffic] 与 %s 的 MITM 出错，临时透传 %s（到期后自动恢复 MITM 记录）：%v", host, passthroughTTL, err)
	} else if prevExp, ok := prev.(time.Time); ok && time.Now().After(prevExp) {
		log.Printf("[traffic] 与 %s 的 MITM 再次出错，续期透传 %s：%v", host, passthroughTTL, err)
	}
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// record persists one exchange entirely in SQLite: metadata, bodies and the
// full-text index. Nothing is written to a per-request directory — only bodies
// above maxInlineBody spill to the content-addressed blob store.
func (t *Traffic) record(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Response == nil || f.Request.URL == nil {
		return
	}
	var flowTaskID int64
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
		raddr := f.ConnContext.ClientConn.Conn.RemoteAddr().String()
		if rawTID, ok := t.flowTaskByRemoteAddr.Load(raddr); ok {
			flowTaskID, _ = rawTID.(int64)
		}
	}
	host := f.Request.URL.Hostname()
	method := f.Request.Method
	reqHead := fmt.Sprintf("%s %s %s\n%s", method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))
	respHead := fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header))
	ct := f.Response.Header.Get("Content-Type")
	_, _ = t.persistExchangeWithTask(
		flowTaskID,
		host, method, db.TemplatePath(f.Request.URL.EscapedPath()), f.Request.URL.String(),
		reqHead, f.Request.Body, f.Request.Header.Get("Content-Type"),
		f.Response.StatusCode, respHead, f.Response.Body, ct,
	)
}

// RecordSyntheticExchange persists an HTTP exchange captured via an external proxy
// (such as host Burp Suite Pro Repeater/Verification) into ARTEX's SQLite index and
// content-addressed blob store, returning an authentic traffic_id for evidence binding.
func (t *Traffic) RecordSyntheticExchange(method, rawURL, reqHead string, reqBody []byte, status int, respHead string, respBody []byte, contentType string) (string, error) {
	if t == nil || t.db == nil {
		return "", errors.New("traffic store is disabled")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("invalid url for traffic record: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		host = "unknown"
	}
	if strings.TrimSpace(method) == "" {
		method = "GET"
	}
	if strings.TrimSpace(contentType) == "" {
		contentType = "text/plain"
	}
	return t.persistExchange(
		host, strings.ToUpper(strings.TrimSpace(method)),
		db.TemplatePath(u.EscapedPath()), u.String(),
		reqHead, reqBody, "",
		status, respHead, respBody, contentType,
	)
}

func (t *Traffic) persistExchange(host, method, tmpl, rawURL, reqHead string, reqBody []byte, reqCT string, status int, respHead string, respBody []byte, respCT string) (string, error) {
	return t.persistExchangeWithTask(0, host, method, tmpl, rawURL, reqHead, reqBody, reqCT, status, respHead, respBody, respCT)
}

// persistExchangeWithTask writes one HTTP exchange into SQLite (exchanges, exchange_bodies,
// blob_refs, and ex_fts) under the traffic write lock, then releases wmu before
// firing async observers and the passive offensive analyzer.
func (t *Traffic) persistExchangeWithTask(taskID int64, host, method, tmpl, rawURL, reqHead string, reqBody []byte, reqCT string, status int, respHead string, respBody []byte, respCT string) (string, error) {
	n := t.seq.Add(1)
	now := time.Now()
	id := fmt.Sprintf("%010d-%09d-%08x", now.Unix(), n, t.bootNonce)

	// Bodies are spilled before acquiring wmu: blob writes are filesystem work
	// and pin their hashes until the SQLite transaction commits.
	reqB := t.spill(reqBody, reqCT)
	respB := t.spill(respBody, respCT)
	defer func() {
		if reqB.hash != "" {
			t.unpinBlobHash(reqB.hash)
		}
		if respB.hash != "" {
			t.unpinBlobHash(respB.hash)
		}
	}()

	t.wmu.Lock()
	tx, err := t.db.Begin()
	if err != nil {
		t.wmu.Unlock()
		log.Printf("[traffic] 记录 %s 失败（开启事务）：%v", rawURL, err)
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			t.wmu.Unlock()
		}
	}()

	// path stays empty for db-resident exchanges; a non-empty path marks a legacy
	// row whose bodies still live in the old on-disk tree (see Get).
	res, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		id, now.Unix(), host, method, tmpl, rawURL, status, respCT,
		len(reqBody), len(respBody))
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（写索引）：%v", rawURL, err)
		return "", err
	}
	rowid, err := res.LastInsertId()
	if err != nil {
		log.Printf("[traffic] 记录 %s 失败（取 rowid）：%v", rawURL, err)
		return "", err
	}

	if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`,
		id, reqHead, reqB.inline, nullIfEmpty(reqB.hash), respHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
		log.Printf("[traffic] 记录 %s 失败（写正文）：%v", rawURL, err)
		return "", err
	}

	for _, h := range []string{reqB.hash, respB.hash} {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, h, id); err != nil {
			log.Printf("[traffic] 记录 %s 失败（登记 blob 引用）：%v", rawURL, err)
			return "", err
		}
	}

	if t.fts {
		// The index is fed from memory, so a body that spilled to _blobs is still
		// fully searchable even though only its preview is stored inline.
		idx := strings.Join([]string{rawURL, reqHead, reqB.index, respHead, respB.index}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, idx); err != nil {
			log.Printf("[traffic] 记录 %s 失败（写全文索引）：%v", rawURL, err)
			return "", err
		}
	}

	if err := tx.Commit(); err != nil {
		log.Printf("[traffic] 记录 %s 失败（提交）：%v", rawURL, err)
		return "", err
	}
	committed = true
	t.wmu.Unlock()

	t.onRecordMu.RLock()
	onRec := t.onRecord
	t.onRecordMu.RUnlock()
	if onRec != nil {
		sum := RecordSummary{ID: id, Host: host, Method: method, URL: rawURL, Status: status, ContentType: respCT}
		go onRec(sum)
	}
	if t.hasPassive.Load() {
		t.enqueuePassive(PassiveInput{
			ExchangeID:  id,
			TaskID:      taskID,
			Host:        host,
			URL:         rawURL,
			Method:      method,
			Status:      status,
			ContentType: respCT,
			ReqHead:     reqHead,
			ReqBody:     reqBody,
			RespHead:    respHead,
			RespBody:    respBody,
		})
	}
	return id, nil
}

// storedBody is one body after the inline/spill decision: inline is what goes in
// the SQLite column (the whole body, or a preview when spilled), hash names the
// blob when it spilled, and index is the text handed to FTS (empty for binary).
type storedBody struct {
	inline []byte
	hash   string
	index  string
}

// spill decides where one body lives. Small bodies stay inline. Large ones are
// written to the content-addressed store and keep a readable preview inline so a
// reader can identify them without fetching the blob. Either way, text bodies
// are handed to the full-text index in full (up to maxIndexBody) — indexing is
// independent of where the bytes end up.
func (t *Traffic) spill(body []byte, contentType string) storedBody {
	if len(body) == 0 {
		return storedBody{}
	}
	const maxStoredBlobBytes = 16 << 20
	if len(body) > maxStoredBlobBytes {
		body = body[:maxStoredBlobBytes]
	}
	text := !isBinaryBody(contentType, body)
	indexText := func() string {
		if !text {
			return ""
		}
		return string(clipBytes(body, maxIndexBody))
	}
	if len(body) <= maxInlineBody {
		return storedBody{inline: body, index: indexText()}
	}

	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	t.pinBlobHash(h)
	// One bucket level (256 buckets) is enough to keep any single directory small;
	// the store only ever holds bodies above maxInlineBody, deduplicated by hash.
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		t.unpinBlobHash(h)
		log.Printf("[traffic] 创建 blob 目录失败：%v", err)
		return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := writeFileAtomic(blobPath, body, 0o600); err != nil {
			t.unpinBlobHash(h)
			log.Printf("[traffic] 写 blob %s 失败：%v", h, err)
			return storedBody{inline: clipBytes(body, blobPreview), index: indexText()}
		}
	}
	sb := storedBody{hash: h, index: indexText()}
	if text {
		sb.inline = []byte(truncateUTF8(body, blobPreview))
	} else {
		sb.inline = []byte(binaryTag(contentType, body))
	}
	return sb
}

// binaryTypes are content-type prefixes whose bodies are never worth indexing or
// previewing as text. Anything not listed is treated as text (with a NUL-byte
// check as backstop), so unusual-but-searchable types like application/sql or a
// bare text/* are not silently dropped from the index.
var binaryTypes = []string{
	"image/", "audio/", "video/", "font/",
	"application/octet-stream", "application/zip", "application/gzip",
	"application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/x-rar", "application/pdf", "application/x-msdownload",
	"application/vnd.android.package-archive", "application/java-archive",
	"application/wasm", "application/x-shockwave-flash",
}

func isBinaryBody(contentType string, body []byte) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, p := range binaryTypes {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	// Backstop for mislabeled or absent content types: real text does not carry
	// NUL bytes, so a NUL in the head of the body means binary regardless.
	return bytes.IndexByte(clipBytes(body, 512), 0) >= 0
}

// binaryTag describes a spilled binary body in one line, including the leading
// magic bytes so a reader can recognize the format without downloading it.
func binaryTag(contentType string, body []byte) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	magic := hex.EncodeToString(clipBytes(body, 4))
	return fmt.Sprintf("[binary %s, %d bytes, magic=%s]", ct, len(body), magic)
}

func clipBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

// truncateUTF8 cuts b to at most n bytes without splitting a multi-byte rune,
// so a preview never ends in half a CJK character.
func truncateUTF8(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	b = b[:n]
	// A rune is at most 4 bytes, so backing off 3 bytes always finds the boundary
	// (unless the input was already invalid UTF-8, in which case we keep the cut).
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return string(b)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// requestHeaderLines restores the HTTP Host header, which net/http stores on
// Request.Host rather than in Header. Keeping it in request.http makes the raw
// capture complete and directly replayable.
func requestHeaderLines(req *mproxy.Request) string {
	headers := req.Header.Clone()
	headers.Del("Host")
	host := req.URL.Host
	if raw := req.Raw(); raw != nil && strings.TrimSpace(raw.Host) != "" {
		host = raw.Host
	}
	var b strings.Builder
	if host = strings.TrimSpace(host); host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString(headerLines(headers))
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

var blobHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a stored blob. Current writes use one bucket level; blobs
// written before that change used two, so both layouts are probed rather than
// migrated.
func (t *Traffic) blobPath(hash string) (string, error) { return blobPathIn(t.dir, hash) }

func blobPathIn(dir, hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !blobHashRe.MatchString(hash) {
		return "", fmt.Errorf("非法的 blob hash")
	}
	for _, p := range []string{
		filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin"),
		filepath.Join(dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("blob %s 不存在", hash)
}

// Blob opens a spilled body for streaming; the caller must close the file.
// Streaming matters here: the driver exposes no incremental BLOB API, so keeping
// large bodies on disk is what lets them be served without loading them whole.
func (t *Traffic) Blob(hash string) (*os.File, int64, error) {
	p, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// BlobRange reads at most length bytes of a blob from offset, and reports the
// blob's total size. Used by the agent tool to page through a large body without
// pulling all of it into the model's context.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	f, size, err := t.Blob(hash)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if offset < 0 {
		offset = 0
	}
	if offset >= size {
		return nil, size, nil
	}
	if length <= 0 || offset+length > size {
		length = size - offset
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

// ExchangeMeta is one row of the index (returned by Search).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
}

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT ` + exchangeMetaCols + ` FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ftsFilter builds the SQL condition restricting rows to those whose indexed
// text matches term. ok is false when full-text search cannot serve the term —
// no FTS index on this build, or fewer than three characters, which the trigram
// tokenizer cannot match — leaving callers to fall back to metadata matching.
func (t *Traffic) ftsFilter(term string) (cond string, arg any, ok bool) {
	term = strings.TrimSpace(term)
	if !t.fts || utf8.RuneCountInString(term) < minTrigram {
		return "", nil, false
	}
	return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`, ftsQuote(term), true
}

// ftsQuote wraps a term as an FTS5 string literal so that punctuation and query
// operators inside it (quotes, AND/OR/NEAR, *, ^) are matched literally instead
// of being parsed as query syntax.
func ftsQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// PageQuery bundles the optional filters and sort order for Page. Every filter
// is combined with AND; an empty string skips that filter, and RespMin/RespMax
// of -1 skip the response-size bounds. An empty Sort/Order defaults to
// newest-first by timestamp.
type PageQuery struct {
	Host    string // host substring
	Method  string // exact method (case-insensitive)
	Query   string // broad search box: metadata columns OR captured text
	Body    string // content box: captured request/response text only (full-text)
	Path    string // url_template substring — the vulnerability's path
	Status  string // exact code ("404") or class bucket ("4xx")
	RespMin int64  // minimum resp_len, or -1 when unset
	RespMax int64  // maximum resp_len, or -1 when unset
	Sort    string // ts | status | resp_len (default ts)
	Order   string // asc | desc (default desc)
}

// sortColumns whitelists the columns Page may order by, so the caller-supplied
// Sort can never reach the SQL as anything but one of these fixed names.
var sortColumns = map[string]string{"ts": "ts", "status": "status", "resp_len": "resp_len"}

// statusFilter turns a status token into a SQL condition: an exact code ("404")
// matches that status, an "Nxx" class ("4xx") matches the whole hundreds band.
// ok is false for an empty or unrecognized token.
func statusFilter(s string) (cond string, args []any, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil, false
	}
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1] == 'x' && s[2] == 'x' {
		base := int(s[0]-'0') * 100
		return "status>=? AND status<?", []any{base, base + 100}, true
	}
	if n, err := strconv.Atoi(s); err == nil {
		return "status=?", []any{n}, true
	}
	return "", nil, false
}

// Page returns one page of exchange metadata for the traffic list, filtered by
// the criteria in f (all optional, combined with AND) and ordered by the
// requested column. Query is the broad search box (metadata columns OR, when the
// term is long enough for the trigram index, captured request/response text);
// Body narrows to exchanges whose captured text matches, via that same index.
// Also returns the total number of rows matching the filter (for the UI's
// pagination). Bodies are never included in the rows.
func (t *Traffic) Page(f PageQuery, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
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
	if cond, sargs, ok := statusFilter(f.Status); ok {
		add(cond, sargs...)
	}
	if f.RespMin >= 0 {
		add("resp_len>=?", f.RespMin)
	}
	if f.RespMax >= 0 {
		add("resp_len<=?", f.RespMax)
	}
	if s := strings.TrimSpace(f.Query); s != "" {
		like := "%" + escapeLike(s) + "%"
		const meta = `host LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR url_template LIKE ? ESCAPE '\' OR method LIKE ? ESCAPE '\' OR content_type LIKE ? ESCAPE '\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\'`
		// Metadata match OR full-text match: one search box, widest recall. Terms
		// too short for trigram silently fall back to metadata only.
		if cond, arg, ok := t.ftsFilter(s); ok {
			add("(("+meta+") OR "+cond+")", like, like, like, like, like, like, arg)
		} else {
			add("("+meta+")", like, like, like, like, like, like)
		}
	}
	// Body is the dedicated content box: it only searches captured request/response
	// text, so it goes straight to the full-text index with no metadata fallback. A
	// term too short for the trigram tokenizer cannot be served and is skipped
	// rather than guessed at — the UI hints at the three-character minimum.
	if b := strings.TrimSpace(f.Body); b != "" {
		if cond, arg, ok := t.ftsFilter(b); ok {
			add(cond, arg)
		}
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	col := sortColumns[strings.ToLower(strings.TrimSpace(f.Sort))]
	if col == "" {
		col = "ts"
	}
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		dir = "ASC"
	}
	// id embeds capture timestamp + sequence, so a trailing id DESC makes the order
	// total and pagination stable even when the sort column has many ties.
	sel := `SELECT ` + exchangeMetaCols + ` FROM exchanges` +
		where + ` ORDER BY ` + col + ` ` + dir + `, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// Get returns the full request/response text of one exchange. Bodies come from
// the database; rows recorded before bodies moved into SQLite carry a non-empty
// path and are read from the legacy on-disk tree instead, so history stays
// readable without being migrated.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	var reqLen, respLen int
	err = t.db.QueryRow(`SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob, &reqLen, &respLen)
	if err == nil {
		return assembleRaw(reqHead, reqBody, reqBlob, reqLen), assembleRaw(respHead, respBody, respBlob, respLen), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rel string
	if err = t.db.QueryRow(`SELECT COALESCE(path,'') FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	relClean := filepath.Clean(filepath.FromSlash(strings.TrimSpace(rel)))
	if relClean == "" || relClean == "." || !filepath.IsLocal(relClean) {
		return "", "", fmt.Errorf("exchange %s 无正文记录", id)
	}
	absDir := filepath.Join(t.dir, relClean)
	if !pathWithin(t.dir, absDir) {
		return "", "", errors.New("旧流量路径越界")
	}
	rb, _ := os.ReadFile(filepath.Join(absDir, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(absDir, "response.http"))
	return string(rb), string(pb), nil
}

// assembleRaw rebuilds one side's raw HTTP text: head, blank line, body. A body
// that spilled to the blob store shows its inline preview followed by the blob
// pointer, so the reader can see what it is and fetch the rest by hash.
func assembleRaw(head string, body []byte, blob sql.NullString, total int) string {
	var b strings.Builder
	b.WriteString(head)
	b.WriteByte('\n')
	b.Write(body)
	if blob.Valid && blob.String != "" {
		fmt.Fprintf(&b, "\n…[truncated] @blob sha256:%s (len=%d)", blob.String, total)
	}
	return b.String()
}

// HostCount is one distinct recorded host plus its exchange count.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Hosts returns distinct recorded hosts with exchange counts, most recent
// activity first — powers the page's target picker.
func (t *Traffic) Hosts() ([]HostCount, error) {
	rows, err := t.db.Query(`SELECT COALESCE(host,''), COUNT(*) AS n, COALESCE(MAX(ts),0) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostCount
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	return n, err
}

// DeleteHost removes every recorded exchange whose host contains the given
// substring — mirroring the UI's host filter, so what you filtered is what gets
// deleted. Everything lives in SQLite, so the deletion is one transaction across
// the index, bodies, full-text index and blob references. Content-addressed
// blobs are shared across hosts and so are garbage-collected afterwards rather
// than deleted by host. Returns rows deleted.
func (t *Traffic) DeleteHost(host string) (int64, error) {
	like := "%" + escapeLike(host) + "%"
	t.wmu.Lock()
	// Resolved before the rows go away: with a substring match, the index is the
	// only record of which host directories the filter actually hit.
	legacy, err := t.hostTrees(`host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		t.wmu.Unlock()
		return 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		t.wmu.Unlock()
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			t.wmu.Unlock()
		}
	}()
	n, err := t.deleteWhere(tx, `host LIKE ? ESCAPE '\'`, like)
	if err != nil {
		return 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, and before gcBlobs so reference collection sees the correct live
	// set — a staged tree is invisible to it.
	stageDir, moves, err := t.stageTrees(legacy)
	if err != nil {
		return 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreTrees(stageDir, moves))
	}
	committed = true
	t.wmu.Unlock()
	t.reapStage(stageDir)
	if n > 0 {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// DeleteAll removes every recorded exchange — the page's clear-everything
// action. It differs from the host-scoped deletions in two ways. It sweeps host
// directories without consulting the index, because "clear everything" should
// leave nothing behind and a directory whose rows are already gone would
// otherwise survive. And it ends with a full compaction: VACUUM costs what it
// keeps, so an emptied index is the one moment it is free, and it is also the
// only way to switch on auto_vacuum for a database created without it.
//
// Evidence already bound to a finding is untouched. Those bodies were copied
// into the evidence store when they were bound, precisely so that disposable
// traffic could be cleared without taking proof with it.
//
// Returns the number of exchanges deleted and how many bytes of index the
// compaction handed back.
func (t *Traffic) DeleteAll() (deleted int64, reclaimed int64, err error) {
	t.wmu.Lock()
	before := t.indexBytes()
	trees, err := t.allHostTrees()
	if err != nil {
		t.wmu.Unlock()
		return 0, 0, err
	}
	tx, err := t.db.Begin()
	if err != nil {
		t.wmu.Unlock()
		return 0, 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			t.wmu.Unlock()
		}
	}()
	if deleted, err = t.deleteWhere(tx, `1=1`); err != nil {
		return 0, 0, err
	}
	// Staged before the commit so a filesystem failure can still abort the whole
	// deletion, exactly as in DeleteHost.
	stageDir, moves, err := t.stageTrees(trees)
	if err != nil {
		return 0, 0, errors.Join(err, restoreTrees(stageDir, moves))
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreTrees(stageDir, moves))
	}
	committed = true
	t.reapStage(stageDir)
	compactErr := t.compactIndex()
	t.wmu.Unlock()
	if err := t.gcBlobs(); err != nil {
		return deleted, 0, err
	}
	if compactErr != nil {
		// The deletion is already durable; compaction is disk space, not
		// correctness, so it must not turn a completed purge into a failed one.
		log.Printf("[traffic] 压实索引失败：%v", compactErr)
		return deleted, 0, nil
	}
	return deleted, before - t.indexBytes(), nil
}

// allHostTrees lists every host directory left by the pre-SQLite layout. Unlike
// hostTrees it does not go through the index, so it also finds directories whose
// rows are already gone. Underscore-prefixed entries are the store's own
// (_index, _blobs, _ca, _delete_staging) and are never hosts.
func (t *Traffic) allHostTrees() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), "_") {
			dirs = append(dirs, filepath.Join(t.dir, e.Name()))
		}
	}
	return dirs, nil
}

// compactIndex rewrites the index into a fresh file, which is what actually
// returns its pages to the filesystem. VACUUM's runtime and temporary space
// scale with the content it keeps, so this is only reached right after DeleteAll
// has emptied the index — never as a routine step. It doubles as the conversion
// path for a database created before auto_vacuum=incremental: that pragma only
// takes effect through the VACUUM that follows it, and both must run on the same
// connection. Callers must hold wmu.
func (t *Traffic) compactIndex() error {
	ctx := context.Background()
	conn, err := t.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if t.fts {
		// A full merge, not the bounded one reclaim uses: with the index emptied
		// there is nothing left to merge, so this only discards the tombstones.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts) VALUES('optimize')`); err != nil {
			return fmt.Errorf("合并全文索引: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA auto_vacuum=incremental`); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("压实索引: %w", err)
	}
	var mode int
	if err := conn.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	// A legacy database has just been converted, so later deletions can reclaim
	// space on their own instead of waiting for another purge.
	t.incrementalVacuum = mode == autoVacuumIncremental
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("截断 WAL: %w", err)
	}
	return nil
}

// deleteWhere removes every trace of the exchanges matching the condition:
// full-text index rows, bodies, blob references, and finally the index rows.
// Order matters — each sub-select reads exchanges, so that table is emptied last.
func (t *Traffic) deleteWhere(tx *sql.Tx, where string, args ...any) (int64, error) {
	if t.fts {
		// ex_fts is contentless and addressed by rowid, hence the rowid sub-select.
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return 0, fmt.Errorf("删除全文索引: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除正文: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除 blob 引用: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM evidence_pins WHERE exchange_id IN (SELECT id FROM exchanges WHERE `+where+`)`, args...); err != nil {
		return 0, fmt.Errorf("删除证据固定: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM exchanges WHERE `+where, args...)
	if err != nil {
		return 0, fmt.Errorf("删除索引行: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// hostTrees returns the on-disk directory of every host matching the condition.
// Exchanges recorded since bodies moved into SQLite have no directory at all, so
// most of these paths simply will not exist — staging skips those. The lookup is
// deliberately not restricted to rows with a path: a host whose index rows are
// already gone can still have an orphaned directory, and deleting the host should
// take that with it.
func (t *Traffic) hostTrees(where string, args ...any) ([]string, error) {
	rows, err := t.db.Query(`SELECT DISTINCT COALESCE(host,'') FROM exchanges WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dirs []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		dirs = append(dirs, filepath.Join(t.dir, sanitize(h)))
	}
	return dirs, rows.Err()
}

type stagedTrafficPath struct {
	source string
	staged string
}

type hostDeleteStageJournal struct {
	Version   int                   `json:"version"`
	ArchiveID int64                 `json:"archive_id,omitempty"`
	TaskID    int64                 `json:"task_id,omitempty"`
	Hosts     []string              `json:"hosts,omitempty"`
	Moves     []hostDeleteStageMove `json:"moves"`
}

type hostDeleteStageMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const hostDeleteStageJournalName = "journal.json"

// stageTrees moves host directories aside onto the same filesystem. The rename is
// atomic and instant, which buys two things the unlink cannot: the deletion stays
// reversible until the transaction commits, and the tree stops being visible to
// blob reference collection right away (legacyBlobRefs skips underscore-prefixed
// directories, so anything under _delete_staging is already out of the live set).
// An empty stageDir is returned when there was nothing to stage.
func (t *Traffic) stageTrees(dirs []string) (stageDir string, moves []stagedTrafficPath, err error) {
	return t.stageTreesForArchive(dirs, nil, 0, 0)
}

func (t *Traffic) stageTreesForArchive(dirs, hosts []string, archiveID, taskID int64) (stageDir string, moves []stagedTrafficPath, err error) {
	seen := make(map[string]struct{}, len(dirs))
	planned := make([]stagedTrafficPath, 0, len(dirs))
	for _, source := range dirs {
		if _, dup := seen[source]; dup {
			continue
		}
		seen[source] = struct{}{}
		if _, err := os.Lstat(source); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return stageDir, moves, fmt.Errorf("检查历史流量目录 %s: %w", source, err)
		}
		planned = append(planned, stagedTrafficPath{source: source})
	}
	// 归档路径即使一个历史 host 目录都没有(新装机的流量只落在 SQLite + _blobs)
	// 也必须留下 journal：崩溃点若落在 PostgreSQL 提交与 SQLite 提交之间，重启后
	// SQLite 事务被回滚，只有这份 journal 能让恢复流程补做 host 行的删除。少了它，
	// 已转冷任务的独占流量会永久留在热库里。
	uniqueHosts := uniqueArchiveHosts(hosts)
	if len(planned) == 0 && len(uniqueHosts) == 0 {
		return "", nil, nil
	}
	parent := filepath.Join(t.dir, "_delete_staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, fmt.Errorf("创建流量暂存目录: %w", err)
	}
	if stageDir, err = os.MkdirTemp(parent, "hosts-"); err != nil {
		return "", nil, fmt.Errorf("创建流量暂存目录: %w", err)
	}
	journal := hostDeleteStageJournal{Version: 1, ArchiveID: archiveID, TaskID: taskID, Hosts: uniqueHosts}
	for i := range planned {
		planned[i].staged = filepath.Join(stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(planned[i].source)))
		journal.Moves = append(journal.Moves, hostDeleteStageMove{Source: planned[i].source, Staged: planned[i].staged})
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", nil, err
	}
	for _, move := range planned {
		source, staged := move.source, move.staged
		if err := os.Rename(source, staged); err != nil {
			return stageDir, moves, fmt.Errorf("移出历史流量目录 %s: %w", source, err)
		}
		moves = append(moves, stagedTrafficPath{source: source, staged: staged})
	}
	return stageDir, moves, nil
}

func writeHostDeleteStageJournal(path string, journal hostDeleteStageJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// restoreTrees puts staged directories back where they came from, newest move
// first, and drops the staging directory once everything is home.
func restoreTrees(stageDir string, moves []stagedTrafficPath) error {
	var errs []error
	for i := len(moves) - 1; i >= 0; i-- {
		move := moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && stageDir != "" {
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove traffic stage: %w", err))
		}
	}
	return errors.Join(errs...)
}

// reapStage unlinks a committed staging directory in the background. This is the
// step that used to stall the recorder: a legacy tree mirrors the URL path per
// request and can hold hundreds of thousands of small files, and the whole unlink
// ran while the write lock was held. The rows are already gone by now, so losing
// this to a shutdown leaves garbage under _delete_staging, never inconsistent
// state.
func (t *Traffic) reapStage(stageDir string) {
	if stageDir == "" {
		return
	}
	t.reaping.Go(func() {
		if err := os.RemoveAll(stageDir); err != nil {
			log.Printf("[traffic] 清理历史流量目录 %s 失败：%v", stageDir, err)
		}
	})
}

// DeleteHostsExact removes recorded exchanges for a set of EXACT hosts (the
// batch path for the page's multi-select delete): index rows + each host's file
// tree, then one blob-GC pass. Exact match — unlike DeleteHost's substring —
// so picking "api.example.com" never sweeps "api.example.com.cn". Returns rows
// deleted. Duplicate hosts are harmless (idempotent deletes, single tree pass).
func (t *Traffic) DeleteHostsExact(hosts []string) (int64, error) {
	stage, err := t.StageDeleteHostsExact(hosts)
	if err != nil {
		return 0, err
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// HostDeleteStage keeps the SQLite delete transaction open so a task deletion
// can be coordinated with PostgreSQL: the traffic side is staged here and only
// committed once the caller's own transaction has succeeded. The Traffic write
// lock is held until Commit or Rollback, so no recorder can add rows or a blob
// reference for a host that is mid-deletion. Rolling back is just a transaction
// rollback now that nothing is moved on disk.
type HostDeleteStage struct {
	traffic  *Traffic
	tx       *sql.Tx
	stageDir string
	moves    []stagedTrafficPath
	deleted  int64
	done     bool
}

// Deleted reports the number of exchange rows selected by this stage.
func (s *HostDeleteStage) Deleted() int64 {
	if s == nil {
		return 0
	}
	return s.deleted
}

// StageDeleteHostsExact prepares a reversible exact-host deletion. Callers must
// finish every successful stage with Commit or Rollback.
func (t *Traffic) StageDeleteHostsExact(hosts []string) (*HostDeleteStage, error) {
	return t.stageDeleteHostsExact(hosts, 0, 0)
}

// StageDeleteHostsExactForArchive ties the reversible traffic deletion to a
// persistent task archive. Startup recovery uses archiveCommitted to decide
// whether an interrupted stage must be completed or rolled back.
func (t *Traffic) StageDeleteHostsExactForArchive(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	if archiveID <= 0 || taskID <= 0 {
		return nil, errors.New("archive and task ids must be positive")
	}
	return t.stageDeleteHostsExact(hosts, archiveID, taskID)
}

func (t *Traffic) stageDeleteHostsExact(hosts []string, archiveID, taskID int64) (*HostDeleteStage, error) {
	t.wmu.Lock()
	stage := &HostDeleteStage{traffic: t}
	fail := func(cause error) (*HostDeleteStage, error) {
		if rollbackErr := stage.rollbackLocked(); rollbackErr != nil {
			return nil, errors.Join(cause, fmt.Errorf("回滚流量删除: %w", rollbackErr))
		}
		return nil, cause
	}
	abort := func(cause error) (*HostDeleteStage, error) {
		t.wmu.Unlock()
		stage.done = true
		return nil, cause
	}

	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}

	// Exact hosts are known up front, so their directories are derived directly
	// rather than looked up: a host whose index rows are already gone can still
	// own an orphaned directory that this deletion should take with it.
	legacy := make([]string, 0, len(unique))
	for _, h := range unique {
		legacy = append(legacy, filepath.Join(t.dir, sanitize(h)))
	}

	tx, err := t.db.Begin()
	if err != nil {
		return abort(err)
	}
	stage.tx = tx
	for _, h := range unique {
		n, err := t.deleteWhere(tx, `host=?`, h)
		if err != nil {
			return fail(err)
		}
		stage.deleted += n
	}

	stage.stageDir, stage.moves, err = t.stageTreesForArchive(legacy, unique, archiveID, taskID)
	if err != nil {
		return fail(err)
	}
	return stage, nil
}

// RecoverHostDeleteStages resolves filesystem moves left by a process exit.
// SQLite rolls open transactions back on restart, while the supplied callback
// identifies task archives whose PostgreSQL compaction already committed.
func (t *Traffic) RecoverHostDeleteStages(archiveCommitted func(int64, int64) (bool, error)) error {
	if t == nil {
		return nil
	}
	t.wmu.Lock()
	parent := filepath.Join(t.dir, "_delete_staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		t.wmu.Unlock()
		return nil
	}
	if err != nil {
		t.wmu.Unlock()
		return err
	}
	var errs []error
	needsGC := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(stageDir, hostDeleteStageJournalName))
		if os.IsNotExist(err) {
			// Older versions did not persist enough information for lossless
			// recovery. Keep the directory for manual inspection.
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal hostDeleteStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("读取流量暂存日志 %s: %w", stageDir, err))
			continue
		}
		if journal.Version != 1 {
			errs = append(errs, fmt.Errorf("流量暂存日志 %s 的版本 %d 不受支持", stageDir, journal.Version))
			continue
		}
		moves := make([]stagedTrafficPath, 0, len(journal.Moves))
		for _, move := range journal.Moves {
			if !pathWithin(t.dir, move.Source) || !pathWithin(stageDir, move.Staged) {
				errs = append(errs, fmt.Errorf("流量暂存日志包含越界路径: %s", stageDir))
				moves = nil
				break
			}
			if _, err := os.Lstat(move.Staged); err == nil {
				moves = append(moves, stagedTrafficPath{source: move.Source, staged: move.Staged})
			} else if !os.IsNotExist(err) {
				errs = append(errs, err)
				moves = nil
				break
			}
		}
		if moves == nil {
			continue
		}
		committed := false
		if journal.ArchiveID > 0 {
			if archiveCommitted == nil {
				errs = append(errs, fmt.Errorf("流量归档 %d 无状态解析器", journal.ArchiveID))
				continue
			}
			committed, err = archiveCommitted(journal.ArchiveID, journal.TaskID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		} else if len(journal.Hosts) > 0 {
			committed, err = t.hostsHaveNoExchanges(journal.Hosts)
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !committed {
			if err := restoreTrees(stageDir, moves); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := t.deleteArchivedHosts(journal.Hosts); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(stageDir); err != nil {
			errs = append(errs, err)
			continue
		}
		needsGC = true
	}
	t.wmu.Unlock()
	if needsGC {
		t.reclaim()
		if err := t.gcBlobs(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (t *Traffic) hostsHaveNoExchanges(hosts []string) (bool, error) {
	for _, host := range hosts {
		var count int
		if err := t.db.QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func (t *Traffic) deleteArchivedHosts(hosts []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, host := range hosts {
		if _, err := t.deleteWhere(tx, `host=?`, host); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pathWithin(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, candidateAbs)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Rollback discards the staged deletion, leaving the traffic store untouched.
func (s *HostDeleteStage) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	return s.rollbackLocked()
}

func (s *HostDeleteStage) rollbackLocked() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	if s.tx != nil {
		if err := s.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			errs = append(errs, fmt.Errorf("回滚流量索引: %w", err))
		}
	}
	if err := restoreTrees(s.stageDir, s.moves); err != nil {
		errs = append(errs, err)
	}
	s.done = true
	s.traffic.wmu.Unlock()
	return errors.Join(errs...)
}

// Commit makes the staged deletion permanent. SQLite is committed only after
// the caller has committed its PostgreSQL task deletion.
func (s *HostDeleteStage) Commit() error {
	if s == nil || s.done {
		return nil
	}
	if err := s.tx.Commit(); err != nil {
		// A failed SQLite commit normally rolls the transaction back. Restore the
		// trees so the traffic store remains internally consistent and recoverable.
		restoreErr := restoreTrees(s.stageDir, s.moves)
		s.done = true
		s.traffic.wmu.Unlock()
		return errors.Join(fmt.Errorf("提交流量索引删除: %w", err), restoreErr)
	}
	// Unlinking the staged trees is what used to hold the write lock for hours;
	// it now runs in the background, while collection below only needs them to be
	// out of the live tree — which the staging rename already guaranteed.
	s.traffic.reapStage(s.stageDir)
	s.traffic.reclaim()
	s.done = true
	s.traffic.wmu.Unlock()
	if err := s.traffic.gcBlobs(); err != nil {
		return fmt.Errorf("回收流量 blob: %w", err)
	}
	return nil
}

// indexBytes is the index's real footprint on disk: the database plus its
// write-ahead log and shared-memory file, since those are what an operator sees
// the data directory holding.
func (t *Traffic) indexBytes() int64 {
	base := filepath.Join(t.dir, "_index", "index.sqlite")
	var total int64
	for _, p := range []string{base, base + "-wal", base + "-shm"} {
		if st, err := os.Stat(p); err == nil {
			total += st.Size()
		}
	}
	return total
}

// reclaim hands space freed by a deletion back to the filesystem. Deleting rows
// only makes them invisible: SQLite chains their pages onto a freelist, and
// deleting from the contentless_delete full-text index writes tombstones rather
// than removing the postings they hide. Neither shrinks a single byte on disk,
// and since bodies below maxInlineBody live in that same file, an install that
// captures heavily ends up holding far more than the traffic it still has.
//
// The work is done in the background, in bounded steps that drop the write lock
// between them, because it is proportional to what was deleted — freeing several
// gigabytes under one lock would stall record(), which go-mitmproxy calls before
// it replies to the client, and so would stall the requests being recorded.
// Safe to call with wmu held: the background pass simply waits for it.
//
// Best-effort throughout. Failing to reclaim costs disk space, never
// correctness, so errors are logged and the next deletion resumes the work.
// CancelReclaim asks an in-flight background reclamation to stop after its current bounded chunk.
func (t *Traffic) CancelReclaim() {
	if t != nil {
		t.reclaimGen.Add(1)
	}
}

func (t *Traffic) reclaim() {
	if !t.reclaiming.CompareAndSwap(false, true) {
		return // one pass at a time; a second would only contend for the lock
	}
	gen := t.reclaimGen.Load()
	t.reaping.Go(func() {
		defer t.reclaiming.Store(false)
		// One pinned connection for the whole pass: a long reclamation issues
		// hundreds of statements, and letting the pool hand each one a different
		// connection would both churn connections and split the freelist readings
		// that decide when to stop away from the vacuum they measure.
		ctx := context.Background()
		conn, err := t.db.Conn(ctx)
		if err != nil {
			log.Printf("[traffic] 回收索引空间失败（获取连接）：%v", err)
			return
		}
		defer conn.Close()
		deadline := time.Now().Add(reclaimBudget)
		merges := reclaimMergeSteps
		for step := 0; ; step++ {
			t.wmu.Lock()
			progressed, err := t.reclaimChunk(ctx, conn, &merges)
			t.wmu.Unlock()
			if err != nil {
				log.Printf("[traffic] 回收索引空间失败：%v", err)
				return
			}
			if !progressed {
				break
			}
			if t.stopping() || t.reclaimGen.Load() != gen {
				return // shutdown or new reclaim generation must not wait out the remaining budget
			}
			if step+1 >= reclaimMaxSteps {
				log.Printf("[traffic] 索引空间回收未做完（已用满 %d 步上限），下次删除时继续", reclaimMaxSteps)
				return
			}
			if time.Now().After(deadline) {
				log.Printf("[traffic] 索引空间回收未做完（已用满 %s 预算），下次删除时继续", reclaimBudget)
				return
			}
		}
		// Truncating the log is what makes the reclamation visible on disk: in WAL
		// mode the freed pages are recorded there first, and a PASSIVE checkpoint
		// would leave the log itself sitting at its high-water mark.
		t.wmu.Lock()
		defer t.wmu.Unlock()
		if _, err := conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			log.Printf("[traffic] 截断 WAL 失败：%v", err)
		}
	})
}

// reclaimChunk does one bounded step and reports whether it made progress, which
// is what the caller loops on. merges carries the remaining full-text merge
// budget and is spent down here. Callers must hold wmu.
func (t *Traffic) reclaimChunk(ctx context.Context, conn *sql.Conn, merges *int) (bool, error) {
	progressed := false
	if t.fts && *merges > 0 {
		// A negative rank is fts5's page budget for one incremental merge.
		if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, -reclaimMergePages); err != nil {
			return false, fmt.Errorf("合并全文索引: %w", err)
		}
		*merges--
		progressed = true
	}
	if !t.incrementalVacuum {
		// incremental_vacuum is a silent no-op on a database created with
		// auto_vacuum=0; only a full compaction can convert one. Merging the
		// full-text index above still pays off, so stop here rather than earlier.
		return progressed, nil
	}
	var before, after int
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return false, err
	}
	if before == 0 {
		return progressed, nil
	}
	// The budget is a constant and PRAGMA arguments cannot be bound as parameters.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, reclaimChunkPages)); err != nil {
		return false, fmt.Errorf("回收索引空闲页: %w", err)
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return false, err
	}
	// Progress, not an empty freelist, is the right stopping condition:
	// incremental_vacuum can only release pages it manages to move to the end of
	// the file, so a residual freelist it cannot shrink is a normal outcome.
	return progressed || after < before, nil
}

// gcBlobs removes blobs that no remaining exchange references. Live references
// come from blob_refs, so collection is one query plus a sweep of the blob
// directory — no exchange body is ever read. Emptied bucket directories are
// removed as well; the previous file-scanning collector deleted only files and
// left the buckets behind permanently. Best-effort: walk errors only skip the
// affected entries. Callers must hold wmu so this never races a concurrent
// record() writing a fresh blob + reference.
// gcBlobs removes blobs that no remaining exchange references. It snapshots live
// references under wmu, walks _blobs outside wmu so directory scans never stall
// concurrent recordings, and confirms unreferenced candidates under wmu before
// unlinking. Callers MUST NOT hold t.wmu when calling gcBlobs.
func (t *Traffic) gcBlobs() error {
	refs := make(map[string]struct{})
	var legacyCount int

	t.wmu.Lock()
	rows, err := t.db.Query(`SELECT DISTINCT hash FROM blob_refs`)
	if err != nil {
		t.wmu.Unlock()
		return err
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			t.wmu.Unlock()
			return err
		}
		refs[h] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.wmu.Unlock()
		return err
	}
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE path<>''`).Scan(&legacyCount); err != nil {
		t.wmu.Unlock()
		return err
	}
	t.wmu.Unlock()

	if legacyCount > 0 {
		if err := t.legacyBlobRefs(refs); err != nil {
			return err
		}
	}

	root := filepath.Join(t.dir, "_blobs", "sha256")
	type blobCandidate struct {
		hash string
		path string
	}
	var candidates []blobCandidate
	var buckets []string
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				buckets = append(buckets, p)
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			return nil
		}
		h := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := refs[h]; !ok && !t.isBlobPinned(h) {
			candidates = append(candidates, blobCandidate{hash: h, path: p})
		}
		return nil
	}); err != nil {
		return err
	}

	if len(candidates) > 0 {
		t.wmu.Lock()
		for _, c := range candidates {
			if t.isBlobPinned(c.hash) {
				continue
			}
			var live int
			if err := t.db.QueryRow(`SELECT 1 FROM blob_refs WHERE hash=? LIMIT 1`, c.hash).Scan(&live); err == nil && live == 1 {
				continue
			}
			_ = os.Remove(c.path)
		}
		t.wmu.Unlock()
	}

	// Deepest first, so a two-level bucket left by the old layout collapses fully.
	sort.Slice(buckets, func(i, j int) bool { return len(buckets[i]) > len(buckets[j]) })
	for _, b := range buckets {
		_ = os.Remove(b)
	}
	return nil
}

// legacyBlobRefs adds hashes referenced by pre-SQLite exchanges, whose bodies are
// still .http files on disk holding "@blob sha256:<hex>" pointers. Runs outside wmu.
func (t *Traffic) legacyBlobRefs(refs map[string]struct{}) error {
	blobRe := regexp.MustCompile(`@blob sha256:([0-9a-f]{64})`)
	return filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			// _blobs/_index/_ca never contain references; skip their subtrees.
			if p != t.dir && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if nm := d.Name(); nm != "request.http" && nm != "response.http" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range blobRe.FindAllSubmatch(b, -1) {
			refs[string(m[1])] = struct{}{}
		}
		return nil
	})
}

// query returns one page of exchange metadata filtered by host and/or a url
// substring. Default page size is intentionally small (3) to keep tool results
// lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q := `SELECT ` + exchangeMetaCols + ` FROM exchanges WHERE 1=1`
	args := []any{}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		q += ` AND host=?`
		args = append(args, hostName)
		if port != "" {
			// Recorded rows historically store URL.Hostname() (without the port),
			// so constrain the original URL authority as a compatibility fallback.
			// New and old captures therefore share the same search contract.
			authority := net.JoinHostPort(hostName, port)
			escAuth := escapeLike(authority)
			q += ` AND (url LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\')`
			args = append(args,
				"%://"+escAuth+"/%",
				"%://"+escAuth+"?%",
				"%://"+escAuth,
			)
		}
	}
	if contains != "" {
		esc := escapeLike(contains)
		q += ` AND (url LIKE ? ESCAPE '\' OR url_template LIKE ? ESCAPE '\')`
		args = append(args, "%"+esc+"%", "%"+esc+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("当前实例未启用全文索引，无法按正文搜索")
			}
			return nil, fmt.Errorf("正文搜索关键词至少需要 %d 个字符（当前 %d 个）", minTrigram, utf8.RuneCountInString(b))
		}
		q += ` AND ` + cond
		args = append(args, arg)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// normalizeSearchHost accepts the forms agents commonly have at hand while
// keeping the stored host (URL.Hostname()) as the canonical host key. A port,
// when supplied, is applied to the URL authority so captures from different
// services on the same IP cannot be mixed.
func normalizeSearchHost(raw string) (host, port string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("host 为必填参数")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", "", fmt.Errorf("无法解析 host：%q", raw)
		}
		host, port = u.Hostname(), u.Port()
	} else if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		host, port = h, p
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	} else {
		host = raw
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return "", "", fmt.Errorf("无法解析 host：%q", raw)
	}
	if port != "" {
		p, parseErr := strconv.Atoi(port)
		if parseErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("端口无效：%q", port)
		}
		port = strconv.Itoa(p)
	}
	return strings.ToLower(host), port, nil
}

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "按主机过滤（必填；如 '107.172.96.177'、'107.172.96.177:8082' 或 'http://107.172.96.177:8082/path'）"},
				"contains":      map[string]any{"type": "string", "description": "URL 子串过滤（可选，如 'api' / 'login'）"},
				"body_contains": map[string]any{"type": "string", "description": "正文全文搜索（可选，至少 3 个字符），匹配请求/响应的头与正文，如 'password' / 'root:x:0' / '内网测试'"},
				"limit":         map[string]any{"type": "integer", "description": "每页条数，默认 3，最大 10"},
				"page":          map[string]any{"type": "integer", "description": "页码，从 0 开始，默认 0（按 ts 倒序分页）"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host 为必填参数：请指定裸主机、主机:端口或完整 URL，避免全库扫描。"), nil
			}
			rows, err := t.query(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("无匹配流量。"), nil
			}
			// 精简为最小索引：仅保留定位所需字段 + 响应码/长度，不带任何响应内容。
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "traffic_search 返回的 id"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("=== REQUEST ===\n" + clip(req, 2500) + "\n\n=== RESPONSE ===\n" + clip(resp, 4000)), nil
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "分段读取超大请求/响应体的原文。traffic_get 里显示为 '…[truncated] @blob sha256:<hash>' 的部分即存放于此，把该 hash 传进来即可取完整内容。单次最多返回 8KB，用 offset 继续往后读（返回结果会给出总长度）。适合翻阅备份文件、源码泄露、大 JSON 导出等超过内联阈值的响应。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "traffic_get 中 @blob sha256: 后面的 64 位十六进制值"},
				"offset": map[string]any{"type": "integer", "description": "起始字节偏移，默认 0"},
				"length": map[string]any{"type": "integer", "description": "本次读取字节数，默认且最大 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string
				Offset int64
				Length int64
			}
			_ = json.Unmarshal(in, &a)
			if a.Length <= 0 || a.Length > maxBlobRead {
				a.Length = maxBlobRead
			}
			data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(data) == 0 {
				return actool.Text(fmt.Sprintf("偏移 %d 已超出内容长度（总长 %d 字节）。", a.Offset, total)), nil
			}
			head := fmt.Sprintf("[offset=%d 本次=%d 总长=%d]\n", a.Offset, len(data), total)
			if isBinaryBody("", data) {
				return actool.Text(head + "二进制内容，以十六进制展示前 512 字节：\n" + hex.EncodeToString(clipBytes(data, 512))), nil
			}
			return actool.Text(head + truncateUTF8(data, len(data))), nil
		},
	})

	return []actool.CoreTool{search, get, blob}
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return truncateUTF8([]byte(s), max) + fmt.Sprintf("\n... [截断，共 %d 字节；完整在流量文件树] ...", len(s))
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (t *Traffic) pinBlobHash(h string) {
	if t == nil || h == "" {
		return
	}
	t.blobPinMu.Lock()
	if t.blobPins == nil {
		t.blobPins = make(map[string]int)
	}
	t.blobPins[h]++
	t.blobPinMu.Unlock()
}

func (t *Traffic) unpinBlobHash(h string) {
	if t == nil || h == "" {
		return
	}
	t.blobPinMu.Lock()
	if t.blobPins != nil {
		if n := t.blobPins[h]; n <= 1 {
			delete(t.blobPins, h)
		} else {
			t.blobPins[h] = n - 1
		}
	}
	t.blobPinMu.Unlock()
}

func (t *Traffic) isBlobPinned(h string) bool {
	if t == nil || h == "" {
		return false
	}
	t.blobPinMu.Lock()
	n := t.blobPins[h]
	t.blobPinMu.Unlock()
	return n > 0
}

type poolTLSBridge struct {
	ln net.Listener
	u  *url.URL
}

func (t *Traffic) poolTLSBridgeURL(u *url.URL) *url.URL {
	if t == nil || u == nil || !strings.EqualFold(u.Scheme, "https") {
		return u
	}
	key := u.String()
	if existing, ok := t.poolBridges.Load(key); ok {
		if b, ok := existing.(*poolTLSBridge); ok && b != nil {
			return b.u
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	targetAddr := net.JoinHostPort(u.Hostname(), port)
	serverName := u.Hostname()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil
	}
	bridgeURL := &url.URL{
		Scheme: "http",
		User:   u.User,
		Host:   ln.Addr().String(),
	}
	b := &poolTLSBridge{ln: ln, u: bridgeURL}
	if actual, loaded := t.poolBridges.LoadOrStore(key, b); loaded {
		_ = ln.Close()
		if ab, ok := actual.(*poolTLSBridge); ok && ab != nil {
			return ab.u
		}
		return bridgeURL
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer clientConn.Close()
				tlsCfg := &tls.Config{
					MinVersion:         tls.VersionTLS12,
					ServerName:         serverName,
					RootCAs:            t.UpstreamCACertPool(),
					InsecureSkipVerify: os.Getenv("ARTEX_TRAFFIC_SSL_INSECURE") == "1",
				}
				d := &net.Dialer{Timeout: 10 * time.Second}
				upConn, derr := tls.DialWithDialer(d, "tcp", targetAddr, tlsCfg)
				if derr != nil {
					return
				}
				defer upConn.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(upConn, clientConn)
					if tc, ok := upConn.NetConn().(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(clientConn, upConn)
					if tc, ok := clientConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()
	return bridgeURL
}

func (t *Traffic) closeUnusedPoolBridges(keep map[string]struct{}) {
	if t == nil {
		return
	}
	t.poolBridges.Range(func(k, v any) bool {
		ks, _ := k.(string)
		if keep != nil {
			if _, ok := keep[ks]; ok {
				return true
			}
		}
		if loaded, ok := t.poolBridges.LoadAndDelete(k); ok {
			if b, ok := loaded.(*poolTLSBridge); ok && b != nil && b.ln != nil {
				_ = b.ln.Close()
			}
		}
		return true
	})
}

// SetupProxyLog redirects go-mitmproxy logrus output into traffic.log (64MB startup rotation).
func SetupProxyLog(dataDir string) {
	path := filepath.Join(dataDir, "traffic.log")
	if st, err := os.Stat(path); err == nil && st.Size() > 64<<20 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	logrus.SetOutput(f)
	logrus.SetFormatter(&logrus.TextFormatter{DisableColors: true, FullTimestamp: true, TimestampFormat: "2006-01-02 15:04:05"})
	logrus.SetLevel(logrus.WarnLevel)
}

func (t *Traffic) lastPickCache() *shardedCache {
	t.lastPickOnce.Do(func() {
		t.lastPick = newShardedCache(effectiveStickyCacheSize())
	})
	return t.lastPick
}

func (t *Traffic) storeLastPick(host, raw string) {
	t.lastPickCache().Set(host, raw)
}
