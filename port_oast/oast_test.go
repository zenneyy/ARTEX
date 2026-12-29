package port_oast

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// memStore 是 Store 接口的内存实现：让包内测试不依赖 PostgreSQL 跑全量语义
// （token 铸造、回调记录、poll 语义、限速、finding 联动、settings 覆写）。
type memStore struct {
	mu           sync.Mutex
	tokens       map[string]db.OASTToken
	ints         map[string][]db.OASTInteraction
	nextID       int64
	findingLinks map[int64]int64
	settings     map[string]string
}

func newMemStore() *memStore {
	return &memStore{
		tokens:       map[string]db.OASTToken{},
		ints:         map[string][]db.OASTInteraction{},
		findingLinks: map[int64]int64{},
		settings:     map[string]string{},
	}
}

func (s *memStore) SetSetting(key, val string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings == nil {
		s.settings = map[string]string{}
	}
	s.settings[key] = val
}

func (s *memStore) GetSetting(key string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.settings[key]
	return v, ok, nil
}

func (s *memStore) EnsureOASTTables() error { return nil }

func (s *memStore) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.tokens[token]; dup {
		return errors.New("duplicate token")
	}
	s.tokens[token] = db.OASTToken{Token: token, TaskID: taskID, Label: label, CreatedAt: time.Now(), ExpiresAt: expiresAt}
	return nil
}

func (s *memStore) LookupOASTToken(token string) (db.OASTToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[token]
	return t, ok, nil
}

func (s *memStore) InsertOASTInteraction(in db.OASTInteraction) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	in.ID = s.nextID
	s.ints[in.Token] = append(s.ints[in.Token], in)
	return in.ID, nil
}

func (s *memStore) ListOASTInteractions(token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var out []db.OASTInteraction
	for _, it := range s.ints[token] {
		if it.ID > afterID {
			out = append(out, it)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *memStore) MarkOASTInteractionFinding(id, findingID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findingLinks[id] = findingID
	for i := range s.ints {
		for j := range s.ints[i] {
			if s.ints[i][j].ID == id {
				s.ints[i][j].FindingID = findingID
			}
		}
	}
	return nil
}

func openTestOAST(t *testing.T, cfg Config) (*OAST, *memStore) {
	t.Helper()
	store := newMemStore()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	o, err := Open(store, cfg)
	if err != nil {
		t.Fatalf("open OAST: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o, store
}

// TestRandomTokenFormat：token 不可猜测性（200 枚互不重复、格式严格）+ 畸形拒绝。
func TestRandomTokenFormat(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		token, err := randomToken()
		if err != nil {
			t.Fatal(err)
		}
		if !validToken(token) {
			t.Fatalf("invalid token %q", token)
		}
		if seen[token] {
			t.Fatalf("duplicate token %q", token)
		}
		seen[token] = true
	}
	for _, bad := range []string{"", "short", "AAAAAAAAAAAA", "abcdefghijk1", "abc12345678"} {
		if validToken(bad) {
			t.Fatalf("accepted malformed token %q", bad)
		}
	}
}

func TestTokenFromRequest(t *testing.T) {
	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		target string
		host   string
		want   string
	}{
		{"path", "http://example.test/t/" + token + "/cb", "example.test", token},
		{"path query", "http://example.test/t/" + token + "?x=1", "example.test", token},
		{"host label", "http://example.test/", token + ".oast.example.test", token},
		{"host with port", "http://example.test/", token + ".oast.example.test:8080", token},
		{"root path", "http://example.test/", "example.test", ""},
		{"unknown path", "http://example.test/hello", "example.test", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			r.Host = tc.host
			if got := tokenFromRequest(r); got != tc.want {
				t.Fatalf("tokenFromRequest=%q want %q", got, tc.want)
			}
		})
	}
}

func TestValidateConfigRejectsNonLoopback(t *testing.T) {
	cfg := Config{ListenAddr: "0.0.0.0:0"}
	if err := validateConfig(&cfg); err == nil {
		t.Fatal("expected a non-loopback bind to be rejected")
	}
	for _, bind := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		cfg = Config{ListenAddr: bind}
		if err := validateConfig(&cfg); err != nil {
			t.Fatalf("bind %s: %v", bind, err)
		}
	}
	if err := validateConfig(&Config{ListenAddr: "127.0.0.1:0", ExternalBase: "ftp://example.test"}); err == nil {
		t.Fatal("expected a non-http external base to be rejected")
	}
	if err := validateConfig(&Config{ListenAddr: "127.0.0.1:0", Zone: "not-a-zone"}); err == nil {
		t.Fatal("expected an invalid zone to be rejected")
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(3, 2)
	now := time.Unix(100, 0)
	if !l.allow("a", now) || !l.allow("a", now) {
		t.Fatal("per-token budget should allow two")
	}
	if l.allow("a", now) {
		t.Fatal("per-token budget should reject the third")
	}
	if !l.allow("b", now) {
		t.Fatal("global budget should still allow another token")
	}
	if l.allow("c", now) {
		t.Fatal("global budget should reject the fourth request")
	}
	if !l.allow("a", now.Add(time.Second)) {
		t.Fatal("a new second should reset the budget")
	}
}

// TestListenerRecordsKnownToken：铸造→回调→poll 全链路 + after_id 增量语义 +
// 跨任务轮询拒绝。
func TestListenerRecordsKnownToken(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	tok, err := o.Mint(42, "ssrf payload", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.CallbackURL, "http://127.0.0.1:") {
		t.Fatalf("unexpected callback URL %q", tok.CallbackURL)
	}

	req, err := http.NewRequest(http.MethodPost, tok.CallbackURL+"/collect?x=1", strings.NewReader("hello callback"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "oast-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}

	items, err := o.Poll(42, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("interactions=%d", len(items))
	}
	got := items[0]
	if got.Proto != "http" || got.Method != http.MethodPost || got.TaskID != 42 || got.Body != "hello callback" {
		t.Fatalf("unexpected interaction: %+v", got)
	}
	if !strings.HasPrefix(got.Path, "/t/"+tok.Token) || !strings.Contains(got.Path, "x=1") {
		t.Fatalf("path=%q", got.Path)
	}
	if got.UserAgent != "oast-test" {
		t.Fatalf("user agent=%q", got.UserAgent)
	}
	if got.Received.IsZero() {
		t.Fatal("received_at should be set")
	}

	// after_id 重复轮询只取新增。
	more, err := o.Poll(42, tok.Token, got.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(more) != 0 {
		t.Fatalf("expected no new interactions, got %d", len(more))
	}

	// 跨任务轮询拒绝。
	if _, err := o.Poll(99, tok.Token, 0, 10); err == nil {
		t.Fatal("expected cross-task polling to be rejected")
	}
}

func TestListenerIgnoresUnknownAndExpiredTokens(t *testing.T) {
	o, store := openTestOAST(t, Config{})
	unknown, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	expired, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertOASTToken(expired, 7, "expired", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}

	for _, token := range []string{unknown, expired} {
		resp, err := http.Get("http://" + o.Addr() + "/t/" + token)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token %s: status=%d", token, resp.StatusCode)
		}
	}
	for _, token := range []string{unknown, expired} {
		items, err := store.ListOASTInteractions(token, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 0 {
			t.Fatalf("token %s recorded %d interactions", token, len(items))
		}
	}
}

func TestListenerCapsBody(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	tok, err := o.Mint(1, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("A", MaxBodyBytes+4096)
	resp, err := http.Post(tok.CallbackURL, "text/plain", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	items, err := o.Poll(1, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("interactions=%d", len(items))
	}
	if len(items[0].Body) != MaxBodyBytes {
		t.Fatalf("body len=%d want %d", len(items[0].Body), MaxBodyBytes)
	}
}

func TestHostStyleCallback(t *testing.T) {
	o, _ := openTestOAST(t, Config{Zone: "oast.example.test"})
	tok, err := o.Mint(1, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok.CallbackHost != tok.Token+".oast.example.test" {
		t.Fatalf("callback host=%q", tok.CallbackHost)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+o.Addr()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = tok.CallbackHost
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	items, err := o.Poll(1, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Host != tok.CallbackHost {
		t.Fatalf("unexpected interactions: %+v", items)
	}
}

func TestExternalBaseBuildsPublicCallbackURL(t *testing.T) {
	o, _ := openTestOAST(t, Config{ExternalBase: "https://oast.example.com", Zone: "oast.example.com"})
	tok, err := o.Mint(1, "label", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok.CallbackURL != "https://oast.example.com/t/"+tok.Token {
		t.Fatalf("callback url=%q", tok.CallbackURL)
	}
	if tok.CallbackHost != tok.Token+".oast.example.com" {
		t.Fatalf("callback host=%q", tok.CallbackHost)
	}
	if o.ExternalBase() != "https://oast.example.com" {
		t.Fatalf("external base=%q", o.ExternalBase())
	}
}

// TestToolsMintAndPoll：两个工具的只读标记 + 铸造→回调→轮询端到端（taskID 经
// TaskIDResolver 注入，模拟 agent 的 RunInfo）。
func TestToolsMintAndPoll(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	taskIDOf := func(ctx context.Context) int64 {
		v, _ := ctx.Value(taskIDKey{}).(int64)
		return v
	}
	ctx := context.WithValue(context.Background(), taskIDKey{}, int64(11))

	var mint, poll actool.CoreTool
	for _, tool := range o.Tools(taskIDOf) {
		switch tool.Name() {
		case "oast_token":
			mint = tool
		case "oast_poll":
			poll = tool
		}
	}
	if mint == nil || poll == nil {
		t.Fatal("expected oast_token and oast_poll to be registered")
	}
	if mint.IsReadOnly(nil) {
		t.Fatal("oast_token should not be read-only")
	}
	if !poll.IsReadOnly(nil) {
		t.Fatal("oast_poll should be read-only")
	}
	if !mint.IsConcurrencySafe(nil) || !poll.IsConcurrencySafe(nil) {
		t.Fatal("oast tools should be concurrency-safe")
	}

	res, err := mint.Call(ctx, json.RawMessage(`{"label":"blind ssrf"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("mint failed: %s", res.Flatten())
	}
	var tok Token
	if err := json.Unmarshal([]byte(res.Flatten()), &tok); err != nil {
		t.Fatalf("decode mint result: %v (%s)", err, res.Flatten())
	}

	resp, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	res, err = poll.Call(ctx, json.RawMessage(`{"token":"`+tok.Token+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("poll failed: %s", res.Flatten())
	}
	var out struct {
		Count        int   `json:"count"`
		NextAfterID  int64 `json:"next_after_id"`
		Interactions []struct {
			ID        int64  `json:"id"`
			TaskID    int64  `json:"task_id"`
			FindingID int64  `json:"finding_id"`
			Method    string `json:"method"`
		} `json:"interactions"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode poll result: %v (%s)", err, res.Flatten())
	}
	if out.Count != 1 || len(out.Interactions) != 1 || out.NextAfterID != out.Interactions[0].ID {
		t.Fatalf("unexpected poll result: %s", res.Flatten())
	}
	if out.Interactions[0].TaskID != 11 {
		t.Fatalf("interaction should carry task id 11: %s", res.Flatten())
	}

	// 未启用（nil 接收者）时工具返回可操作错误而不是 panic。
	zero := (&OAST{}).Tools(nil)
	if _, err := zero[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
}

type taskIDKey struct{}

// TestCallbackHookCreatesFindingDraft：命中回调触发钩子并回写 finding_id。
func TestCallbackHookCreatesFindingDraft(t *testing.T) {
	o, store := openTestOAST(t, Config{})
	var hooked db.OASTInteraction
	var hookErr error
	o.SetCallbackHook(func(it db.OASTInteraction) (int64, error) {
		hooked = it
		return 501, hookErr
	})

	tok, err := o.Mint(7, "blind sqli", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(tok.CallbackURL + "?probe=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if hooked.Token != tok.Token || hooked.ID == 0 {
		t.Fatalf("hook did not receive the interaction: %+v", hooked)
	}
	items, err := store.ListOASTInteractions(tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].FindingID != 501 {
		t.Fatalf("finding id not linked back: %+v", items)
	}

	// 钩子报错：证据仍在，联动失败不影响监听。
	hookErr = errors.New("finding store down")
	resp2, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	items, _ = store.ListOASTInteractions(tok.Token, 0, 10)
	if len(items) != 2 {
		t.Fatalf("evidence should survive a hook error, interactions=%d", len(items))
	}

	// 钩子置 nil：后续回调不再触发。
	o.SetCallbackHook(nil)
	before := len(hooked.Body)
	_ = before
	resp3, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	items, _ = store.ListOASTInteractions(tok.Token, 0, 10)
	if len(items) != 3 {
		t.Fatalf("interactions=%d", len(items))
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestPollRejectsMalformedToken：畸形/未知 token 的轮询语义。
func TestPollRejectsMalformedToken(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	if _, err := o.Poll(0, "not-a-token", 0, 10); err == nil {
		t.Fatal("expected malformed token to be rejected")
	}
	unknown, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Poll(0, unknown, 0, 10); err == nil {
		t.Fatal("expected unknown token to be rejected")
	}
}

func restoreConfigSnapshot(t *testing.T, prev config.OASTConfig) {
	t.Helper()
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.OAST = prev
		})
	})
}

func TestReloadOASTFromSnapshotAndSettings(t *testing.T) {
	prev := config.Snapshot().Config.OAST
	restoreConfigSnapshot(t, prev)

	o, store := openTestOAST(t, Config{ListenAddr: "127.0.0.1:0"})
	origAddr := o.Addr()

	// 1. Snapshot update with dynamic TokenLength=16 and ExternalBase/Zone.
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.OAST = config.OASTConfig{
			Enabled:      true,
			ListenAddr:   origAddr,
			ExternalBase: "https://snap.oast.test",
			Zone:         "snap.oast.test",
			TokenLength:  16,
		}
	})
	if err := o.ReloadOAST(); err != nil {
		t.Fatalf("ReloadOAST from snapshot: %v", err)
	}
	if got := o.ExternalBase(); got != "https://snap.oast.test" {
		t.Fatalf("ExternalBase=%q want https://snap.oast.test", got)
	}
	tok16, err := o.Mint(10, "snap-16", time.Hour)
	if err != nil {
		t.Fatalf("Mint after snapshot reload: %v", err)
	}
	if len(tok16.Token) != 16 {
		t.Fatalf("token len=%d want 16 (%q)", len(tok16.Token), tok16.Token)
	}
	if tok16.CallbackURL != "https://snap.oast.test/t/"+tok16.Token {
		t.Fatalf("CallbackURL=%q", tok16.CallbackURL)
	}

	// Verify HTTP listener accepts the newly reloaded 16-char token.
	resp, err := http.Get("http://" + o.Addr() + "/t/" + tok16.Token + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	items, err := o.Poll(10, tok16.Token, 0, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("Poll after reload: len=%d err=%v", len(items), err)
	}

	// 2. DB SettingStore overrides snapshot values + rebinds listener ports.
	store.SetSetting("oast_external_base", "https://db.oast.test")
	store.SetSetting("oast_zone", "db.oast.test")
	store.SetSetting("oast_token_length", "20")
	store.SetSetting("oast_listen_addr", "127.0.0.1:0")
	store.SetSetting("oast_dns_listen_addr", "127.0.0.1:0")

	if err := o.ReloadOAST(); err != nil {
		t.Fatalf("ReloadOAST with DB overrides: %v", err)
	}
	if o.ExternalBase() != "https://db.oast.test" {
		t.Fatalf("ExternalBase=%q want https://db.oast.test", o.ExternalBase())
	}
	if o.DNSAddr() == "" {
		t.Fatal("expected DNSAddr populated after ReloadOAST")
	}
	tok20, err := o.Mint(10, "db-20", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok20.Token) != 20 {
		t.Fatalf("token len=%d want 20", len(tok20.Token))
	}

	// 3. Invalid reload must reject and preserve existing running listener.
	if err := o.ReloadOAST(Config{ListenAddr: "0.0.0.0:0"}); err == nil {
		t.Fatal("expected non-loopback ReloadOAST to fail")
	}
	if o.ExternalBase() != "https://db.oast.test" {
		t.Fatalf("failed reload mutated ExternalBase to %q", o.ExternalBase())
	}
}

func TestSubscribePushBusAndTaskIsolation(t *testing.T) {
	o, _ := openTestOAST(t, Config{})

	ch42, cancel42 := o.Subscribe(42)
	defer cancel42()
	ch99, cancel99 := o.Subscribe(99)
	defer cancel99()
	chAll, cancelAll := o.Subscribe(0)
	defer cancelAll()

	// Create a deliberately unconsumed subscriber to prove non-blocking fanout.
	_, cancelSlow := o.Subscribe(42)
	defer cancelSlow()

	tok42, err := o.Mint(42, "push-42", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok99, err := o.Mint(99, "push-99", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(tok42.CallbackURL+"/ssrf", "text/plain", strings.NewReader("hit42"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	select {
	case it := <-ch42:
		if it.Token != tok42.Token || it.TaskID != 42 || it.Body != "hit42" || it.ID <= 0 {
			t.Fatalf("unexpected push interaction on ch42: %+v", it)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for sub-millisecond push on ch42")
	}

	select {
	case it := <-chAll:
		if it.Token != tok42.Token {
			t.Fatalf("unexpected chAll interaction: %+v", it)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for push on chAll")
	}

	select {
	case it := <-ch99:
		t.Fatalf("ch99 received task 42 interaction: %+v", it)
	default:
	}

	resp2, err := http.Get(tok99.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()

	select {
	case it := <-ch99:
		if it.Token != tok99.Token || it.TaskID != 99 {
			t.Fatalf("unexpected ch99 interaction: %+v", it)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for push on ch99")
	}

	// Idempotent cancel closes channel cleanly.
	cancel42()
	cancel42()
	if _, ok := <-ch42; ok {
		t.Fatal("expected ch42 to be closed after cancel")
	}

	// Concurrent Subscribe / cancel / HTTP bursts under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sub, unsub := o.Subscribe(42)
			defer unsub()
			r, gerr := http.Get(tok42.CallbackURL)
			if gerr == nil {
				r.Body.Close()
			}
			select {
			case <-sub:
			case <-time.After(50 * time.Millisecond):
			}
		}()
	}
	wg.Wait()
}

type failOnReadBody struct {
	readCalled bool
}

func (f *failOnReadBody) Read([]byte) (int, error) {
	f.readCalled = true
	return 0, errors.New("body read must not happen for invalid/unknown token")
}

func (f *failOnReadBody) Close() error { return nil }

func TestHandleUnknownTrafficSkipsBodyRead(t *testing.T) {
	o, store := openTestOAST(t, Config{})

	expiredTok, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertOASTToken(expiredTok, 1, "expired", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	unknownTok, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/not-oast", "/t/badtoken", "/t/" + unknownTok, "/t/" + expiredTok} {
		fb := &failOnReadBody{}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, fb)
		req.ContentLength = 4096
		rec := httptest.NewRecorder()
		o.handle(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("path %s: status=%d", path, rec.Code)
		}
		if fb.readCalled {
			t.Fatalf("path %s: r.Body.Read was called before token validation", path)
		}
	}
}

func TestRewriteHostPortExternalMapping(t *testing.T) {
	o, _ := openTestOAST(t, Config{
		ListenAddr:     "127.0.0.1:0",
		ExternalBase:   "https://oast.example.com:8443",
		Zone:           "oast.example.com",
		LDAPListenAddr: "127.0.0.1:0",
		RMIListenAddr:  "127.0.0.1:0",
	})
	tok, err := o.Mint(1, "ext-ports", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Ephemeral :0 with ExternalBase must emit standard ports (389 / 1099), not internal ephemeral ports.
	if tok.CallbackLDAP != "ldap://oast.example.com:389/"+tok.Token {
		t.Fatalf("CallbackLDAP=%q want standard port 389", tok.CallbackLDAP)
	}
	if tok.CallbackRMI != "rmi://oast.example.com:1099/"+tok.Token {
		t.Fatalf("CallbackRMI=%q want standard port 1099", tok.CallbackRMI)
	}

	// Explicit ExternalLDAPAddr / ExternalRMIAddr overrides take precedence.
	if err := o.ReloadOAST(Config{
		ListenAddr:       o.Addr(),
		ExternalBase:     "https://oast.example.com:8443",
		Zone:             "oast.example.com",
		LDAPListenAddr:   "127.0.0.1:0",
		RMIListenAddr:    "127.0.0.1:0",
		ExternalLDAPAddr: "ldap-gw.example.com:1389",
		ExternalRMIAddr:  ":2099",
	}); err != nil {
		t.Fatal(err)
	}
	tok2, err := o.Mint(1, "explicit-ext", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok2.CallbackLDAP != "ldap://ldap-gw.example.com:1389/"+tok2.Token {
		t.Fatalf("CallbackLDAP=%q", tok2.CallbackLDAP)
	}
	if tok2.CallbackRMI != "rmi://oast.example.com:2099/"+tok2.Token {
		t.Fatalf("CallbackRMI=%q", tok2.CallbackRMI)
	}

	// Explicit non-ephemeral local listen port is preserved when ExternalLDAPAddr is unset.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pinnedAddr := ln.Addr().String()
	_, pinnedPort, _ := net.SplitHostPort(pinnedAddr)
	_ = ln.Close()
	if err := o.ReloadOAST(Config{
		ListenAddr:     o.Addr(),
		ExternalBase:   "https://oast.example.com",
		LDAPListenAddr: pinnedAddr,
	}); err != nil {
		t.Fatal(err)
	}
	tok3, err := o.Mint(1, "pinned-port", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok3.CallbackLDAP != "ldap://oast.example.com:"+pinnedPort+"/"+tok3.Token {
		t.Fatalf("CallbackLDAP=%q want port %s", tok3.CallbackLDAP, pinnedPort)
	}
}

type discardResponseWriter struct {
	hdr http.Header
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(int)             {}

func BenchmarkHandleUnknownTraffic(b *testing.B) {
	store := newMemStore()
	o, err := Open(store, Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		b.Fatal(err)
	}
	defer o.Close()

	bodyStr := strings.Repeat("X", 8192)
	reader := strings.NewReader(bodyStr)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/wp-login.php", reader)
	dw := &discardResponseWriter{hdr: make(http.Header, 4)}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader.Reset(bodyStr)
		o.handle(dw, req)
	}
}
