package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/port_oast"
	actool "github.com/Autumn-27/norma/tool"
)

// oast_token / oast_poll 必须注册到 worker/planner/mainagent 三张清单——
// worker 注入 payload 后轮询回连证据、planner 判目标时看带外命中、
// 人在环路上也要能铸造 token 验证盲打（AGENTS.md「工具实现了必须注册」）。
func TestOASTToolsRegisteredInAllToolSets(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(list []actool.CoreTool) bool {
		token, poll := false, false
		for _, c := range list {
			switch c.Name() {
			case "oast_token":
				token = true
			case "oast_poll":
				poll = true
			}
		}
		return token && poll
	}
	if !has(ts.WorkerTools()) {
		t.Error("worker 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.PlannerTools()) {
		t.Error("planner 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.MainAgentTools()) {
		t.Error("mainagent 工具集里没有 oast_token/oast_poll")
	}
}

// 工具目录种子必须包含 oast 两个工具（seed 由三张清单展开，这里是回归锁）。
func TestOASTToolsSeededInCatalog(t *testing.T) {
	byKey := map[string]bool{}
	for _, s := range BuiltinToolSeeds() {
		byKey[s.Key] = true
	}
	if !byKey["oast_token"] || !byKey["oast_poll"] {
		t.Fatal("oast_token/oast_poll 未进入 BuiltinToolSeeds——工具目录将无法绑定到 agent")
	}
}

type memOASTStore struct {
	mu     sync.Mutex
	tokens map[string]db.OASTToken
	ints   map[string][]db.OASTInteraction
	nextID int64
}

func (s *memOASTStore) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens = make(map[string]db.OASTToken)
	}
	if _, dup := s.tokens[token]; dup {
		return errors.New("dup")
	}
	s.tokens[token] = db.OASTToken{Token: token, TaskID: taskID, Label: label, CreatedAt: time.Now(), ExpiresAt: expiresAt}
	return nil
}

func (s *memOASTStore) LookupOASTToken(token string) (db.OASTToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[token]
	return t, ok, nil
}

func (s *memOASTStore) InsertOASTInteraction(in db.OASTInteraction) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ints == nil {
		s.ints = make(map[string][]db.OASTInteraction)
	}
	s.nextID++
	in.ID = s.nextID
	s.ints[in.Token] = append(s.ints[in.Token], in)
	return in.ID, nil
}

func (s *memOASTStore) ListOASTInteractions(token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []db.OASTInteraction
	for _, it := range s.ints[token] {
		if it.ID > afterID {
			out = append(out, it)
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *memOASTStore) EnsureOASTTables() error { return nil }

func (s *memOASTStore) MarkOASTInteractionFinding(int64, int64) error { return nil }

func TestOASTTokenAndPollLiveSubscribePush(t *testing.T) {
	o, err := port_oast.Open(&memOASTStore{}, port_oast.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("port_oast.Open: %v", err)
	}
	defer o.Close()

	prev := getOAST()
	SetOAST(o)
	defer SetOAST(prev)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(555)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 555})

	tokRes, err := ts.oastToken().Call(ctx, json.RawMessage(`{"label":"ssrf-probe"}`), nil)
	if err != nil || tokRes.IsError {
		t.Fatalf("oast_token failed: err=%v out=%s", err, tokRes.Flatten())
	}
	var tokOut struct {
		Token             string `json:"token"`
		CallbackURL       string `json:"callback_url"`
		LivePushSupported bool   `json:"live_push_supported"`
	}
	if err := json.Unmarshal([]byte(tokRes.Flatten()), &tokOut); err != nil {
		t.Fatalf("decode oast_token: %v (%s)", err, tokRes.Flatten())
	}
	if !tokOut.LivePushSupported || tokOut.Token == "" || tokOut.CallbackURL == "" {
		t.Fatalf("expected live_push_supported and token/callback_url, got: %+v", tokOut)
	}

	// Deliver callback asynchronously while oast_poll waits via port_oast.Subscribe.
	go func() {
		time.Sleep(60 * time.Millisecond)
		resp, gerr := http.Post(tokOut.CallbackURL, "text/plain", strings.NewReader("oob-proof-中文"))
		if gerr == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()

	pollIn, _ := json.Marshal(map[string]any{
		"token":    tokOut.Token,
		"wait_sec": 3,
	})
	pollRes, err := ts.oastPoll().Call(ctx, pollIn, nil)
	if err != nil || pollRes.IsError {
		t.Fatalf("oast_poll failed: err=%v out=%s", err, pollRes.Flatten())
	}
	var pollOut struct {
		Count             int  `json:"count"`
		LivePushSupported bool `json:"live_push_supported"`
		LivePushMatched   bool `json:"live_push_matched"`
	}
	if err := json.Unmarshal([]byte(pollRes.Flatten()), &pollOut); err != nil {
		t.Fatalf("decode oast_poll: %v (%s)", err, pollRes.Flatten())
	}
	if pollOut.Count != 1 || !pollOut.LivePushSupported || !pollOut.LivePushMatched {
		t.Fatalf("expected 1 callback via live Subscribe push, got: %+v (%s)", pollOut, pollRes.Flatten())
	}
}
