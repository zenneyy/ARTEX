package mihomo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

func TestRotateHealthyNodeDoesNotBanCurrentNodeOnSwitchFailureAndSyncsNestedGroup(t *testing.T) {
	var mu sync.Mutex
	var switched []string
	failMainPut := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/proxies" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"MAIN": map[string]any{"type": "Selector", "now": "NodeA", "all": []string{"NodeA", "NodeB"}},
					"SIB":  map[string]any{"type": "Selector", "now": "SubG", "all": []string{"SubG"}},
					"SubG": map[string]any{"type": "Selector", "now": "NodeA", "all": []string{"NodeA", "NodeB"}},
					"NodeA": map[string]any{"type": "Trojan", "alive": true},
					"NodeB": map[string]any{"type": "Trojan", "alive": true},
				},
			})
			return
		}
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/") {
			grp := strings.TrimPrefix(r.URL.Path, "/proxies/")
			mu.Lock()
			fail := failMainPut && grp == "MAIN"
			mu.Unlock()
			if fail {
				http.Error(w, "switch error", http.StatusInternalServerError)
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			switched = append(switched, grp+":"+body["name"])
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	mgr := &Manager{
		cmd:        &exec.Cmd{Process: &os.Process{Pid: 99999}},
		ctrlAddr:   strings.TrimPrefix(srv.URL, "http://"),
		ctrlSecret: "s",
	}
	if _, err := mgr.RotateHealthyNode(context.Background(), "MAIN", "example.com", ""); err == nil {
		t.Fatal("expected switch failure error")
	}
	mgr.mu.Lock()
	_, poisoned := mgr.bannedByHost["example.com"]["NodeA"]
	mgr.mu.Unlock()
	if poisoned {
		t.Fatal("NodeA was banned despite SwitchNode failing")
	}

	mu.Lock()
	failMainPut = false
	mu.Unlock()
	next, err := mgr.RotateHealthyNode(context.Background(), "MAIN", "example.com", "")
	if err != nil || next != "NodeB" {
		t.Fatalf("expected NodeB, got next=%q err=%v", next, err)
	}
	mu.Lock()
	gotSwitched := strings.Join(switched, ",")
	mu.Unlock()
	if !strings.Contains(gotSwitched, "SubG:NodeB") || !strings.Contains(gotSwitched, "SIB:SubG") {
		t.Fatalf("expected nested sibling sync (SubG:NodeB, SIB:SubG), got %q", gotSwitched)
	}
}
