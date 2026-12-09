package mihomo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSwitchNodeAndRotateHealthyNode(t *testing.T) {
	switched := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/proxies" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"POJUN-AUTO": map[string]any{
						"type": "Selector",
						"now":  "NodeA",
						"all":  []string{"NodeA", "NodeB", "NodeC"},
					},
					"NodeA": map[string]any{"type": "Trojan", "alive": true, "history": []map[string]int{{"delay": 100}}},
					"NodeB": map[string]any{"type": "Trojan", "alive": true, "history": []map[string]int{{"delay": 220}}},
					"NodeC": map[string]any{"type": "Trojan", "alive": true, "history": []map[string]int{{"delay": 80}}},
				},
			})
			return
		}
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/") {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			switched = body["name"]
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	mgr := &Manager{
		cmd:        &exec.Cmd{Process: &os.Process{Pid: 99999}},
		ctrlAddr:   addr,
		ctrlSecret: "test-secret",
	}
	next, err := mgr.RotateHealthyNode(context.Background(), "POJUN-AUTO", "api.target.test", "")
	if err != nil {
		t.Fatalf("RotateHealthyNode error: %v", err)
	}
	if next != "NodeC" || switched != "NodeC" {
		t.Fatalf("expected lowest-delay NodeC selected and switched, got next=%q switched=%q", next, switched)
	}
}
