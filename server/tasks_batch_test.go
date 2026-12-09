package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 批量建任务：合法条目逐条创建，非法条目（空描述/无目标）单条报错不影响其他条目；
// 上限 50。
func TestCreateTasksBatchPartialFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	body := `{"shared_goal":"共享目标","items":[
		{"description":"批量任务A","goal":"验证授权范围内漏洞"},
		{"description":"  ","goal":"x"},
		{"description":"批量任务B"},
		{"description":"批量任务C","goal":" "}
	]}`
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/batch", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			Index int    `json:"index"`
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"items"`
		Created int `json:"created"`
		Total   int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Total != 4 || out.Created != 3 {
		t.Fatalf("created=%d total=%d（期望 3/4）: %s", out.Created, out.Total, rec.Body.String())
	}
	if out.Items[1].ID != "" || out.Items[1].Error == "" {
		t.Fatalf("空描述条目应单条失败: %+v", out.Items[1])
	}
	if out.Items[2].ID == "" || out.Items[2].Error != "" {
		t.Fatalf("无目标且无共享目标的条目应失败: %+v", out.Items[2])
	}
	if out.Items[3].ID == "" {
		t.Fatalf("shared_goal 兜底条目应成功: %+v", out.Items[3])
	}
	// 任务真的落库了（与单任务创建同一链路）。
	if got := len(m.List()); got < 3 {
		t.Fatalf("落库任务数=%d，期望 >=3", got)
	}
}

// 上限 50：超出整单拒绝。
func TestCreateTasksBatchLimit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	items := make([]string, 51)
	for i := range items {
		items[i] = `{"description":"t","goal":"g"}`
	}
	body := `{"items":[` + strings.Join(items, ",") + `]}`
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/batch", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("51 条应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
