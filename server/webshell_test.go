package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vault"
)

func TestWebshellCreateExecAudit(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN 未设置")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vs, err := vault.Open(dir, dir, pg)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("echo:" + string(b)))
	}))
	defer target.Close()
	s := &Server{m: &Manager{pg: pg}, vault: vs}
	var expID, taskID int64
	if err := pg.QueryRow(`INSERT INTO explorations(goal,status) VALUES('webshell test','open') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO tasks(name,goal,description,status,exploration_id) VALUES('webshell test','x','x','running',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	body := `{"task_id":` + strconv.FormatInt(taskID, 10) + `,"name":"t","url":"` + target.URL + `","method":"POST","body_template":"cmd={cmd}","encoding":"raw","authorized":true}`
	rec := httptest.NewRecorder()
	s.createWebshell(rec, httptest.NewRequest("POST", "/api/webshells", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == 0 {
		t.Fatalf("解析 id 失败: %v %s", err, rec.Body.String())
	}
	id := out.ID
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/webshells/x/exec", strings.NewReader(`{"command":"id"}`))
	req2.SetPathValue("id", strconv.FormatInt(id, 10))
	s.execWebshell(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), "echo:cmd=id") {
		t.Fatalf("exec status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM webshell_audit WHERE webshell_id=$1`, id).Scan(&n); err != nil || n == 0 {
		t.Fatalf("审计未写入: %v n=%d", err, n)
	}
}

// v0.9.66：WebShell 目标用自签证书/IP 证书（无 IP SAN）时必须能执行。
// 复现：通过 IP 访问的 HTTPS 目标返回 x509: doesn't contain any IP SANs。
func TestWebshellExecSelfSignedTLS(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN 未设置")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vs, err := vault.Open(dir, dir, pg)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("tls-echo:" + string(b)))
	}))
	defer target.Close()
	s := &Server{m: &Manager{pg: pg}, vault: vs}
	var expID, taskID int64
	if err := pg.QueryRow(`INSERT INTO explorations(goal,status) VALUES('webshell tls test','open') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO tasks(name,goal,description,status,exploration_id) VALUES('webshell tls test','x','x','running',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	body := `{"task_id":` + strconv.FormatInt(taskID, 10) + `,"name":"tls","url":"` + target.URL + `","method":"POST","body_template":"cmd={cmd}","encoding":"raw","authorized":true}`
	rec := httptest.NewRecorder()
	s.createWebshell(rec, httptest.NewRequest("POST", "/api/webshells", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == 0 {
		t.Fatalf("解析 id 失败: %v %s", err, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/webshells/x/exec", strings.NewReader(`{"command":"id"}`))
	req2.SetPathValue("id", strconv.FormatInt(out.ID, 10))
	s.execWebshell(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), "tls-echo:cmd=id") {
		t.Fatalf("自签 TLS WebShell 执行失败: status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

// 回归（本地靶场实测）：探活返回 HTTP 200 但响应里没有探活标记时 last_error 非空，
// 必须算“失联”。旧实现只看 last_status，把 200 的假 shell 计成存活，台账统计虚高。
func TestWebshellAliveRequiresProbeMarker(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN 未设置")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var expID, taskID int64
	if err := pg.QueryRow(`INSERT INTO explorations(goal,status) VALUES('webshell alive test','open') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO tasks(name,goal,description,status,exploration_id) VALUES('webshell alive test','x','x','running',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	insert := func(name string, status int, probeErr string) int64 {
		var id int64
		err := pg.QueryRow(`INSERT INTO webshells(task_id,name,url,method,credential_id,body_template,encoding,authorized,last_status,last_checked_at,last_error)
			VALUES($1,$2,'http://127.0.0.1:1/x','GET',1,'cmd={cmd}','raw',true,$3,now(),$4) RETURNING id`,
			taskID, name, status, probeErr).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	aliveID := insert("alive", 200, "")
	fakeID := insert("http200-but-no-marker", 200, "HTTP 200，响应中未找到探活标记")
	deadID := insert("dead", 404, "HTTP 404，响应中未找到探活标记")

	s := &Server{m: &Manager{pg: pg}}
	list := func(status string) (ids []int64, stats map[string]any) {
		rec := httptest.NewRecorder()
		s.listWebshells(rec, httptest.NewRequest("GET", "/api/webshells?task_id="+strconv.FormatInt(taskID, 10)+"&status="+status, nil))
		if rec.Code != 200 {
			t.Fatalf("list(%s) status=%d body=%s", status, rec.Code, rec.Body.String())
		}
		var out struct {
			Webshells []struct {
				ID int64 `json:"id"`
			} `json:"webshells"`
			Stats map[string]any `json:"stats"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("解析 list(%s): %v %s", status, err, rec.Body.String())
		}
		for _, x := range out.Webshells {
			ids = append(ids, x.ID)
		}
		return ids, out.Stats
	}
	alive, _ := list("alive")
	if len(alive) != 1 || alive[0] != aliveID {
		t.Fatalf("alive 过滤应只含带标记的 shell，收到 %v", alive)
	}
	// stats 是按当前过滤结果统计的，综合计数要看不过滤的列表。
	_, stats := list("")
	if stats["alive"] != float64(1) || stats["dead"] != float64(2) {
		t.Fatalf("stats 应为 alive=1 dead=2，收到 %v", stats)
	}
	dead, _ := list("dead")
	if len(dead) != 2 || dead[0] != deadID || dead[1] != fakeID {
		t.Fatalf("dead 过滤应含 404 与“200 但无标记”两条，收到 %v", dead)
	}
}

// 回归（本地靶场实测）：GET 型 shell 的 {cmd} 只在 URL 上、body_template 为空，
// 创建接口曾一律要求 body_template 含占位符，导致这类 shell 无法登记。
func TestWebshellCreateGETURLTemplate(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN 未设置")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vs, err := vault.Open(dir, dir, pg)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("query:" + r.URL.RawQuery))
	}))
	defer target.Close()
	s := &Server{m: &Manager{pg: pg}, vault: vs}
	var expID, taskID int64
	if err := pg.QueryRow(`INSERT INTO explorations(goal,status) VALUES('webshell get test','open') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO tasks(name,goal,description,status,exploration_id) VALUES('webshell get test','x','x','running',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	body := `{"task_id":` + strconv.FormatInt(taskID, 10) + `,"name":"get","url":"` + target.URL + `/?cmd={cmd}","method":"GET","body_template":"","encoding":"raw","authorized":true}`
	rec := httptest.NewRecorder()
	s.createWebshell(rec, httptest.NewRequest("POST", "/api/webshells", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("GET shell create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ID == 0 {
		t.Fatalf("解析 id 失败: %v %s", err, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/webshells/x/exec", strings.NewReader(`{"command":"echo hi"}`))
	req2.SetPathValue("id", strconv.FormatInt(out.ID, 10))
	s.execWebshell(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), "query:cmd=echo") {
		t.Fatalf("GET shell exec status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}
