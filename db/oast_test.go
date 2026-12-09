package db

import (
	"strings"
	"testing"
	"time"
)

// OAST 表结构在两处定义：schema.sql（启动时随 embed schema 应用）与
// db/oast.go 的 oastSchema 常量（port_oast.Open 时 EnsureOASTTables 执行）。
// 本测试锁住两者同步——只改一处会漂移，旧库升级时表形态不一致。
func TestOASTSchemaMatchesEmbeddedSchema(t *testing.T) {
	want := []string{
		"CREATE TABLE IF NOT EXISTS oast_tokens",
		"CREATE TABLE IF NOT EXISTS oast_interactions",
		"idx_oast_tokens_task",
		"idx_oast_interactions_token",
		"idx_oast_interactions_task",
	}
	for _, stmt := range want {
		if !strings.Contains(oastSchema, stmt) {
			t.Fatalf("oastSchema 缺少 %q", stmt)
		}
		if !strings.Contains(schemaSQL, stmt) {
			t.Fatalf("schema.sql 缺少 %q——与 db/oast.go 的 oastSchema 漂移", stmt)
		}
	}
}

// oast 段必须是幂等 DDL：只允许 CREATE [TABLE|INDEX] IF NOT EXISTS。
func TestOASTSchemaIsIdempotentDDL(t *testing.T) {
	for _, line := range strings.Split(oastSchema, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		if !strings.HasPrefix(line, "CREATE TABLE IF NOT EXISTS") &&
			!strings.HasPrefix(line, "CREATE INDEX IF NOT EXISTS") &&
			!strings.HasPrefix(line, "(") && !strings.HasPrefix(line, ")") &&
			!strings.HasSuffix(line, ";") {
			// 允许列定义行与分号结尾行；其余必须是幂等 CREATE。
			if !strings.Contains(line, "PRIMARY KEY") &&
				!strings.Contains(line, "BIGSERIAL") &&
				!strings.Contains(line, "TEXT") && !strings.Contains(line, "BIGINT") &&
				!strings.Contains(line, "TIMESTAMPTZ") && !strings.Contains(line, "DEFAULT") {
				t.Fatalf("非幂等 DDL 行: %q", line)
			}
		}
	}
	// 不允许出现 ALTER/DROP/INSERT（oast 表只在首次创建，永不迁移）。
	for _, banned := range []string{"ALTER TABLE", "DROP", "INSERT", "UPDATE", "DELETE"} {
		if strings.Contains(oastSchema, banned) {
			t.Fatalf("oastSchema 不应包含 %q", banned)
		}
	}
}

// oastDB 打开测试库并确保 OAST 表存在（无 PG 配置时 skip，与其他 db 测试同策略）。
// 用 OpenReadOnly + EnsureOASTTables：OAST 表自足建表（幂等），不触发全量 schema/seed。
func oastDB(t *testing.T) *DB {
	t.Helper()
	d, err := OpenReadOnly(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureOASTTables(); err != nil {
		t.Fatalf("ensure OAST tables: %v", err)
	}
	return d
}

func cleanupOASTToken(t *testing.T, d *DB, token string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM oast_interactions WHERE token=$1`, token)
		_, _ = d.Exec(`DELETE FROM oast_tokens WHERE token=$1`, token)
	})
}

// TestOASTTokenLifecycle：token 铸造唯一性、查询、过期字段落库。
func TestOASTTokenLifecycle(t *testing.T) {
	d := oastDB(t)
	token := "abc2def3ghi4" // 12 字符 base32 形态（存储层不校验格式，由 port_oast 校验）
	cleanupOASTToken(t, d, token)
	expires := time.Now().Add(time.Hour).Truncate(time.Microsecond)
	if err := d.InsertOASTToken(token, 123, "label", expires); err != nil {
		t.Fatal(err)
	}
	// 主键冲突：重复铸造同一 token 必须失败而不是覆盖。
	if err := d.InsertOASTToken(token, 456, "duplicate", expires); err == nil {
		t.Fatal("duplicate token insert should fail")
	}
	got, ok, err := d.LookupOASTToken(token)
	if err != nil || !ok {
		t.Fatalf("lookup: ok=%v err=%v", ok, err)
	}
	if got.Token != token || got.TaskID != 123 || got.Label != "label" || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("unexpected row: %+v", got)
	}
	if _, ok, err := d.LookupOASTToken("missingtoken"); err != nil || ok {
		t.Fatalf("missing token: ok=%v err=%v", ok, err)
	}
}

// TestOASTInteractionAppendAndPage：回调追加、afterID 分页、finding 联动。
func TestOASTInteractionAppendAndPage(t *testing.T) {
	d := oastDB(t)
	token := "zyx2wvu3tsr4"
	cleanupOASTToken(t, d, token)
	if err := d.InsertOASTToken(token, 9, "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i, method := range []string{"GET", "POST", "GET"} {
		id, err := d.InsertOASTInteraction(OASTInteraction{
			Token: token, TaskID: 9, Proto: "http", Method: method,
			Host: "oast.test", Path: "/t/" + token, Peer: "203.0.113.10",
			UserAgent: "probe", Body: "b",
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		_ = i
	}
	first, err := d.ListOASTInteractions(token, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].ID != ids[0] || first[1].ID != ids[1] {
		t.Fatalf("first page: %+v", first)
	}
	rest, err := d.ListOASTInteractions(token, ids[1], 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 1 || rest[0].ID != ids[2] {
		t.Fatalf("second page: %+v", rest)
	}
	if rest[0].Received.IsZero() || rest[0].Method != "GET" || rest[0].Peer != "203.0.113.10" {
		t.Fatalf("unexpected interaction: %+v", rest[0])
	}

	// finding 联动：挂草稿 id → OASTFirstFindingID 可见。
	if got, err := d.OASTFirstFindingID(token); err != nil || got != 0 {
		t.Fatalf("no finding yet: got=%d err=%v", got, err)
	}
	if err := d.MarkOASTInteractionFinding(ids[0], 777); err != nil {
		t.Fatal(err)
	}
	got, err := d.OASTFirstFindingID(token)
	if err != nil || got != 777 {
		t.Fatalf("first finding id=%d err=%v", got, err)
	}
	linked, err := d.ListOASTInteractions(token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 3 || linked[0].FindingID != 777 || linked[1].FindingID != 0 {
		t.Fatalf("finding link not persisted: %+v", linked)
	}
}
