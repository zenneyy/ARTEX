package traffic

import (
	"fmt"
	"testing"
)

// 保存池不能把健康状态清零：同一个 URL 的条目要继承连败计数与熔断期，
// 否则页面上每次保存都会让死代理复活（移植内部 57e1e814）。
func TestSetPoolInheritsBreakState(t *testing.T) {
	s := &selector{}
	entries := []PoolEntry{{URL: "http://a:1", Name: "a", Enabled: true}}
	if err := s.SetPool(entries, "round_robin"); err != nil {
		t.Fatal(err)
	}
	// 连败 5 次 → 熔断 10 分钟。
	for i := 0; i < breakAfterFails; i++ {
		s.ReportResult("http://a:1", false)
	}
	if s.Available() != 0 {
		t.Fatal("连败 5 次后应熔断")
	}
	// 重推同一池（页面保存一次）：熔断必须还在。
	if err := s.SetPool(entries, "round_robin"); err != nil {
		t.Fatal(err)
	}
	if s.Available() != 0 {
		t.Fatal("保存池后熔断状态丢失（死代理复活）")
	}
	st := s.Status()
	if len(st) != 1 || st[0].BreakRemaining <= 0 {
		t.Fatalf("Status 应带熔断剩余时间，得到 %+v", st)
	}
	// 换 URL 的新条目不继承旧状态。
	if err := s.SetPool([]PoolEntry{{URL: "http://b:2", Name: "b", Enabled: true}}, "round_robin"); err != nil {
		t.Fatal(err)
	}
	if s.Available() != 1 {
		t.Fatal("新 URL 条目不应继承旧条目的熔断")
	}
}

// SetProxyPool 必须原地更新同一个 selector：新建会让 sticky_host_random 的
// 钉住关系全部丢失，同一目标保存一次就换出口。
func TestSetProxyPoolInPlaceKeepsSticky(t *testing.T) {
	tr := &Traffic{}
	entries := []PoolEntry{
		{URL: "http://a:1", Name: "a", Enabled: true},
		{URL: "http://b:2", Name: "b", Enabled: true},
	}
	if err := tr.SetProxyPool(entries, "sticky_host_random"); err != nil {
		t.Fatal(err)
	}
	first := tr.ProxyPoolPick("example.com:443")
	// 保存一次池（同一批条目）。
	if err := tr.SetProxyPool(entries, "sticky_host_random"); err != nil {
		t.Fatal(err)
	}
	second := tr.ProxyPoolPick("example.com:443")
	if first != second {
		t.Fatalf("保存池后 sticky 绑定丢失: %s -> %s", first, second)
	}
}

// ValidateProxyURL 统一规范化：根路径尾斜杠去掉、scheme 小写，
// "http://a:1/" 与 "http://a:1" 在池里必须是同一条。
func TestValidateProxyURLNormalizes(t *testing.T) {
	u, err := ValidateProxyURL("HTTP://a:1/")
	if err != nil {
		t.Fatal(err)
	}
	if got := u.String(); got != "http://a:1" {
		t.Fatalf("got %q want http://a:1", got)
	}
	u2, err := ValidateProxyURL("http://a:1")
	if err != nil {
		t.Fatal(err)
	}
	if u.String() != u2.String() {
		t.Fatalf("尾斜杠归一失败: %q vs %q", u.String(), u2.String())
	}
}

// sticky_host_random 绑定表使用 64 分片有界 clock/LRU 缓存，不再整表清空 10 万条记录。
func TestCapHostPick(t *testing.T) {
	c := newShardedCache(128)
	for i := 0; i < 300; i++ {
		c.Set(fmt.Sprintf("host-%d.example.test", i), "http://a:1")
	}
	if n := c.Len(); n > 128 || n == 0 {
		t.Fatalf("sharded cache Len=%d, expected bounded (0, 128] without full wipe", n)
	}
}
