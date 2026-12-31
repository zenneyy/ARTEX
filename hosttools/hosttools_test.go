package hosttools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInventoryCoversCatalog(t *testing.T) {
	inv := Inventory()
	// 目录项数会随工具增补变化，这里只断言「不低于基线」并逐项检查字段完整性。
	if len(inv) < 22 {
		t.Fatalf("目录不应少于 22 项,得到 %d", len(inv))
	}
	// curl 在任何测试环境都该存在(Git/CI 镜像自带),用它验证探测为真
	foundCurl := false
	for _, t2 := range inv {
		if t2.Bin == "" {
			t.Errorf("%s: Bin 未回填", t2.Name)
		}
		if t2.Name == "curl" {
			foundCurl = true
			if !t2.Available {
				t.Error("curl 应被探测为可用")
			}
			if t2.Install != "" {
				t.Error("可用工具不应带安装提示")
			}
		}
	}
	if !foundCurl {
		t.Fatal("目录里没有 curl")
	}
}

func TestSummaryShape(t *testing.T) {
	s := Summary()
	avail, ok := s["available"].([]string)
	if !ok || len(avail) == 0 {
		t.Fatalf("available 应为非空字符串数组: %#v", s["available"])
	}
	// missing 只给名字：安装提示是给人看的（宿主环境页），模型既不能装
	// 也不需要知道怎么装，给它几十条安装命令只是每轮都在烧上下文。
	missing, ok := s["missing"].([]string)
	if !ok {
		t.Fatalf("missing 类型不对: %#v", s["missing"])
	}
	for _, m := range missing {
		if m == "" {
			t.Error("缺失项不应为空串")
		}
	}
	// available 每项都要带用途：模型只看到名字就用不对工具。
	for _, a := range avail {
		if !strings.Contains(a, ": ") {
			t.Errorf("available 项 %q 应带用途", a)
		}
	}
	if s["hint"] == "" {
		t.Fatal("hint 不能为空")
	}
}

func TestSummaryTextMarksAvailability(t *testing.T) {
	// 用一个临时 PATH 只含空目录,让全部工具缺失(不依赖环境)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	txt := SummaryText()
	// PATH 类工具在空 PATH 下必然缺失；但 python:module 检测类工具（kombu/pymysql/redis）
	// 走 python3 -c import，不受 PATH 影响——只要本机装了模块就会显示可用。
	// 这里只断言 PATH 类工具不出现（按名匹配），不强求整串为空。
	for _, name := range []string{"curl", "nmap"} {
		if strings.Contains(txt, "✓ "+name+" ") || strings.Contains(txt, "✓ "+name+"\n") {
			t.Errorf("空 PATH 下不应出现 PATH 类工具 %s: %s", name, txt)
		}
	}
	// 有工具时必须带用途 —— 只给名字的话模型判断不出该在什么场景调哪个。
	dir2 := t.TempDir()
	fake := dir2 + string(os.PathSeparator) + "curl"
	if runtime.GOOS == "windows" {
		fake += ".exe"
	}
	if err := os.WriteFile(fake, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir2)
	txt2 := SummaryText()
	if !strings.Contains(txt2, "curl") {
		t.Errorf("有工具时应列出 curl: %s", txt2)
	}
	if !strings.Contains(txt2, "HTTP") {
		t.Errorf("可用项应带用途: %s", txt2)
	}
	if strings.Contains(txt2, "nmap") {
		t.Errorf("缺失的工具不该出现在清单里: %s", txt2)
	}
	// 放一个假 curl 进 PATH,应翻成可用(Windows 下 LookPath 只认 .exe 等可执行扩展)
	name := "curl"
	if runtime.GOOS == "windows" {
		name = "curl.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	txt = SummaryText()
	if !containsAll(txt, "✓ curl") {
		t.Errorf("假 curl 应被标记可用: %s", txt)
	}
}

func TestInvalidateProbeCache_ClearsNegativeLookPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	tool := Tool{Name: "customtool", Bin: "customtool"}
	if tool.AvailableInPath() {
		t.Fatal("expected tool absent initially")
	}
	binName := "customtool"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, binName), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Negative cache would normally hide the binary for 15s unless invalidated.
	InvalidateProbeCache()
	if !tool.AvailableInPath() {
		t.Fatal("expected InvalidateProbeCache to make newly installed binary visible immediately")
	}
}

func TestCatalogScriptFixes(t *testing.T) {
	imp, ok := Lookup("impacket-smbexec")
	if !ok {
		t.Fatal("missing impacket-smbexec")
	}
	if strings.Contains(imp.Script, "ln -sf /usr/local/bin/smbexec.py") {
		t.Fatalf("impacket script still contains dangling smbexec.py symlink overwrite: %s", imp.Script)
	}

	ss, ok := Lookup("searchsploit")
	if !ok {
		t.Fatal("missing searchsploit")
	}
	if !strings.Contains(ss.Script, "/opt/exploitdb") || !strings.Contains(ss.Script, "sed -i") {
		t.Fatalf("searchsploit script must patch /opt/exploitdb path: %s", ss.Script)
	}

	for _, id := range []string{"jadx", "ysoserial.net", "msfconsole"} {
		tl, ok := Lookup(id)
		if !ok {
			t.Fatalf("missing %s", id)
		}
		if !strings.Contains(tl.Script, "mktemp -d") {
			t.Errorf("%s script must use mktemp -d instead of predictable /tmp path: %s", id, tl.Script)
		}
	}

	for _, id := range []string{
		"clang", "lld", "gdb", "lldb", "radare2", "checksec", "binwalk",
		"z3-solver", "angr", "networkx", "tree-sitter", "playwright", "jazzer", "mitmproxy",
	} {
		if _, ok := Lookup(id); !ok {
			t.Errorf("expected CRS/browser tool %q registered in hosttools catalog", id)
		}
	}

	kc, ok := Lookup("kubectl")
	if !ok {
		t.Fatal("missing kubectl")
	}
	if !strings.Contains(kc.Script, "/bin/linux/"+Arch()+"/kubectl") {
		t.Fatalf("kubectl script must match Go arch %q: %s", Arch(), kc.Script)
	}
}

func TestDetectBinCandidates_LLDAndMitmproxy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	InvalidateProbeCache()

	lldTool, ok := Lookup("lld")
	if !ok {
		t.Fatal("missing lld")
	}
	if lldTool.AvailableInPath() {
		t.Fatal("expected lld absent in empty PATH")
	}

	ldName := "ld.lld"
	if runtime.GOOS == "windows" {
		ldName = "ld.lld.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, ldName), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	InvalidateProbeCache()
	if !lldTool.AvailableInPath() {
		t.Fatalf("expected lld to be detected via %s in PATH", ldName)
	}

	mitmTool, ok := Lookup("mitmproxy")
	if !ok {
		t.Fatal("missing mitmproxy")
	}
	dumpName := "mitmdump"
	if runtime.GOOS == "windows" {
		dumpName = "mitmdump.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, dumpName), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	InvalidateProbeCache()
	if !mitmTool.AvailableInPath() {
		t.Fatalf("expected mitmproxy to be detected via %s in PATH", dumpName)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
