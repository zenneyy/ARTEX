package vulnintel

// nuclei-templates 模板树管理与扫描工具支撑:
// - EnsureTemplates:模板树不存在则 git clone --depth 1,存在则 git pull(fast-forward)
// - 模板树目录默认 <data>/nuclei-templates,由 server 传入
// - FindNucleiTemplates(见 poc.go)按 CVE 找模板相对路径
//
// 刻意不引 go-git:git 命令行可用性在运行镜像里有保证(Dockerfile 装 git),
// 且 --depth 1 的浅克隆用命令行最直接。

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/sandbox"
)

// defaultTemplatesRepoURL is the upstream ProjectDiscovery templates repository (overridable in unit tests).
var defaultTemplatesRepoURL = "https://github.com/projectdiscovery/nuclei-templates.git"

// TemplatesDir 是模板树位置(默认可执行文件旁 nuclei-templates/)。
func TemplatesDir(dataDir string) string {
	return filepath.Join(dataDir, "nuclei-templates")
}

func cleanTemplatesDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func resetCorruptTemplatesDir(dir string) {
	info, err := os.Stat(dir)
	if err != nil {
		return
	}
	if !info.IsDir() {
		_ = os.RemoveAll(dir)
		return
	}
	// Preserve existing mountpoint inode shared between artex (UID 1000) and artex-runner (UID 1001).
	cleanTemplatesDirContents(dir)
	// Try removing only if unmounted empty leftover isn't needed; ignore EBUSY on Docker bind mounts.
	f, tErr := os.CreateTemp(dir, ".artex-tpl-probe-*")
	if tErr != nil {
		_ = os.Remove(dir)
		return
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
}

func nucleiGitConfigFlags(cleanDir string) []string {
	cfg := append([]string{}, honeyguard.GitSafeConfigFlags()...)
	cfg = append(cfg,
		"-c", "core.fileMode=false",
		"-c", "core.sharedRepository=group",
		"-c", "http.version=HTTP/1.1",
		"-c", "http.postBuffer=524288000",
		"-c", "http.lowSpeedLimit=1000",
		"-c", "http.lowSpeedTime=180",
	)
	if strings.TrimSpace(cleanDir) != "" {
		slash := filepath.ToSlash(cleanDir)
		cfg = append(cfg, "-c", "safe.directory="+slash)
		if resolved, err := filepath.EvalSymlinks(cleanDir); err == nil && strings.TrimSpace(resolved) != "" {
			resSlash := filepath.ToSlash(filepath.Clean(resolved))
			if resSlash != slash {
				cfg = append(cfg, "-c", "safe.directory="+resSlash)
			}
		}
	}
	cfg = append(cfg, "-c", "safe.directory=*")
	return cfg
}

func isTransientGitTransferErr(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "rpc failed") ||
		strings.Contains(low, "curl 28") ||
		strings.Contains(low, "bad pack header") ||
		strings.Contains(low, "early eof") ||
		strings.Contains(low, "index-pack failed") ||
		strings.Contains(low, "operation too slow") ||
		strings.Contains(low, "http/2 stream") ||
		strings.Contains(low, "remote end hung up unexpectedly")
}

// EnsureTemplates clones or updates the template tree. Best-effort: returns
// error but callers log it — scan_with_nuclei degrades to "templates
// unavailable" messaging rather than failing the sync.
//
// proxy 是可选出网代理(http/https/socks5，空=直连)。模板树在 github.com，
// 国内/校园网直连必然超时——不传代理时这里只能报 clone failed，所以调用方要用
// 平台配置的「装机代理/全局代理」喂进来，跟拉更新走同一条出口。
//
// 自愈语义（v0.3.96）：clone/pull 失败时清理半成品目录——git 中断残留的 .git
// 空壳会让目录「存在但没有模板」，状态页永远显示 0 个模板且无法自愈（Kali 实测）。
// 成功后校验 yaml 模板数 >0，空树同样按失败清理，下一轮重clone。
func runGitExec(ctx context.Context, args []string, envPairs []string) ([]byte, error) {
	return sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: "git",
		Args:    args,
		Env:     envPairs,
		Timeout: 15 * time.Minute,
	})
}

func EnsureTemplates(ctx context.Context, dir, proxy string) error {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" || cleanDir == "." {
		return fmt.Errorf("nuclei templates 目录为空")
	}
	// git 消毒（issue #118，ArtexPot Class 1）：仓库 config 可声明 filter/ext/
	// fsmonitor/hooks 等外部程序在 checkout 时执行。模板树是固定官方源，但仍
	// 做全套消毒——关掉 repo config 执行面，防御供应链投毒与配置注入。
	env := append([]string{}, honeyguard.GitSafeEnv(false)...)
	env = append(env, "GIT_HTTP_LOW_SPEED_LIMIT=1000", "GIT_HTTP_LOW_SPEED_TIME=180")
	// Add safe.directory + core.sharedRepository=group so artex-runner (UID 1001) and
	// artex (UID 1000) can safely pull/update the shared bind-mounted /app/data/nuclei-templates.
	cfg := nucleiGitConfigFlags(cleanDir)
	if proxy != "" {
		// git 认的是 http_proxy/https_proxy（大小写都设一份，不同版本读的不一样），
		// socks5 代理只有 ALL_PROXY 走得通。
		env = append(env,
			"http_proxy="+proxy, "https_proxy="+proxy, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy,
			"ALL_PROXY="+proxy, "all_proxy="+proxy)
	}
	if _, err := os.Stat(filepath.Join(cleanDir, ".git")); err == nil {
		// update: fetch + fast-forward only, ignore local drift and host bind-mount mode bits
		args := append([]string{}, cfg...)
		args = append(args, "-C", cleanDir, "pull", "--ff-only", "--quiet")
		out, err := runGitExec(ctx, args, env)
		if err != nil && isTransientGitTransferErr(string(out)) && ctx.Err() == nil {
			// Retry via shallow single-commit fetch (smaller pack than pull history delta) when pack stream stalls.
			fetchArgs := append([]string{}, cfg...)
			fetchArgs = append(fetchArgs, "-C", cleanDir, "fetch", "--depth", "1", "--no-tags", "--quiet", "origin")
			if fOut, fErr := runGitExec(ctx, fetchArgs, env); fErr == nil {
				resetArgs := append([]string{}, cfg...)
				resetArgs = append(resetArgs, "-C", cleanDir, "reset", "--hard", "FETCH_HEAD", "--quiet")
				out, err = runGitExec(ctx, resetArgs, env)
			} else if strings.Contains(strings.ToLower(string(fOut)), "does not support shallow") {
				out, err = runGitExec(ctx, args, env)
			} else {
				out, err = fOut, fErr
			}
		}
		if err != nil {
			// 拉取失败分两类：网络/超时（目录留着下次再 pull）；仓库本身损坏
			// （pull 反复失败永远修不好，删掉重 clone 才是自愈）。这里保守处理：
			// 只有目录里一个 yaml 都没有时才视为损坏并清理。
			if CountTemplates(cleanDir) == 0 {
				resetCorruptTemplatesDir(cleanDir)
				return fmt.Errorf("nuclei templates pull 失败且目录无模板（已清理残留，等下轮重 clone）: %v: %s",
					err, strings.TrimSpace(string(out)))
			}
			return fmt.Errorf("nuclei templates pull: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return verifyTemplates(cleanDir)
	}
	if err := os.MkdirAll(filepath.Dir(cleanDir), 0o755); err != nil {
		return err
	}
	// Clean any empty/partial leftovers inside cleanDir without unlinking an existing bind mountpoint.
	cleanTemplatesDirContents(cleanDir)
	args := append([]string{}, cfg...)
	args = append(args, "clone", "--depth", "1", "--single-branch", "--quiet",
		defaultTemplatesRepoURL, cleanDir)
	out, err := runGitExec(ctx, args, env)
	if err != nil && isTransientGitTransferErr(string(out)) && ctx.Err() == nil {
		cleanTemplatesDirContents(cleanDir)
		out, err = runGitExec(ctx, args, env)
	}
	if err != nil && strings.Contains(strings.ToLower(string(out)), "does not support shallow") {
		cleanTemplatesDirContents(cleanDir)
		fallbackArgs := append([]string{}, cfg...)
		fallbackArgs = append(fallbackArgs, "clone", "--single-branch", "--quiet",
			defaultTemplatesRepoURL, cleanDir)
		out, err = runGitExec(ctx, fallbackArgs, env)
	}
	if err != nil {
		// clone 失败必留半成品（.git 或部分工作树）——不清理的话下一轮看到 .git
		// 就走 pull 分支，对着残缺仓库 pull，永远修不好（Kali 实测挂了 14 小时）。
		resetCorruptTemplatesDir(cleanDir)
		return fmt.Errorf("nuclei templates clone（残留已清理，等下轮重试）: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return verifyTemplates(cleanDir)
}

// verifyTemplates 克隆/拉取成功后的内容校验：模板树一个 yaml 都没有 = 无效
// （网络代理返回了错误页、磁盘满等场景产出过空工作树），按失败清理。
func verifyTemplates(dir string) error {
	if n := CountTemplates(dir); n == 0 {
		resetCorruptTemplatesDir(dir)
		return fmt.Errorf("nuclei templates 校验失败：目录无 yaml 模板（已清理残留，等下轮重试）")
	}
	InvalidateNucleiTemplateIndex(dir)
	return nil
}

// CountTemplates 递归统计目录下的 .yaml 模板文件数（.yaml，不含 .yml——
// nuclei-templates 仓库全部用 .yaml）。
func CountTemplates(dir string) int {
	n := 0
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // 不可读的子树跳过，不中断统计
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".yaml") {
			n++
		}
		return nil
	})
	return n
}

// lookupBinaryOnPATH resolves an executable on PATH without spawning os/exec.
func lookupBinaryOnPATH(name string) (string, bool) {
	names := []string{name}
	if runtime.GOOS == "windows" {
		low := strings.ToLower(name)
		hasExt := strings.HasSuffix(low, ".exe") || strings.HasSuffix(low, ".cmd") || strings.HasSuffix(low, ".bat") || strings.HasSuffix(low, ".com")
		if !hasExt {
			names = []string{name + ".exe", name + ".cmd", name + ".bat", name + ".com", name}
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, candidate := range names {
			p := filepath.Join(dir, candidate)
			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			if runtime.GOOS == "windows" || st.Mode()&0o111 != 0 {
				return p, true
			}
		}
	}
	return "", false
}

// NucleiInstalled reports whether the nuclei binary is on PATH (or on the active remote runner).
func NucleiInstalled() bool {
	if sandbox.ActiveRunner().IsRemote() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
			Program: "which",
			Args:    []string{"nuclei"},
			Timeout: 5 * time.Second,
		})
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return true
		}
		if runtime.GOOS == "windows" {
			out, err = sandbox.RunToolExec(ctx, sandbox.ExecRequest{
				Program: "where",
				Args:    []string{"nuclei"},
				Timeout: 5 * time.Second,
			})
			return err == nil && strings.TrimSpace(string(out)) != ""
		}
		return false
	}
	_, ok := lookupBinaryOnPATH("nuclei")
	return ok
}

// NucleiCommand describes a validated nuclei argv vector for shell assembly without spawning a process.
type NucleiCommand struct {
	Args []string
	Ctx  context.Context
}

// ScanArgs is scan_with_nuclei's validated input.
type ScanArgs struct {
	Target       string        // URL/host to scan
	CVEID        string        // optional: restrict to templates mentioning this CVE
	Severity     string        // optional: comma list critical,high,medium,low
	TimeoutTotal time.Duration // whole-run ceiling (default 10m, cap 30m)
	// Proxy 是出口代理 URL（可空）。空=直连，命令里不出现 -proxy——
	// nuclei 的 -proxy 是 string[]，空条目会让代理解析失败。
	Proxy string
	// RateLimit 是每秒请求上限（nuclei -rate-limit）。0 = 不添加该参数，
	// 命令与升级前完全一致；资源自适应开启且容量偏小时由 agent 层缩放后传入。
	RateLimit int
}

// EffectiveTimeout 归一化整轮超时：<=0 用 10m，>30m 钳到 30m。
// BuildNucleiCmd 与 agent 侧的 GNU timeout 包裹共用这一套规则，避免两处钳制漂移。
func EffectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return 10 * time.Minute
	}
	if d > 30*time.Minute {
		return 30 * time.Minute
	}
	return d
}

// normalizeNucleiProxy 把 ToolSet 的出口代理归一化成 nuclei -proxy 接受的形式。
// 规则与 agent 侧 buildHTTPClient 一致：只有缺 scheme 时才补 http://，绝不无条件拼
// （生产值经 traffic.ProxyAddr 恒带 http://，无条件拼会得到 http://http://…）。
// 空/纯空白=直连，调用方不发射 -proxy。逗号一律拒绝：-proxy 是 string[]，逗号会被当成
// 多代理分隔符，带逗号口令的 URL 会被静默拆坏（-silent 下等同“无命中”）。这里不做
// 百分号编码——编码后的 userinfo 代理端未必认，宁可显式报错。
// 端口必填：nuclei v3.11.1 启动时按 Hostname():Port() 做 TCP 探活，缺端口直接在
// Logger.Fatal，工具层提前报错才能给出可读原因。
func normalizeNucleiProxy(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.Contains(p, ",") {
		return "", fmt.Errorf("代理地址含逗号(%q):nuclei 会把 -proxy 当多代理列表拆开,请改用不含逗号的地址", p)
	}
	if !strings.Contains(p, "://") {
		p = "http://" + p
	}
	u, err := url.Parse(p)
	if err != nil {
		return "", fmt.Errorf("代理地址无法解析(%q): %v", p, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", fmt.Errorf("不支持的代理协议(%q):只接受 http/https/socks5/socks5h", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("代理地址缺少主机(%q)", p)
	}
	if u.Port() == "" {
		return "", fmt.Errorf("代理地址缺少端口(%q):nuclei 启动时按 host:port 探活,缺端口会直接退出", p)
	}
	return p, nil
}

// BuildNucleiCmd assembles the nuclei invocation. Templates restricted to the
// local tree (-t <dir>) so we never trigger nuclei's own template download
// (offline-friendly, version-pinned); -silent keeps output parseable; JSONL
// output goes to stdout for the agent to read. The returned cancel MUST be
// called by the caller after the run (it bounds the whole-run ceiling).
func BuildNucleiCmd(ctx context.Context, templatesDir string, a ScanArgs) (*NucleiCommand, context.CancelFunc, error) {
	if strings.TrimSpace(a.Target) == "" {
		return nil, nil, fmt.Errorf("target 不能为空")
	}
	if _, err := os.Stat(filepath.Join(templatesDir, ".git")); err != nil {
		return nil, nil, fmt.Errorf("模板树不可用(%s):先等同步器完成初始化", templatesDir)
	}
	timeout := EffectiveTimeout(a.TimeoutTotal)
	tctx, cancel := context.WithTimeout(ctx, timeout)

	args := []string{
		"-target", a.Target,
	}
	if cve := strings.TrimSpace(a.CVEID); cve != "" {
		templates := FindNucleiTemplates(templatesDir, cve)
		if len(templates) == 0 {
			cancel()
			return nil, nil, fmt.Errorf("模板树中没有命中 %s 的模板(树可能过期,等下轮同步)", cve)
		}
		for _, rel := range templates {
			args = append(args, "-t", filepath.Join(templatesDir, filepath.FromSlash(rel)))
		}
	} else {
		args = append(args, "-t", templatesDir)
	}
	args = append(args,
		"-jsonl",
		"-silent",
		"-no-color",
		"-disable-update-check",
	)
	// 出口代理：Traffic 捕获 / 全局代理 / 严格出口哨兵都经 ToolSet.egressProxy 流进来。
	// 必须在这里发射：scan_with_nuclei 只组命令，nuclei 由 Bash 执行，
	// “nuclei 对 env 支持不稳”这条约束光靠提示词无法强制。
	if prox, perr := normalizeNucleiProxy(a.Proxy); perr != nil {
		cancel()
		return nil, nil, perr
	} else if prox != "" {
		args = append(args, "-proxy", prox)
	}
	if sev := strings.TrimSpace(a.Severity); sev != "" {
		args = append(args, "-severity", sev)
	}
	// 资源自适应：容量小的机器/容器按比例降速，避免扫描器把 CPU/带宽打满。
	// 0 = 不写该参数（升级前的默认命令）。
	if a.RateLimit > 0 {
		args = append(args, "-rate-limit", strconv.Itoa(a.RateLimit))
	}
	return &NucleiCommand{Args: append([]string{"nuclei"}, args...), Ctx: tctx}, cancel, nil
}
