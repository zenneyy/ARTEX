// Package hostd: ARTEX 的特权安装助手(artex-hostd)。
package hostd

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/hosttools"
)

// PkgMgr 系统包管理器。
type PkgMgr string

const (
	PkgApt  PkgMgr = "apt"
	PkgDnf  PkgMgr = "dnf"
	PkgNone PkgMgr = ""
)

// DetectPkgMgr 探测本机包管理器(优先查 PATH，再回退常见系统路径)。
func DetectPkgMgr() PkgMgr {
	if _, err := exec.LookPath("apt-get"); err == nil {
		return PkgApt
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return PkgDnf
	}
	for _, p := range []struct {
		mgr  PkgMgr
		path string
	}{
		{PkgApt, "/usr/bin/apt-get"},
		{PkgApt, "/usr/local/bin/apt-get"},
		{PkgDnf, "/usr/bin/dnf"},
		{PkgDnf, "/bin/dnf"},
	} {
		if st, err := os.Stat(p.path); err == nil && !st.IsDir() {
			return p.mgr
		}
	}
	return PkgNone
}

// ValidateProxy 校验代理地址。只允许 http/https/socks5,且必须有 host:port。
func ValidateProxy(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\n\r\t ") {
		return "", fmt.Errorf("代理地址含非法空白字符")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("代理地址无法解析: %v", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", fmt.Errorf("代理仅支持 http/https/socks5,收到 %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("代理地址缺少 host:port")
	}
	return raw, nil
}

// APTProxyArgs 把代理转成 apt 的 Acquire 选项(不设全局 apt.conf,避免持久污染)。
func APTProxyArgs(proxy string) []string {
	if proxy == "" {
		return nil
	}
	return []string{
		"-o", "Acquire::http::Proxy=" + proxy,
		"-o", "Acquire::https::Proxy=" + proxy,
	}
}

// aptArgv 构造 apt 安装命令。pkg 来自 catalog(非用户输入),proxy 已校验。
func aptArgv(tool hosttools.Tool, mgr PkgMgr, proxy string) ([]string, error) {
	var pkg string
	switch mgr {
	case PkgApt:
		pkg = tool.Apt
	case PkgDnf:
		pkg = tool.Dnf
	default:
		return nil, fmt.Errorf("%s 需要系统包管理器(apt/dnf),本机未检测到", tool.Name)
	}
	if pkg == "" {
		return nil, fmt.Errorf("%s 没有适配本机包管理器的包名", tool.Name)
	}
	pkgs := strings.Fields(pkg)
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("%s 没有适配本机包管理器的包名", tool.Name)
	}
	if mgr == PkgApt {
		argv := append([]string{"apt-get"}, APTProxyArgs(proxy)...)
		argv = append(argv, "install", "-y")
		return append(argv, pkgs...), nil
	}
	argv := []string{"dnf"}
	if proxy != "" {
		argv = append(argv, "--setopt=proxy="+proxy)
	}
	argv = append(argv, "install", "-y")
	return append(argv, pkgs...), nil
}

// aptUpdateArgv apt 索引刷新。
func aptUpdateArgv(mgr PkgMgr, proxy string) []string {
	if mgr == PkgApt {
		argv := append([]string{"apt-get"}, APTProxyArgs(proxy)...)
		return append(argv, "update")
	}
	return []string{"dnf", "makecache"}
}

var (
	pipBreakMu  sync.Mutex
	pipBreakKey string
	pipBreakVal bool
)

// pipVersionSupportsBreakSystem reports whether `pip --version` output indicates pip >= 23.0.1
// (the version that introduced PEP 668 `--break-system-packages`).
func pipVersionSupportsBreakSystem(verOut string) bool {
	fields := strings.Fields(strings.TrimSpace(verOut))
	if len(fields) < 2 || fields[0] != "pip" {
		return false
	}
	parts := strings.Split(fields[1], ".")
	var nums [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		seg := parts[i]
		// Strip pre-release/dev suffixes like "1rc1" or "0dev0"
		end := 0
		for end < len(seg) && seg[end] >= '0' && seg[end] <= '9' {
			end++
		}
		if end == 0 {
			return false
		}
		n, err := strconv.Atoi(seg[:end])
		if err != nil {
			return false
		}
		nums[i] = n
	}
	if nums[0] != 23 {
		return nums[0] > 23
	}
	if nums[1] != 0 {
		return nums[1] > 0
	}
	return nums[2] >= 1
}

func pipSupportsBreakSystemPackages(pyBin string) bool {
	if pyBin == "" {
		pyBin = hosttools.ResolvePythonBin()
	}
	if pyBin == "" {
		pyBin = "python3"
	}
	key := pyBin + "\x00" + os.Getenv("PATH")
	pipBreakMu.Lock()
	if pipBreakKey == key {
		val := pipBreakVal
		pipBreakMu.Unlock()
		return val
	}
	pipBreakMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pyBin, "-m", "pip", "--version").Output()
	supported := err == nil && pipVersionSupportsBreakSystem(string(out))

	pipBreakMu.Lock()
	pipBreakKey = key
	pipBreakVal = supported
	pipBreakMu.Unlock()
	return supported
}

// pipArgv 构造 pip 安装命令。
func pipArgv(tool hosttools.Tool, proxy string) []string {
	pyBin := hosttools.ResolvePythonBin()
	if pyBin == "" {
		pyBin = "python3"
	}
	return pipArgvWithOptions(tool, proxy, pyBin, pipSupportsBreakSystemPackages(pyBin))
}

func pipArgvWithOptions(tool hosttools.Tool, proxy, pyBin string, breakSystemPackages bool) []string {
	pkgs := strings.Fields(tool.Pip)
	if len(pkgs) == 0 {
		pkgs = []string{tool.Name}
	}
	if !tool.PipLibrary {
		if pipxBin, err := exec.LookPath("pipx"); err == nil || fileExists("/usr/bin/pipx") {
			if pipxBin == "" {
				pipxBin = "pipx"
			}
			argv := []string{"pipx", "install"}
			if runningAsRoot() {
				argv = append(argv, "--global")
			}
			pipArgs := "--no-cache-dir"
			if proxy != "" {
				pipArgs += " --proxy=" + proxy
			}
			argv = append(argv, "--pip-args="+pipArgs)
			return append(argv, pkgs...)
		}
	}
	if pyBin == "" {
		pyBin = "python3"
	}
	argv := []string{pyBin, "-m", "pip", "install"}
	if breakSystemPackages {
		argv = append(argv, "--break-system-packages")
	}
	argv = append(argv, "--no-cache-dir")
	if proxy != "" {
		argv = append(argv, "--proxy", proxy)
	}
	return append(argv, pkgs...)
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// GitHubAssetURL 由资产模板拼出下载地址。tag 形如 v3.4.10,资产名里不带 v。
func GitHubAssetURL(tool hosttools.Tool, assetTmpl, tag string) string {
	ver := strings.TrimPrefix(tag, "v")
	asset := strings.ReplaceAll(assetTmpl, "{ver}", ver)
	asset = strings.ReplaceAll(asset, "{verv}", tag)
	asset = strings.ReplaceAll(asset, "{arch}", hosttools.Arch())
	asset = strings.ReplaceAll(asset, "{arch2}", hosttools.ArchAlt())
	asset = strings.ReplaceAll(asset, "{arch3}", hosttools.ArchShort())
	asset = strings.ReplaceAll(asset, "{arch4}", hosttools.ArchX64())
	asset = strings.ReplaceAll(asset, "{arch5}", hosttools.ArchLong())
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", tool.Repo, tag, asset)
}

// GitHubAPITagURL 取最新 tag 的 API 地址。
func GitHubAPITagURL(tool hosttools.Tool) string {
	return fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", tool.Repo)
}

func runningAsRoot() bool {
	u, err := user.Current()
	return err == nil && u.Uid == "0"
}
