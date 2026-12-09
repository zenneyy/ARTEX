//go:build windows

package hostd

import (
	"os"
	"syscall"
	"time"
)

// hostd 只在 Linux 上发布（build.sh 仅对 linux 目标构建 pojun-hostd，install.sh
// 通过 systemd 安装）。这里的 Windows 实现只为让开发机上的 `go build ./...`
// 能过：没有 Unix 进程组，取消语义退回「只杀直接子进程」。

func processGroupAttr() *syscall.SysProcAttr { return nil }

func killProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}

// waitProcessGone 在 Windows 上没有轻量的进程组判活手段，直接返回；
// hostd 的取消链路只在 Linux 部署中存在。
func waitProcessGone(_ *os.Process, _ time.Duration) {}
