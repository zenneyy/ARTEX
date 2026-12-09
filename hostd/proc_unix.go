//go:build !windows

package hostd

import (
	"os"
	"syscall"
	"time"
)

// processGroupAttr 让安装命令自成进程组。
//
// 为什么必须：exec.CommandContext 的默认取消只对**直接子进程**发 SIGKILL。
// script 类安装的直接子进程是 timeout（再往下才是 sh/curl/npm），apt/pip 也
// 会派生 dpkg 等孙进程——不建进程组就杀不到它们，孤儿会继续以 root 写系统。
// 与 agent/job_proc_unix.go 的作业进程组口径保持一致。
func processGroupAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup 向整个进程组发 SIGKILL。pid 是组长（Setpgid 后等于直接
// 子进程的 PID）；组杀失败时退回单进程 kill，保证至少不会漏掉直接子进程。
func killProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err == nil {
		return nil
	}
	return p.Kill()
}

// waitProcessGone 在取消后等待进程组真正消失（有界）。
//
// SIGKILL 只是把信号入队：目标进程可能还没被调度退出，apt/dpkg 锁也未必
// 立刻释放。不等这一小段，紧接着的下一次安装就会撞上上一轮残留的锁或
// 半配置状态。口径与主服务的 jobWaitGone 一致。
func waitProcessGone(p *os.Process, timeout time.Duration) {
	if p == nil || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-p.Pid, 0); err != nil {
			return // ESRCH：整组已不存在
		}
		time.Sleep(10 * time.Millisecond)
	}
}
