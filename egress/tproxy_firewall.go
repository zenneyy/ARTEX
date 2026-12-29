package egress

// iptables REDIRECT 规则的执行与 netns 脚本（跨平台编译；仅 Linux 上由
// Transparent 在 tproxySupported 守卫下调用，其他平台永不触达）。

import (
	"fmt"
	"os/exec"
	"strings"
)

// applyRedirectRules 建链并挂载规则（幂等：先删旧挂载与旧链，再重建）。
// netns 非空时规则经 `ip netns exec <netns> iptables ...` 应用到该命名空间。
func applyRedirectRules(rules []IPTablesRule, netns string) error {
	if err := checkIPTables(netns); err != nil {
		return err
	}
	chain := tproxyChainName()
	if len(rules) > 0 && rules[0].Chain != "" {
		chain = rules[0].Chain
	}
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	// 先摘旧挂载、清空并删旧链（含历史 POJUN_TPROXY 链，不存在时报错可忽略）。
	for _, old := range []string{chain, "POJUN_TPROXY"} {
		_ = run("-t", "nat", "-D", "OUTPUT", "-j", old)
		_ = run("-t", "nat", "-F", old)
		_ = run("-t", "nat", "-X", old)
	}
	if err := run("-t", "nat", "-N", chain); err != nil {
		return fmt.Errorf("创建 nat 链 %s 失败: %w", chain, err)
	}
	for _, r := range rules {
		args := append([]string{"-t", r.Table, "-A", r.Chain}, r.Args...)
		if err := run(args...); err != nil {
			removeRedirectRules(rules, netns)
			return fmt.Errorf("追加规则 %v 失败: %w", r.Args, err)
		}
	}
	if err := run("-t", "nat", "-I", "OUTPUT", "1", "-j", chain); err != nil {
		removeRedirectRules(rules, netns)
		return fmt.Errorf("挂载 OUTPUT 链失败: %w", err)
	}
	return nil
}

// removeRedirectRules 摘除挂载并删除 TPROXY 链（best-effort，关闭路径用）。
func removeRedirectRules(rules []IPTablesRule, netns string) {
	chain := tproxyChainName()
	if len(rules) > 0 && rules[0].Chain != "" {
		chain = rules[0].Chain
	}
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	_ = run("-t", "nat", "-D", "OUTPUT", "-j", chain)
	_ = run("-t", "nat", "-F", chain)
	_ = run("-t", "nat", "-X", chain)
	if chain != "POJUN_TPROXY" {
		_ = run("-t", "nat", "-D", "OUTPUT", "-j", "POJUN_TPROXY")
		_ = run("-t", "nat", "-F", "POJUN_TPROXY")
		_ = run("-t", "nat", "-X", "POJUN_TPROXY")
	}
}

// checkIPTables 确认 iptables 可用且当前权限足够（需要 root/CAP_NET_ADMIN）。
func checkIPTables(netns string) error {
	if err := runIPTables(netns, "-t", "nat", "-L", "OUTPUT", "-n"); err != nil {
		return fmt.Errorf("iptables 不可用（透明 REDIRECT 需要 root/CAP_NET_ADMIN 且安装 iptables）: %w", err)
	}
	return nil
}

func runIPTables(netns string, args ...string) error {
	var cmd *exec.Cmd
	if strings.TrimSpace(netns) != "" {
		full := append([]string{"netns", "exec", netns, "iptables"}, args...)
		cmd = exec.Command("ip", full...)
	} else {
		cmd = exec.Command("iptables", args...)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// netnsSetupScript 生成「把 agent 进程锁进只能走代理的 netns」的完整脚本。
// 原理：为 agent 建独立网络命名空间，其默认路由经 veth 回平台主机；REDIRECT
// 规则经 applyRedirectRules(..., netns) 应用到该命名空间的 OUTPUT 链（即上面
// runIPTables 的 netns 分支），因此该 netns 内任何进程的裸 TCP/DNS 都无法绕开
// 代理链，且不影响平台自身进程。
//
// 使用前提：透明代理三个监听器须绑定 veth 对端 IP（如 ListenSocks5/
// ListenTCP/ListenDNS 都改成 10.99.0.1:port），netns 内进程才能连上它们。
func netnsSetupScript(ns, vethHostIP, vethAgentIP string) string {
	return `# 可选加固：把 agent 进程锁进"只能走代理"的 netns（Linux，root）
set -e
NS=` + shellQuote(ns) + `
HOST_IP=` + shellQuote(vethHostIP) + `
AGENT_IP=` + shellQuote(vethAgentIP) + `
ip netns add "$NS" 2>/dev/null || true
ip link add veth-po0 type veth peer name veth-po1 2>/dev/null || true
ip link set veth-po1 netns "$NS"
ip addr add "$HOST_IP/24" dev veth-po0 2>/dev/null || true
ip netns exec "$NS" ip addr add "$AGENT_IP/24" dev veth-po1 2>/dev/null || true
ip link set veth-po0 up
ip netns exec "$NS" ip link set veth-po1 up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route add default via "$HOST_IP" 2>/dev/null || true
sysctl -w net.ipv4.ip_forward=1
# agent 进程启动方式：
#   ip netns exec "$NS" <cmd>...
`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
