package egress

// iptables REDIRECT 规则的生成（跨平台纯函数，可在 Windows 上测试）。
// 规则的实际应用/清理（exec iptables）只在 Linux 上存在（tproxy_linux.go），
// 由 Transparent.Open/Close 在 tproxySupported 守卫下调用。

import (
	"net"
	"net/url"
	"os"
	"strings"
)

const defaultTProxyChain = "ARTEX_TPROXY"

func tproxyChainName() string {
	for _, k := range []string{"ARTEX_TPROXY", "POJUN_TPROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && len(v) <= 28 {
			ok := true
			for _, r := range v {
				if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
					ok = false
					break
				}
			}
			if ok {
				return v
			}
		}
	}
	return defaultTProxyChain
}

// IPTablesRule 是一条 iptables 规则（生成、应用、清理三用）。
type IPTablesRule struct {
	Table string   // nat
	Chain string   // OUTPUT / ARTEX_TPROXY
	Args  []string // 如 {"-p","tcp","-j","REDIRECT","--to-ports","1081"}
}

// buildRedirectRules 生成把裸 TCP 与 UDP/53 强截进透明代理的 nat 规则组。
// 规则落在自建链 ARTEX_TPROXY（可通过 ARTEX_TPROXY 覆盖，不污染 OUTPUT 其余规则），
// 由应用函数插到 OUTPUT 第 1 位（先于 Docker 等自建规则执行）。
//
// 防环设计（三层）：
//  1. 回环与豁免网段 RETURN——平台自身与用户指定的内网目标直连不受影响；
//  2. 上游主机 RETURN——代理链拨号永远打不到自己（上游是字面 IP 时）；
//  3. 兜底：即使规则漏配，透明监听器里的 Drop 环检测也会丢弃指回上游的连接。
func buildRedirectRules(cfg TransparentConfig) []IPTablesRule {
	chain := tproxyChainName()
	rules := []IPTablesRule{
		{Table: "nat", Chain: chain, Args: []string{"-d", "127.0.0.0/8", "-j", "RETURN"}},
	}
	for _, cidr := range cfg.ExcludeCIDRs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		rules = append(rules, IPTablesRule{Table: "nat", Chain: chain, Args: []string{"-d", cidr, "-j", "RETURN"}})
	}
	if ip := upstreamHostIP(cfg.Upstream); ip != nil {
		rules = append(rules, IPTablesRule{Table: "nat", Chain: chain, Args: []string{"-d", ip.String(), "-j", "RETURN"}})
	}
	// 裸 TCP（含 nmap 半连接 SYN）→ 透明 TCP 监听。
	rules = append(rules, IPTablesRule{Table: "nat", Chain: chain, Args: []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", portOf(cfg.ListenTCP)}})
	// DNS（UDP 53）→ 本地 DNS 转发器（转发器再经代理链走 TCP DNS，远端解析）。
	rules = append(rules, IPTablesRule{Table: "nat", Chain: chain, Args: []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", portOf(cfg.ListenDNS)}})
	return rules
}

// portOf 从 host:port 取端口（解析失败返回原串，让 iptables 报出可读错误）。
func portOf(addr string) string {
	_, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return p
}

// upstreamHostIP 从上游配置里取出字面 IP 主机（socks5://10.0.0.1:7890 或
// 裸 10.0.0.1:7890）；域名/关键字（如 "mihomo"）返回 nil——静态规则无法豁免
// 时，防自环交给透明监听器的 Drop 环检测。
func upstreamHostIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	hostPort := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		hostPort = u.Host
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}
