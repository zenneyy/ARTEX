//go:build !linux

package egress

import "net"

// tproxySupported：非 Linux 平台无 SO_ORIGINAL_DST 与 iptables，透明 TCP 转发
// 不可用；整体退化为「本地 SOCKS5 + DNS 转发」模式（见 transparent.go Open）。
const tproxySupported = false

// originalDstIPv4 在非 Linux 平台返回桩错误（透明 TCP 监听不会启动，此路径
// 仅防御性存在）。
func originalDstIPv4(_ net.Conn) (net.IP, int, error) {
	return nil, 0, ErrTransparentTCPNotLinux
}
