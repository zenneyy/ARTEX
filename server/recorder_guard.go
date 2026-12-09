package server

// 录制代理自环防护（移植内部 565570fe）：代理池条目/全局代理/mihomo 端口如果
// 指向录制代理自身，会形成「录制代理 → 自己」的请求回环，表现为 502 / 录不到
// 流量。保存与启动两条路径都拒绝这种配置。

import (
	"net"
	"net/url"
	"strings"
)

// proxyHostPort 把代理地址归一成「小写主机:端口」，裸 host:port 按 http 补全。
// 只用于「是否指向录制代理自身」的比较，不做完整校验。
func proxyHostPort(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		host = "127.0.0.1"
	} else if host == "localhost" {
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h", "socks4", "socks4a", "socks":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), true
}

// sameProxyEndpoint 判断 a、b 是否指向同一个本机回环 host:port。
// 录制代理由本机回环监听；把池条目或全局代理指到它自己会形成请求回环
// （录制代理 → 自己），表现为 502 / 录不到流量。
func sameProxyEndpoint(a, b string) bool {
	ha, oka := proxyHostPort(a)
	hb, okb := proxyHostPort(b)
	if !oka || !okb || ha != hb {
		return false
	}
	host, _, err := net.SplitHostPort(ha)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// proxyLoopsToRecorder reports whether raw points at the recording proxy itself.
func (s *Server) proxyLoopsToRecorder(raw string) bool {
	if s == nil || s.m == nil {
		return false
	}
	rec := s.m.RecorderAddr()
	return rec != "" && sameProxyEndpoint(raw, rec)
}
