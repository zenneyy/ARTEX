package egress

import (
	"strings"
	"testing"
)

// TestBuildRedirectRules 验证规则生成：回环豁免、私网豁免、上游豁免、
// TCP REDIRECT 到透明监听、UDP/53 REDIRECT 到 DNS 转发。
func TestBuildRedirectRules(t *testing.T) {
	t.Parallel()
	cfg := TransparentConfig{
		ListenTCP:    "127.0.0.1:1081",
		ListenDNS:    "127.0.0.1:1053",
		Upstream:     "socks5://10.20.30.40:7890",
		ExcludeCIDRs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
	}
	rules := buildRedirectRules(cfg.withDefaults())

	has := func(chain string, args ...string) bool {
		for _, r := range rules {
			if r.Table != "nat" || r.Chain != chain {
				continue
			}
			if strings.Join(r.Args, " ") == strings.Join(args, " ") {
				return true
			}
		}
		return false
	}

	if !has("ARTEX_TPROXY", "-d 127.0.0.0/8 -j RETURN") {
		t.Fatalf("缺回环豁免，规则:\n%+v", rules)
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		if !has("ARTEX_TPROXY", "-d "+cidr+" -j RETURN") {
			t.Fatalf("缺豁免网段 %s，规则:\n%+v", cidr, rules)
		}
	}
	if !has("ARTEX_TPROXY", "-d 10.20.30.40 -j RETURN") {
		t.Fatalf("缺上游主机豁免（防自环），规则:\n%+v", rules)
	}
	if !has("ARTEX_TPROXY", "-p tcp -j REDIRECT --to-ports 1081") {
		t.Fatalf("缺 TCP REDIRECT，规则:\n%+v", rules)
	}
	if !has("ARTEX_TPROXY", "-p udp --dport 53 -j REDIRECT --to-ports 1053") {
		t.Fatalf("缺 DNS REDIRECT，规则:\n%+v", rules)
	}
}

func TestBuildRedirectRulesChainEnvFallback(t *testing.T) {
	cfg := TransparentConfig{ListenTCP: "127.0.0.1:1081", ListenDNS: "127.0.0.1:1053"}
	t.Setenv("ARTEX_TPROXY", "")
	t.Setenv("POJUN_TPROXY", "LEGACY_CHAIN")
	if rules := buildRedirectRules(cfg.withDefaults()); rules[0].Chain != "LEGACY_CHAIN" {
		t.Fatalf("expected POJUN_TPROXY fallback, got %q", rules[0].Chain)
	}
	t.Setenv("ARTEX_TPROXY", "CUSTOM_ARTEX")
	if rules := buildRedirectRules(cfg.withDefaults()); rules[0].Chain != "CUSTOM_ARTEX" {
		t.Fatalf("expected ARTEX_TPROXY override, got %q", rules[0].Chain)
	}
}

// TestBuildRedirectRulesUpstreamDomainNoExemption 上游是域名时无法静态生成
// 主机豁免（防自环交给透明监听器的 Drop 环检测）。
func TestBuildRedirectRulesUpstreamDomainNoExemption(t *testing.T) {
	t.Parallel()
	cfg := TransparentConfig{
		ListenTCP: "127.0.0.1:1081",
		ListenDNS: "127.0.0.1:1053",
		Upstream:  "socks5://proxy.example.com:7890",
	}
	rules := buildRedirectRules(cfg.withDefaults())
	for _, r := range rules {
		if strings.Contains(strings.Join(r.Args, " "), "proxy.example.com") {
			t.Fatal("域名上游不应生成静态主机豁免")
		}
	}
}

func TestNetnsSetupScriptShellSafe(t *testing.T) {
	t.Parallel()
	script := netnsSetupScript("pojun-agent", "10.99.0.1", "10.99.0.2")
	for _, want := range []string{
		"NS='pojun-agent'",
		`ip netns add "$NS"`,
		"HOST_IP='10.99.0.1'",
		"ip addr add \"$HOST_IP/24\" dev veth-po0",
		"ip route add default via \"$HOST_IP\"",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("脚本缺少 %q:\n%s", want, script)
		}
	}
}
