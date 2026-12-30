package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func effectiveProxyForRecon(explicitProxy string) string {
	if p := strings.TrimSpace(explicitProxy); p != "" {
		return p
	}
	for _, k := range []string{"ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "all_proxy", "https_proxy", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func newProxiedDNSResolver(explicitProxy string, perQueryTimeout time.Duration) *net.Resolver {
	rawProxy := effectiveProxyForRecon(explicitProxy)
	if rawProxy == "" {
		return net.DefaultResolver
	}
	if !strings.Contains(rawProxy, "://") {
		rawProxy = "http://" + rawProxy
	}
	pu, proxyHostPort, _, err := resolveProxyAllowEndpoints(rawProxy)
	if err != nil || pu == nil || proxyHostPort == "" {
		return net.DefaultResolver
	}
	dnsTarget := strings.TrimSpace(os.Getenv("ARTEX_REMOTE_DNS"))
	if dnsTarget == "" {
		if snap := config.Snapshot(); snap != nil {
			dnsTarget = strings.TrimSpace(snap.Config.Egress.Transparent.RemoteDNS)
		}
	}
	if dnsTarget == "" {
		dnsTarget = "1.1.1.1:53"
	}
	if _, _, serr := net.SplitHostPort(dnsTarget); serr != nil {
		dnsTarget = net.JoinHostPort(dnsTarget, "53")
	}
	dnsHost, dnsPortStr, _ := net.SplitHostPort(dnsTarget)
	dnsPortNum, _ := strconv.Atoi(dnsPortStr)
	if dnsPortNum <= 0 || dnsPortNum > 65535 {
		dnsPortNum = 53
	}
	if perQueryTimeout <= 0 {
		perQueryTimeout = 4 * time.Second
	}
	scheme := strings.ToLower(pu.Scheme)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: perQueryTimeout}
			conn, derr := dialer.DialContext(dctx, "tcp", proxyHostPort)
			if derr != nil {
				return nil, derr
			}
			if dl, ok := dctx.Deadline(); ok {
				_ = conn.SetDeadline(dl)
			} else {
				_ = conn.SetDeadline(time.Now().Add(perQueryTimeout))
			}
			switch scheme {
			case "socks5", "socks5h":
				if serr := dialSOCKS5Tunnel(conn, dnsHost, uint16(dnsPortNum), pu.User); serr != nil {
					_ = conn.Close()
					return nil, serr
				}
				return conn, nil
			case "http", "https":
				var hdr strings.Builder
				fmt.Fprintf(&hdr, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", dnsTarget, dnsTarget)
				if pu.User != nil {
					pw, _ := pu.User.Password()
					cred := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pw))
					fmt.Fprintf(&hdr, "Proxy-Authorization: Basic %s\r\n", cred)
				}
				hdr.WriteString("\r\n")
				if _, werr := io.WriteString(conn, hdr.String()); werr != nil {
					_ = conn.Close()
					return nil, werr
				}
				br := bufio.NewReader(conn)
				statusLine, rerr := br.ReadString('\n')
				if rerr != nil || !strings.Contains(statusLine, " 200") {
					_ = conn.Close()
					return nil, fmt.Errorf("HTTP CONNECT DNS tunnel failed: %v (%s)", rerr, strings.TrimSpace(statusLine))
				}
				for {
					ln, lerr := br.ReadString('\n')
					if lerr != nil || ln == "\r\n" || ln == "\n" {
						break
					}
				}
				return conn, nil
			default:
				_ = conn.Close()
				return nil, fmt.Errorf("unsupported DNS proxy scheme %q", scheme)
			}
		},
	}
}

// 1. tls_inspect — Scoped TLS Certificate, SANs, Cipher & ALPN Inspector
func (t *ToolSet) tlsInspect() actool.CoreTool {
	return readTool(
		"tls_inspect",
		"【作用域受控 TLS/SAN 证书与协议勘测】对目标 host:port 或 HTTPS URL 发起安全 TLS 握手，提取证书 Subject/Issuer/有效期/DNS SANs（自动发现同域子域名 SANs）、ALPN（h2/http/1.1/grpc）、TLS 版本及弱加密套件提示。严格受 checkTaskScope 与 SSRF IP 策略约束。",
		obj(map[string]any{
			"target":               str("目标 URL 或 host[:port]（如 https://api.target.com 或 target.com:8443）"),
			"server_name":          str("可选：自定义 SNI ServerName"),
			"insecure_skip_verify": boolp("可选：跳过证书链校验以便分析自签名/过期证书（默认 true）"),
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target             string `json:"target"`
				ServerName         string `json:"server_name"`
				InsecureSkipVerify *bool  `json:"insecure_skip_verify"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			host, port, probeURL, err := parseNetworkTarget(a.Target, "443")
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			relSlot, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, probeURL)
			if pErr != nil {
				return toolError("【范围安全拦截】" + pErr.Error()), nil
			}
			defer relSlot()
			if err := verifyProxiedTargetIPs(ctx, t.taskID, probeURL); err != nil {
				return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
			}

			sni := strings.TrimSpace(a.ServerName)
			if sni == "" {
				sni = host
			}
			skipVerify := true
			if a.InsecureSkipVerify != nil {
				skipVerify = *a.InsecureSkipVerify
			}
			dialer, _, _, derr := newScopeControlledDialer(t.taskID, t.scaledExecTimeout(ctx, 8*time.Second), t.egressProxy)
			if derr != nil || dialer == nil {
				return toolErrorf("安全拨号器初始化失败 (fail-closed): %v", derr), nil
			}
			prof := opsec.ActiveProfileForTarget(t.taskID, host)
			tlsCfg := opsec.TLSConfigForProfile(prof, skipVerify)
			tlsCfg.ServerName = sni
			tlsCfg.NextProtos = []string{"h2", "http/1.1", "h3"}
			tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
			rawConn, err := tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
			if err != nil {
				fc := ClassifyFailure(0, nil, err.Error())
				if fc.Class == FailNone {
					fc = FailureClassification{Class: FailNetworkTimeout, Directive: "TLS handshake failed on " + host + ":" + port + "; consider proxy rotation or HTTP fallback."}
				}
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host: host, EndpointPattern: port, ToolName: "tls_inspect", Class: fc.Class, Success: false, Directive: fc.Directive, ErrorSample: err.Error(),
				})
				return toolErrorf("TLS 握手失败: %v", err), nil
			}
			conn := rawConn.(*tls.Conn)
			defer conn.Close()

			st := conn.ConnectionState()
			sans := []string{}
			wildcardSANs := []string{}
			sanSeen := map[string]bool{}
			var subject, issuer, notBefore, notAfter, sigAlg string
			expired := false
			for ci, cert := range st.PeerCertificates {
				if ci == 0 {
					subject = cert.Subject.String()
					issuer = cert.Issuer.String()
					notBefore = cert.NotBefore.UTC().Format(time.RFC3339)
					notAfter = cert.NotAfter.UTC().Format(time.RFC3339)
					sigAlg = cert.SignatureAlgorithm.String()
					expired = time.Now().After(cert.NotAfter)
				}
				for _, d := range cert.DNSNames {
					if d == "" || sanSeen[d] {
						continue
					}
					sanSeen[d] = true
					sans = append(sans, d)
					if strings.HasPrefix(d, "*.") {
						wildcardSANs = append(wildcardSANs, d)
					}
				}
			}

			inScopeSANs := []string{}
			for _, san := range sans {
				if san == "" || strings.Contains(san, "*") {
					continue
				}
				if ok, _ := t.checkTaskScope("https://" + san); ok {
					inScopeSANs = append(inScopeSANs, san)
					if t.as != nil {
						_, _ = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
							Domain:      san,
							RecordType:  "TLS_SAN",
							RecordValue: []string{issuer},
							TaskID:      t.taskID,
						})
					}
				}
			}

			return jsonResult(map[string]any{
				"target":        net.JoinHostPort(host, port),
				"tls_version":   tls.VersionName(st.Version),
				"cipher_suite":  tls.CipherSuiteName(st.CipherSuite),
				"alpn":          st.NegotiatedProtocol,
				"subject":       subject,
				"issuer":        issuer,
				"sig_alg":       sigAlg,
				"not_before":    notBefore,
				"not_after":     notAfter,
				"expired":       expired,
				"cert_chain":    len(st.PeerCertificates),
				"dns_sans":      sans,
				"wildcard_sans": wildcardSANs,
				"in_scope_sans": inScopeSANs,
			})
		},
	)
}

// 2. dns_enum — Scoped DNS Record & Subdomain Takeover Cue Enumerator
func (t *ToolSet) dnsEnum() actool.CoreTool {
	return readTool(
		"dns_enum",
		"【作用域受控 DNS 解析与接管线索检测】查询授权域名的 A/AAAA/CNAME/MX/TXT/NS/DMARC 记录，检测悬空 CNAME 接管风险，并支持带词表受控枚举同域子域名（结果自动入库 AssetStore）。",
		obj(map[string]any{
			"domain":        str("授权目标域名（如 target.com 或 api.target.com）"),
			"subdomains":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待探测子域前缀列表（如 [\"dev\",\"staging\",\"admin\",\"internal\"]）；未提供且未传 wordlist_path 时自动回退内置高频子域前缀词表"},
			"wordlist_path": str("可选：自定义子域前缀词表文件路径（位于任务工作目录内，每行一个前缀）；省略时自动使用内置子域前缀词表"),
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain       string   `json:"domain"`
				Subdomains   []string `json:"subdomains"`
				WordlistPath string   `json:"wordlist_path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			domain := strings.TrimSpace(strings.TrimSuffix(a.Domain, "."))
			if domain == "" {
				return toolError("domain 必填"), nil
			}
			if strings.Contains(domain, "://") {
				if u, perr := url.Parse(domain); perr == nil && u.Hostname() != "" {
					domain = u.Hostname()
				}
			}
			relSlot, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, "https://"+domain)
			if pErr != nil {
				return toolError("【范围安全拦截】" + pErr.Error()), nil
			}
			defer relSlot()

			perQueryTimeout := t.scaledExecTimeout(ctx, 4*time.Second)
			if perQueryTimeout <= 0 {
				perQueryTimeout = 4 * time.Second
			}
			r := newProxiedDNSResolver(t.egressProxy, perQueryTimeout)
			allowInternal := config.AllowInternalTargets() || TaskScopedBountyPolicy(t.taskID).AllowPrivateLab

			var ipv4, ipv6, mxs, txts, nss []string
			qCtx0, qCancel0 := context.WithTimeout(ctx, perQueryTimeout)
			ips, err := r.LookupIPAddr(qCtx0, domain)
			qCancel0()
			if err == nil {
				for _, ip := range ips {
					if ip.IP.To4() != nil {
						ipv4 = append(ipv4, ip.IP.String())
					} else {
						ipv6 = append(ipv6, ip.IP.String())
					}
					if t.as != nil &&
						(allowInternal || (!ip.IP.IsLoopback() && !ip.IP.IsPrivate())) &&
						!ip.IP.IsLinkLocalUnicast() && !ip.IP.IsLinkLocalMulticast() && !ip.IP.IsUnspecified() {
						_, _ = t.as.UpsertIP(db.UpsertIPReq{IP: ip.IP.String(), BoundDomains: []string{domain}, TaskID: t.taskID})
					}
				}
			}
			qCtxC, qCancelC := context.WithTimeout(ctx, perQueryTimeout)
			cname, _ := r.LookupCNAME(qCtxC, domain)
			qCancelC()
			cname = strings.TrimSuffix(cname, ".")
			qCtxM, qCancelM := context.WithTimeout(ctx, perQueryTimeout)
			if recs, err := r.LookupMX(qCtxM, domain); err == nil {
				for _, mx := range recs {
					mxs = append(mxs, fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
				}
			}
			qCancelM()
			qCtxT, qCancelT := context.WithTimeout(ctx, perQueryTimeout)
			if ts, err := r.LookupTXT(qCtxT, domain); err == nil {
				txts = append(txts, ts...)
			}
			qCancelT()
			qCtxD, qCancelD := context.WithTimeout(ctx, perQueryTimeout)
			if dmarc, err := r.LookupTXT(qCtxD, "_dmarc."+domain); err == nil {
				for _, d := range dmarc {
					txts = append(txts, "DMARC: "+d)
				}
			}
			qCancelD()
			qCtxN, qCancelN := context.WithTimeout(ctx, perQueryTimeout)
			if nrec, err := r.LookupNS(qCtxN, domain); err == nil {
				for _, n := range nrec {
					nss = append(nss, strings.TrimSuffix(n.Host, "."))
				}
			}
			qCancelN()

			danglingCue := ""
			if cname != "" && cname != domain && len(ipv4) == 0 && len(ipv6) == 0 {
				danglingCue = fmt.Sprintf("CNAME -> %s 解析无 A/AAAA 记录，存在潜在子域接管风险", cname)
			}

			// Wildcard canary + SRV + reverse PTR enrichment (each with isolated per-query timeout)
			wildcardIPs := map[string]bool{}
			qCtxW, qCancelW := context.WithTimeout(ctx, perQueryTimeout)
			if wips, werr := r.LookupHost(qCtxW, "artex-wildcard-canary-9482."+domain); werr == nil {
				for _, wip := range wips {
					wildcardIPs[wip] = true
				}
			}
			qCancelW()
			srvRecords := []string{}
			for _, svc := range []string{"_http._tcp", "_https._tcp", "_grpc._tcp", "_ldap._tcp", "_sip._tcp"} {
				if ctx.Err() != nil {
					break
				}
				qCtxS, qCancelS := context.WithTimeout(ctx, perQueryTimeout)
				if _, addrs, serr := r.LookupSRV(qCtxS, "", "", svc+"."+domain); serr == nil {
					for _, sr := range addrs {
						srvRecords = append(srvRecords, fmt.Sprintf("%s -> %s:%d", svc, strings.TrimSuffix(sr.Target, "."), sr.Port))
					}
				}
				qCancelS()
			}
			ptrRecords := []string{}
			for _, ipStr := range ipv4 {
				if ctx.Err() != nil {
					break
				}
				qCtxP, qCancelP := context.WithTimeout(ctx, perQueryTimeout)
				if names, perr := r.LookupAddr(qCtxP, ipStr); perr == nil && len(names) > 0 {
					ptrRecords = append(ptrRecords, ipStr+" -> "+strings.TrimSuffix(names[0], "."))
				}
				qCancelP()
			}

			subdomains := a.Subdomains
			wordlistSource := "inline"
			if len(subdomains) == 0 && strings.TrimSpace(a.WordlistPath) != "" {
				wlPath, wlErr := resolveConfinedTaskPath(ctx, t.runDir, a.WordlistPath, false)
				if wlErr != nil {
					return toolError("【路径安全拦截】" + wlErr.Error()), nil
				}
				rawWL, rErr := os.ReadFile(wlPath)
				if rErr != nil {
					return toolErrorf("读取自定义子域词表失败: %v", rErr), nil
				}
				for _, line := range strings.Split(string(rawWL), "\n") {
					ln := strings.TrimSpace(line)
					if ln == "" || strings.HasPrefix(ln, "#") {
						continue
					}
					subdomains = append(subdomains, ln)
					if len(subdomains) >= 500 {
						break
					}
				}
				wordlistSource = "custom_file"
			}
			if len(subdomains) == 0 {
				subdomains = defaultSubdomainWordlist()
				wordlistSource = "builtin_fallback"
			}
			resolvedSubs := []map[string]any{}
			var subMu sync.Mutex
			sem := make(chan struct{}, 24)
			var wg sync.WaitGroup
			for i, sub := range subdomains {
				if i >= 500 || ctx.Err() != nil {
					break
				}
				sub = strings.Trim(strings.TrimSpace(sub), ".")
				if sub == "" {
					continue
				}
				fqdn := sub
				if !strings.HasSuffix(fqdn, "."+domain) && fqdn != domain {
					fqdn = sub + "." + domain
				}
				if ok, _ := t.checkTaskScope("https://" + fqdn); !ok {
					continue
				}
				wg.Add(1)
				go func(targetFQDN string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					qCtxSub, qCancelSub := context.WithTimeout(ctx, perQueryTimeout)
					ips, err := r.LookupHost(qCtxSub, targetFQDN)
					qCancelSub()
					if err != nil || len(ips) == 0 {
						return
					}
					if len(wildcardIPs) > 0 {
						allWild := true
						for _, ip := range ips {
							if !wildcardIPs[ip] {
								allWild = false
								break
							}
						}
						if allWild {
							return
						}
					}
					subMu.Lock()
					resolvedSubs = append(resolvedSubs, map[string]any{"domain": targetFQDN, "ips": ips})
					subMu.Unlock()
					if t.as != nil {
						_, _ = t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: targetFQDN, RecordType: "A", RecordValue: ips, TaskID: t.taskID})
					}
				}(fqdn)
			}
			wg.Wait()

			return jsonResult(map[string]any{
				"domain":              domain,
				"ipv4":                ipv4,
				"ipv6":                ipv6,
				"cname":               cname,
				"mx":                  mxs,
				"txt":                 txts,
				"ns":                  nss,
				"srv":                 srvRecords,
				"ptr":                 ptrRecords,
				"wildcard_detected":   len(wildcardIPs) > 0,
				"dangling_cname_cue":  danglingCue,
				"wordlist_source":     wordlistSource,
				"probed_subdomains":   min(len(subdomains), 500),
				"resolved_subdomains": resolvedSubs,
			})
		},
	)
}

// 3. vhost_probe — Scoped Virtual-Host Differential Prober
func (t *ToolSet) vhostProbe() actool.CoreTool {
	return writeTool(
		"vhost_probe",
		"【作用域受控虚拟主机探测】向目标 URL 发送不同 Host 头（vhost 候选）并与基线状态码/长度/正文哈希差分对比，发现隐藏内部后台、staging 站点与域前置（Domain Fronting）虚拟主机。",
		obj(map[string]any{
			"url":      str("目标 HTTP(S) URL"),
			"vhosts":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待探测 Host 头列表（省略时自动使用内置高危 vhost 字典）"},
			"insecure": boolp("可选：跳过 TLS 校验"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string   `json:"url"`
				Vhosts   []string `json:"vhosts"`
				Insecure bool     `json:"insecure"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if allowed, reason := t.authorizeWebTarget(ctx, a.URL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}
			if err := verifyProxiedTargetIPs(ctx, t.taskID, a.URL); err != nil {
				return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
			}
			cli, err := t.buildHTTPClient(nil, false, a.Insecure, 10*time.Second)
			if err != nil {
				return toolErrorf("构建 HTTP 客户端失败: %v", err), nil
			}
			prof := opsec.ActiveProfileForTarget(t.taskID, hostOfURL(a.URL))
			var sniMu sync.Mutex
			sniClients := make(map[string]*http.Client)
			sniTransports := make([]*http.Transport, 0)
			defer func() {
				for _, tr := range sniTransports {
					tr.CloseIdleConnections()
				}
			}()
			getSNIClient := func(hostHdr string) *http.Client {
				sniMu.Lock()
				defer sniMu.Unlock()
				if c, ok := sniClients[hostHdr]; ok {
					return c
				}
				tr := unwrapHTTPTransport(cli.Transport)
				if tr == nil {
					return cli
				}
				trCopy := tr.Clone()
				var rootCAs = tr.TLSClientConfig
				tlsCfg := opsec.TLSConfigForProfile(prof, a.Insecure)
				if rootCAs != nil && rootCAs.RootCAs != nil {
					tlsCfg.RootCAs = rootCAs.RootCAs
				}
				tlsCfg.ServerName = hostHdr
				trCopy.TLSClientConfig = tlsCfg
				sniTransports = append(sniTransports, trCopy)
				ua := prof.UserAgent
				if ua == "" {
					ua = opsec.DefaultUserAgent
				}
				sniCli := &http.Client{
					Transport:     opsec.WrapBrowserHeaders(trCopy, ua),
					Timeout:       cli.Timeout,
					CheckRedirect: cli.CheckRedirect,
				}
				sniClients[hostHdr] = sniCli
				return sniCli
			}

			probeWithHost := func(hostHdr string) (int, int, string, error) {
				relSlot, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, a.URL)
				if pErr != nil {
					return 0, 0, "", pErr
				}
				defer relSlot()
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
				if rerr != nil {
					return 0, 0, "", rerr
				}
				for hk, hvals := range opsec.BrowserHeadersForProfile(prof) {
					if req.Header.Get(hk) == "" && len(hvals) > 0 {
						req.Header.Set(hk, hvals[0])
					}
				}
				if hostHdr != "" {
					req.Host = hostHdr
					// On HTTPS targets, use a pooled SNI-matching client so TLS-routed vhosts differ accurately
					if strings.HasPrefix(strings.ToLower(a.URL), "https://") {
						sniCli := getSNIClient(hostHdr)
						resp, derr := sniCli.Do(req)
						if derr != nil {
							return 0, 0, "", derr
						}
						b, _, _ := readBoundedHTTPBody(resp, 32768, 200*time.Millisecond)
						_ = resp.Body.Close()
						sum := sha256.Sum256(b)
						return resp.StatusCode, len(b), hex.EncodeToString(sum[:8]), nil
					}
				}
				resp, derr := cli.Do(req)
				if derr != nil {
					return 0, 0, "", derr
				}
				b, _, _ := readBoundedHTTPBody(resp, 32768, 200*time.Millisecond)
				_ = resp.Body.Close()
				sum := sha256.Sum256(b)
				return resp.StatusCode, len(b), hex.EncodeToString(sum[:8]), nil
			}

			baseSt, baseLen, baseHash, berr := probeWithHost("")
			if berr != nil {
				return toolErrorf("基线探测失败: %v", berr), nil
			}
			noiseHost := "artex-nonexistent-vhost-9182." + hostOfURL(a.URL)
			noiseSt, noiseLen, noiseHash, _ := probeWithHost(noiseHost)

			vhosts := a.Vhosts
			if len(vhosts) == 0 {
				baseHost := hostOfURL(a.URL)
				vhosts = defaultVhostWordlist(baseHost)
			}
			var hits []map[string]any
			var hitsMu sync.Mutex
			vhSem := make(chan struct{}, 24)
			var vhWg sync.WaitGroup
			for i, rawVH := range vhosts {
				if i >= 200 {
					break
				}
				vh := strings.TrimSpace(rawVH)
				if vh == "" {
					continue
				}
				vhWg.Add(1)
				go func(targetHost string) {
					defer vhWg.Done()
					vhSem <- struct{}{}
					defer func() { <-vhSem }()
					st, blen, bhash, perr := probeWithHost(targetHost)
					if perr != nil {
						return
					}
					diffBase := st != baseSt || bhash != baseHash || absDiff(blen, baseLen) > 128
					diffNoise := noiseSt == 0 || st != noiseSt || bhash != noiseHash || absDiff(blen, noiseLen) > 128
					if diffBase && diffNoise {
						hitsMu.Lock()
						hits = append(hits, map[string]any{
							"vhost":  targetHost,
							"status": st,
							"length": blen,
							"hash":   bhash,
						})
						hitsMu.Unlock()
						if u, uerr := url.Parse(a.URL); uerr == nil {
							u.Host = targetHost
							t.ingestDiscoveredEndpoint(ctx, u.String(), http.MethodGet, "vhost_probe", nil, false, "")
						}
					}
				}(vh)
			}
			vhWg.Wait()

			return jsonResult(map[string]any{
				"url":             a.URL,
				"baseline_status": baseSt,
				"baseline_length": baseLen,
				"noise_status":    noiseSt,
				"hits":            hits,
			})
		},
	)
}

// 4. service_fingerprint — Scoped Port/Service Banner Fingerprinter & Auto-CVE Linker
func (t *ToolSet) serviceFingerprint() actool.CoreTool {
	return writeTool(
		"service_fingerprint",
		"【作用域受控端口/非HTTP服务指纹与自动 CVE 关联】对授权目标主机端口运行 nmap 服务版本识别（若环境可用）与原生 TCP/Redis/Docker/K8s/PostgreSQL/MySQL/MongoDB/SSH Banner 探测，自动写入 CRSRuntime.RecordTechFingerprint 并触发 vulnintel CVE 联动。",
		obj(map[string]any{
			"host":        str("目标主机名、IP 或 CIDR 网段（如 10.0.0.0/24；单次上限 64 主机，须通过 checkTaskScope 检验）"),
			"ports":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "待探测端口列表（如 [22,80,443,6379,2375,6443,9200,5432,3306]）"},
			"port_offset": map[string]any{"type": "integer", "description": "可选：端口分页偏移（按高危暴露面排序；has_more=true 时续扫，默认 0）"},
			"max_ports":   map[string]any{"type": "integer", "description": "可选：单批扫描端口数上限（默认 256）"},
			"use_nmap":    boolp("是否在 nmap 可用时调用 `nmap -sV -Pn -T4` 深度探测（默认 true）"),
			"udp_probe":   boolp("可选：额外对开放 UDP 高危协议 (53/DNS, 69/TFTP, 123/NTP, 161/SNMP, 1900/SSDP) 探测 Banner（默认 true）"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host       string `json:"host"`
				Ports      []int  `json:"ports"`
				PortOffset int    `json:"port_offset"`
				MaxPorts   int    `json:"max_ports"`
				UseNmap    *bool  `json:"use_nmap"`
				UDPProbe   *bool  `json:"udp_probe"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			isDryRun := t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun
			if isDryRun && ((a.UseNmap != nil && *a.UseNmap) || (a.UDPProbe != nil && *a.UDPProbe)) {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止主动 nmap/UDP 探测，仅允许被动 TLS 证书/Banner/HTTP Header 检视"), nil
			}
			if strings.HasPrefix(strings.TrimSpace(a.Host), "-") || strings.ContainsAny(a.Host, "\r\n\t \x00") {
				return toolError("【参数安全拦截】host 包含非法字符或前导 '-'"), nil
			}
			targetHosts, cidrErr := expandTargetHostsBounded(a.Host, 64)
			if cidrErr != nil {
				return toolErrorf("%v", cidrErr), nil
			}
			host := targetHosts[0]
			authorizedHosts := make([]string, 0, len(targetHosts))
			var holdRel func()
			for _, h := range targetHosts {
				if strings.HasPrefix(h, "-") {
					continue
				}
				probeURL := "https://" + net.JoinHostPort(h, "443")
				if strings.Contains(a.Host, "://") {
					_, _, u, _ := parseNetworkTarget(a.Host, "80")
					if u != "" {
						probeURL = u
					}
				}
				preCtx := ctx
				if holdRel != nil {
					preCtx = WithProgramSlotHeld(ctx)
				}
				rel, pErr := t.preflightProgramHTTP(preCtx, http.MethodGet, probeURL)
				if pErr != nil {
					if len(targetHosts) == 1 {
						if holdRel != nil {
							holdRel()
						}
						return toolError("【范围安全拦截】" + pErr.Error()), nil
					}
					continue
				}
				if holdRel == nil {
					holdRel = rel
				} else {
					rel()
				}
				if err := verifyProxiedTargetIPs(ctx, t.taskID, probeURL); err != nil {
					if len(targetHosts) == 1 {
						if holdRel != nil {
							holdRel()
						}
						return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
					}
					continue
				}
				authorizedHosts = append(authorizedHosts, h)
			}
			if holdRel != nil {
				defer holdRel()
			}
			if len(authorizedHosts) == 0 {
				return toolError("【范围安全拦截】无合法且授权的目标主机"), nil
			}
			ports := a.Ports
			if len(ports) == 0 {
				if isDryRun {
					ports = []int{21, 22, 25, 80, 443, 6443, 8000, 8080, 8443}
				} else {
					ports = []int{
						21, 22, 23, 25, 53, 80, 111, 135, 139, 389, 443, 445, 465, 512, 636, 873, 993, 995, 1080,
						1433, 1521, 2049, 2181, 2375, 2379, 3000, 3306, 3389, 4000, 5000, 5432,
						5672, 5900, 5984, 6379, 6443, 7001, 8000, 8009, 8080, 8443, 8888, 9000,
						9090, 9200, 9300, 10250, 11211, 27017,
					}
				}
			}
			validPorts, totalPorts, nextOffset, hasMore := prioritizeAndPaginatePorts(ports, a.PortOffset, a.MaxPorts)
			var portStrs []string
			for _, p := range validPorts {
				portStrs = append(portStrs, strconv.Itoa(p))
			}
			if len(portStrs) == 0 {
				return toolError("无有效端口号"), nil
			}

			var services []map[string]any
			var fps []CRSTechFingerprint

			tryNmap := !isDryRun
			if !isDryRun && a.UseNmap != nil {
				tryNmap = *a.UseNmap
			}
			nmapSkippedReason := ""
			if isDryRun {
				nmapSkippedReason = "dry-run mode disables active nmap probing; running passive TLS/banner/header inspection"
			}
			if tryNmap && len(authorizedHosts) == 1 {
				if sErr := t.checkProgramScannerAllowed("nmap"); sErr != nil {
					if a.UseNmap != nil && *a.UseNmap {
						return toolError("【Program Profile 拦截】" + sErr.Error()), nil
					}
					nmapSkippedReason = sErr.Error()
					tryNmap = false
				}
			}
			if tryNmap && len(authorizedHosts) == 1 {
				if nmapPath, nerr := exec.LookPath("nmap"); nerr == nil && nmapPath != "" {
					workDir := ""
					if strings.TrimSpace(t.runDir) != "" {
						workDir = filepath.Clean(t.runDir)
					}
					if res, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
						Program:    nmapPath,
						Args:       []string{"-sV", "-Pn", "-T4", "--version-light", "-p", strings.Join(portStrs, ","), "-oX", "-", "--", host},
						WorkingDir: workDir,
						Env:        workerBashEnv(t.taskID, t.egressProxy, t.egressCA),
						Timeout:    t.scaledExecTimeout(ctx, 45*time.Second),
					}); err == nil && res.ExitCode == 0 {
						parsedSvcs := parseNmapXMLServices([]byte(res.Output))
						for _, ps := range parsedSvcs {
							ps["host"] = host
							services = append(services, ps)
							portInt, _ := ps["port"].(int)
							tech, _ := ps["product"].(string)
							if tech == "" {
								tech, _ = ps["service"].(string)
							}
							ver, _ := ps["version"].(string)
							fp := CRSTechFingerprint{Target: host, Tech: tech, Version: ver, Port: portInt, Proto: fmt.Sprintf("%v", ps["service"])}
							fps = append(fps, fp)
							if rt := t.CRSRuntime(); rt != nil {
								rt.RecordTechFingerprint(fp)
							}
						}
					}
				}
			}

			// Concurrent Go TCP + TLS banner scan across all authorized hosts (including CIDR targets)
			if len(services) == 0 {
				var svcMu sync.Mutex
				pSem := make(chan struct{}, 24)
				var pWg sync.WaitGroup
				for _, tgtHost := range authorizedHosts {
					if ctx.Err() != nil {
						break
					}
					for _, ps := range portStrs {
						if ctx.Err() != nil {
							break
						}
						pnum, _ := strconv.Atoi(ps)
						pWg.Add(1)
						go func(hTarget string, portNum int) {
							defer pWg.Done()
							pSem <- struct{}{}
							defer func() { <-pSem }()
							if svc, prod, banner := probeTCPServiceBannerWithMode(ctx, t.taskID, t.egressProxy, hTarget, portNum, isDryRun); svc != "" {
								if fb := EffectiveMaxFieldBytes(); fb > 0 && len(banner) > fb {
									banner = truncateUTF8Bytes(banner, fb)
								}
								ver := extractBannerVersion(banner)
								svcMu.Lock()
								services = append(services, map[string]any{"host": hTarget, "port": portNum, "proto": "tcp", "service": svc, "product": prod, "version": ver, "banner": banner})
								fp := CRSTechFingerprint{Target: hTarget, Tech: prod, Version: ver, Port: portNum, Proto: svc}
								fps = append(fps, fp)
								svcMu.Unlock()
								if rt := t.CRSRuntime(); rt != nil {
									rt.RecordTechFingerprint(fp)
								}
							}
						}(tgtHost, pnum)
					}
				}
				pWg.Wait()
			}

			tryUDP := !isDryRun
			if !isDryRun && a.UDPProbe != nil {
				tryUDP = *a.UDPProbe
			}
			if tryUDP {
				var udpMu sync.Mutex
				uSem := make(chan struct{}, 16)
				var uWg sync.WaitGroup
				udpPorts := []int{53, 69, 123, 161, 1900}
				for _, tgtHost := range authorizedHosts {
					if ctx.Err() != nil {
						break
					}
					for _, up := range udpPorts {
						if ctx.Err() != nil {
							break
						}
						uWg.Add(1)
						go func(hTarget string, uPort int) {
							defer uWg.Done()
							uSem <- struct{}{}
							defer func() { <-uSem }()
							if svc, prod, banner := probeUDPServiceBannerWithTaskCtx(ctx, t.taskID, t.egressProxy, hTarget, uPort); svc != "" {
								if fb := EffectiveMaxFieldBytes(); fb > 0 && len(banner) > fb {
									banner = truncateUTF8Bytes(banner, fb)
								}
								udpMu.Lock()
								services = append(services, map[string]any{"host": hTarget, "port": uPort, "proto": "udp", "service": svc, "product": prod, "banner": banner})
								fp := CRSTechFingerprint{Target: hTarget, Tech: prod, Port: uPort, Proto: svc}
								fps = append(fps, fp)
								udpMu.Unlock()
								if rt := t.CRSRuntime(); rt != nil {
									rt.RecordTechFingerprint(fp)
								}
							}
						}(tgtHost, up)
					}
				}
				uWg.Wait()
			}

			cues := correlateTechPriorities(fps)
			if len(services) == 0 && len(portStrs) > 0 && t.taskID > 0 {
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host:        host,
					ToolName:    "service_fingerprint",
					Class:       FailNetworkTimeout,
					Success:     false,
					Directive:   fmt.Sprintf("service_fingerprint detected 0 open ports across %d probed ports on %s; verify firewall filtering or rotate egress.", len(portStrs), host),
					ErrorSample: "0 open ports in TCP banner batch",
				})
			} else if len(services) > 0 && t.taskID > 0 {
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host:      host,
					ToolName:  "service_fingerprint",
					Class:     FailNetworkTimeout,
					Success:   true,
					Technique: fmt.Sprintf("open_services_%d", len(services)),
				})
			}
			resOut := map[string]any{
				"host":               host,
				"dry_run_passive":    isDryRun,
				"services":           services,
				"tech_cues_and_cves": cues,
				"scanned_ports":      len(portStrs),
				"total_ports":        totalPorts,
				"port_offset":        max(0, a.PortOffset),
				"next_port_offset":   nextOffset,
				"has_more":           hasMore,
			}
			if nmapSkippedReason != "" {
				resOut["nmap_skipped_reason"] = nmapSkippedReason
			}
			return jsonResult(resOut)
		},
	)
}

func prioritizeAndPaginatePorts(raw []int, offset, maxPorts int) (window []int, total, nextOffset int, hasMore bool) {
	highRisk := map[int]int{
		6443: 100, 2379: 99, 2375: 98, 10250: 97, 7001: 96, 8009: 95,
		6379: 94, 9200: 93, 9300: 92, 445: 91, 389: 90, 636: 89, 88: 88,
		1433: 87, 3306: 86, 5432: 85, 27017: 84, 5984: 83, 11211: 82,
		8848: 81, 8080: 80, 8443: 79, 22: 78, 80: 77, 443: 76,
	}
	seen := map[int]bool{}
	var uniq []int
	for _, p := range raw {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			uniq = append(uniq, p)
		}
	}
	// Bubble sort avoided — insertion/selection on concise port slices without adding new sort import if omitted, or simple insertion:
	for i := 1; i < len(uniq); i++ {
		cur := uniq[i]
		curRank := highRisk[cur]
		j := i - 1
		for j >= 0 && (highRisk[uniq[j]] < curRank || (highRisk[uniq[j]] == curRank && uniq[j] > cur)) {
			uniq[j+1] = uniq[j]
			j--
		}
		uniq[j+1] = cur
	}
	total = len(uniq)
	if offset < 0 {
		offset = 0
	}
	if maxPorts <= 0 {
		maxPorts = 256
	}
	if offset >= total {
		return nil, total, total, false
	}
	end := offset + maxPorts
	if end > total {
		end = total
	}
	return uniq[offset:end], total, end, end < total
}

func parseNetworkTarget(raw, defaultPort string) (host, port, probeURL string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", fmt.Errorf("target/host 必填")
	}
	if strings.Contains(s, "://") {
		u, uerr := url.Parse(s)
		if uerr != nil || u.Hostname() == "" {
			return "", "", "", fmt.Errorf("无效 URL: %s", raw)
		}
		h := u.Hostname()
		p := u.Port()
		if p == "" {
			if strings.EqualFold(u.Scheme, "http") {
				p = "80"
			} else {
				p = defaultPort
			}
		}
		return h, p, s, nil
	}
	if h, p, serr := net.SplitHostPort(s); serr == nil {
		return h, p, "https://" + s, nil
	}
	return s, defaultPort, "https://" + net.JoinHostPort(s, defaultPort), nil
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func absDiff(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}

var reBannerVersion = regexp.MustCompile(`(?i)(?:OpenSSH[_/]|nginx/|Apache/|Redis[^\d]*|MySQL[^\d]*|PostgreSQL[^\d]*|v)(\d+\.\d+(?:\.\d+)?[a-z0-9\-]*)`)

func extractBannerVersion(banner string) string {
	if m := reBannerVersion.FindStringSubmatch(banner); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func parseNmapXMLServices(rawXML []byte) []map[string]any {
	type nmapService struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
	}
	type nmapState struct {
		State string `xml:"state,attr"`
	}
	type nmapPort struct {
		PortID  int         `xml:"portid,attr"`
		Proto   string      `xml:"protocol,attr"`
		State   nmapState   `xml:"state"`
		Service nmapService `xml:"service"`
	}
	type nmapAddress struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	}
	type nmapHostname struct {
		Name string `xml:"name,attr"`
	}
	type nmapHost struct {
		Addresses []nmapAddress  `xml:"address"`
		Hostnames []nmapHostname `xml:"hostnames>hostname"`
		Ports     []nmapPort     `xml:"ports>port"`
	}
	type nmapRun struct {
		Hosts []nmapHost `xml:"host"`
	}
	var doc nmapRun
	if xml.Unmarshal(rawXML, &doc) != nil {
		return nil
	}
	var out []map[string]any
	for _, h := range doc.Hosts {
		hostStr := ""
		for _, hn := range h.Hostnames {
			if strings.TrimSpace(hn.Name) != "" {
				hostStr = strings.TrimSpace(hn.Name)
				break
			}
		}
		if hostStr == "" {
			for _, addr := range h.Addresses {
				if addr.Type == "mac" {
					continue
				}
				if strings.TrimSpace(addr.Addr) != "" {
					hostStr = strings.TrimSpace(addr.Addr)
					break
				}
			}
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			out = append(out, map[string]any{
				"host":    hostStr,
				"port":    p.PortID,
				"proto":   p.Proto,
				"service": p.Service.Name,
				"product": p.Service.Product,
				"version": p.Service.Version,
			})
		}
	}
	return out
}

func defaultSubdomainWordlist() []string {
	return []string{
		"www", "api", "api-dev", "api-staging", "app", "admin", "dev", "staging", "stage",
		"test", "qa", "uat", "beta", "pre", "prod", "sandbox", "internal", "intranet",
		"mail", "webmail", "vpn", "sso", "auth", "oauth", "id", "login", "keycloak",
		"portal", "console", "dashboard", "manage", "crm", "cms", "cdn", "static",
		"assets", "storage", "s3", "files", "ops", "k8s", "cloud", "registry",
		"git", "gitlab", "ci", "jenkins", "grafana", "metrics", "monitor", "sentry",
		"sonar", "nexus", "swagger", "docs", "ws", "graphql", "mobile", "m",
		"status", "billing", "vault", "ldap", "db", "redis", "edge", "backend",
	}
}

func defaultVhostWordlist(baseHost string) []string {
	prefixes := []string{
		"admin", "api", "dev", "staging", "internal", "test", "beta", "pre",
		"ops", "monitor", "grafana", "kibana", "jenkins", "gitlab", "sonar", "nexus",
		"intranet", "console", "manage", "gateway",
	}
	out := make([]string, 0, len(prefixes)+2)
	for _, p := range prefixes {
		if baseHost != "" {
			out = append(out, p+"."+baseHost)
		} else {
			out = append(out, p)
		}
	}
	out = append(out, "localhost", "127.0.0.1")
	return out
}

func expandTargetHostsBounded(raw string, maxHosts int) ([]string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("target/host 必填")
	}
	if strings.Contains(s, "/") && !strings.Contains(s, "://") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("CIDR 解析失败: %w", err)
		}
		v4 := ip.To4()
		if v4 == nil {
			return []string{ip.String()}, nil
		}
		ones, bits := ipNet.Mask.Size()
		if ones < 24 || bits != 32 {
			return nil, fmt.Errorf("CIDR 网段过大 (/%d)，单次扫网段限制为 /24 及更小 (上限 %d 主机)", ones, maxHosts)
		}
		var out []string
		start := ip.Mask(ipNet.Mask).To4()
		cur := make(net.IP, 4)
		copy(cur, start)
		for ipNet.Contains(cur) && len(out) < maxHosts {
			hostStr := cur.String()
			// Skip network/broadcast when /24
			if ones <= 30 && (cur[3] == 0 || cur[3] == 255) {
				for j := 3; j >= 0; j-- {
					cur[j]++
					if cur[j] > 0 {
						break
					}
				}
				continue
			}
			out = append(out, hostStr)
			for j := 3; j >= 0; j-- {
				cur[j]++
				if cur[j] > 0 {
					break
				}
			}
		}
		if len(out) == 0 {
			return []string{v4.String()}, nil
		}
		return out, nil
	}
	h, _, _, err := parseNetworkTarget(s, "80")
	if err != nil {
		return nil, err
	}
	return []string{h}, nil
}

func probeUDPServiceBanner(host string, port int) (service, product, banner string) {
	return probeUDPServiceBannerWithTaskCtx(context.Background(), 0, "", host, port)
}

func probeUDPServiceBannerWithTask(taskID int64, host string, port int) (service, product, banner string) {
	return probeUDPServiceBannerWithTaskCtx(context.Background(), taskID, "", host, port)
}

func probeUDPServiceBannerWithTaskCtx(ctx context.Context, taskID int64, proxyURL, host string, port int) (service, product, banner string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer, _, _, derr := newScopeControlledDialer(taskID, 1200*time.Millisecond, proxyURL)
	if derr != nil || dialer == nil {
		return "", "", ""
	}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))

	var pkt []byte
	switch port {
	case 53: // DNS standard query version.bind CHAOS TXT
		pkt = []byte{0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0x04, 'b', 'i', 'n', 'd', 0x00, 0x00, 0x10, 0x00, 0x03}
	case 161: // SNMPv2c GetRequest sysDescr.0 community=public
		pkt = []byte{0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa0, 0x19, 0x02, 0x04, 0x71, 0x2b, 0x33, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00}
	case 123: // NTP v3 mode 3 client probe
		pkt = make([]byte, 48)
		pkt[0] = 0x1b
	case 69: // TFTP RRQ /etc/issue octet
		pkt = []byte{0x00, 0x01, 'a', 'r', 't', 'e', 'x', 0x00, 'o', 'c', 't', 'e', 't', 0x00}
	case 1900: // SSDP M-SEARCH
		pkt = []byte("M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	default:
		return "", "", ""
	}
	if _, err := conn.Write(pkt); err != nil {
		return "", "", ""
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	b := strings.TrimSpace(string(bytes.Trim(buf[:n], "\x00")))
	switch port {
	case 53:
		return "dns", "DNS", fmt.Sprintf("UDP:53 len=%d", n)
	case 161:
		return "snmp", "SNMP (public)", b
	case 123:
		return "ntp", "NTP", fmt.Sprintf("UDP:123 mode=%d len=%d", buf[0]&0x07, n)
	case 69:
		return "tftp", "TFTP", b
	case 1900:
		return "ssdp", "UPnP/SSDP", b
	}
	return "udp", "unknown", b
}

func probeTCPServiceBanner(host string, port int) (service, product, banner string) {
	return probeTCPServiceBannerWithTaskCtx(context.Background(), 0, "", host, port)
}

func probeTCPServiceBannerWithTask(taskID int64, host string, port int) (service, product, banner string) {
	return probeTCPServiceBannerWithTaskCtx(context.Background(), taskID, "", host, port)
}

func probeTCPServiceBannerWithTaskCtx(ctx context.Context, taskID int64, proxyURL, host string, port int) (service, product, banner string) {
	return probeTCPServiceBannerWithMode(ctx, taskID, proxyURL, host, port, false)
}

func probeTCPServiceBannerWithMode(ctx context.Context, taskID int64, proxyURL, host string, port int, passiveOnly bool) (service, product, banner string) {
	dialer, _, _, derr := newScopeControlledDialer(taskID, 1500*time.Millisecond, proxyURL)
	if derr != nil || dialer == nil {
		return "", "", ""
	}
	if port == 443 || port == 6443 || port == 8443 || port == 993 || port == 995 || port == 465 {
		prof := opsec.ActiveProfileForTarget(taskID, host)
		tlsCfg := opsec.TLSConfigForProfile(prof, true)
		tlsCfg.ServerName = host
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		rawTConn, terr := tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if terr == nil {
			tconn := rawTConn.(*tls.Conn)
			defer tconn.Close()
			_ = tconn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			if passiveOnly && (port == 443 || port == 6443 || port == 8443) {
				_, _ = fmt.Fprintf(tconn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
			} else if !passiveOnly {
				_, _ = fmt.Fprintf(tconn, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
			}
			buf := make([]byte, 512)
			n, _ := tconn.Read(buf)
			b := strings.TrimSpace(string(bytes.Trim(buf[:n], "\x00")))
			st := tconn.ConnectionState()
			subj := ""
			if len(st.PeerCertificates) > 0 {
				subj = st.PeerCertificates[0].Subject.CommonName
			}
			if port == 6443 {
				return "https", "Kubernetes-API", fmt.Sprintf("TLS CN=%s %s", subj, b)
			}
			if b == "" {
				b = fmt.Sprintf("TLS(%s) CN=%s", tls.VersionName(st.Version), subj)
			}
			return "https", "TLS-Service", b
		}
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))

	if passiveOnly {
		switch port {
		case 80, 3000, 5000, 8000, 8080, 8888, 9000:
			_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
		}
	} else {
		switch port {
		case 6379:
			_, _ = conn.Write([]byte("*1\r\n$4\r\nPING\r\n"))
		case 80, 443, 2375, 6443, 8080, 8443, 9200:
			_, _ = fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
		}
	}
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	b := strings.TrimSpace(string(bytes.Trim(buf[:n], "\x00")))
	low := strings.ToLower(b)
	switch {
	case port == 6379 || strings.Contains(low, "+pong") || strings.Contains(low, "-noauth") || strings.Contains(low, "redis"):
		return "redis", "Redis", b
	case strings.HasPrefix(b, "SSH-"):
		return "ssh", "OpenSSH", b
	case strings.Contains(low, "mysql") || strings.Contains(low, "mariadb"):
		return "mysql", "MySQL", b
	case strings.Contains(low, "elasticsearch") || strings.Contains(low, `"cluster_name"`):
		return "elasticsearch", "Elasticsearch", b
	case strings.Contains(low, "docker"):
		return "docker", "Docker", b
	case strings.Contains(low, "http/"):
		return "http", "HTTP", b
	case n > 0:
		return "tcp", "unknown", b
	}
	return "tcp-open", "", ""
}
