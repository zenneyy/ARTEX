package port_oast

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/miekg/dns"
)

var (
	base32TokenExtractRE = regexp.MustCompile(`(?i)[a-z2-7]{12}`)
	tokenRECache         sync.Map // int -> *regexp.Regexp
)

func tokenExtractRE(n int) *regexp.Regexp {
	if n < minTokenLength || n > maxTokenLength {
		n = TokenLength
	}
	if n == TokenLength {
		return base32TokenExtractRE
	}
	if cached, ok := tokenRECache.Load(n); ok {
		return cached.(*regexp.Regexp)
	}
	re := regexp.MustCompile(fmt.Sprintf(`(?i)[a-z2-7]{%d}`, n))
	actual, _ := tokenRECache.LoadOrStore(n, re)
	return actual.(*regexp.Regexp)
}

func (o *OAST) tokenExtractRE() *regexp.Regexp {
	return tokenExtractRE(o.tokenLen())
}

// HTTPResponder configures a programmable per-token HTTP response (e.g., dynamic XXE external DTD or HTTP 302 redirector).
type HTTPResponder struct {
	StatusCode  int
	ContentType string
	Headers     map[string]string
	Location    string
	Body        string
}

// DNSResponder configures stateful multi-step DNS answers for a registered token (e.g., DNS-pinning / rebinding checks).
type DNSResponder struct {
	PrimaryIP    string
	SecondaryIP  string
	PrimaryCount int
	TTL          uint32
	TXT          []string
}

// TokenResponder bundles per-token multi-protocol responder rules.
type TokenResponder struct {
	HTTP *HTTPResponder
	DNS  *DNSResponder
}

// NewXXEDTDResponder constructs an HTTPResponder serving an external XML DTD payload.
func NewXXEDTDResponder(dtdBody string) HTTPResponder {
	return HTTPResponder{
		StatusCode:  http.StatusOK,
		ContentType: "application/xml-dtd",
		Body:        dtdBody,
	}
}

// NewRedirectResponder constructs an HTTPResponder issuing a redirect (default 302 Found) to location.
func NewRedirectResponder(statusCode int, location string) HTTPResponder {
	if statusCode <= 0 {
		statusCode = http.StatusFound
	}
	return HTTPResponder{
		StatusCode: statusCode,
		Location:   location,
	}
}

// NewDNSRebindResponder constructs a stateful DNSResponder that returns primaryIP for the first
// primaryCount queries and secondaryIP on subsequent queries.
func NewDNSRebindResponder(primaryIP, secondaryIP string, primaryCount int, ttl uint32) DNSResponder {
	if primaryCount < 1 {
		primaryCount = 1
	}
	return DNSResponder{
		PrimaryIP:    strings.TrimSpace(primaryIP),
		SecondaryIP:  strings.TrimSpace(secondaryIP),
		PrimaryCount: primaryCount,
		TTL:          ttl,
	}
}

// SetTokenResponder registers programmable HTTP/DNS test responders for a registered, active token.
func (o *OAST) SetTokenResponder(token string, resp TokenResponder) error {
	if o == nil {
		return errors.New("port_oast: nil OAST instance")
	}
	token = strings.ToLower(strings.TrimSpace(token))
	if !o.validToken(token) {
		return errors.New("port_oast: malformed token")
	}
	var expiresAt time.Time
	if o.store != nil {
		row, found, err := o.store.LookupOASTToken(token)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("port_oast: unknown token")
		}
		if o.now().After(row.ExpiresAt) {
			return errors.New("port_oast: expired token")
		}
		expiresAt = row.ExpiresAt
	}
	if resp.HTTP != nil {
		if strings.ContainsAny(resp.HTTP.Location, "\r\n") {
			return errors.New("port_oast: invalid responder Location header")
		}
		for k, v := range resp.HTTP.Headers {
			if strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") {
				return fmt.Errorf("port_oast: invalid responder header %q", k)
			}
		}
		cp := *resp.HTTP
		if len(resp.HTTP.Headers) > 0 {
			cp.Headers = make(map[string]string, len(resp.HTTP.Headers))
			for k, v := range resp.HTTP.Headers {
				cp.Headers[k] = v
			}
		}
		resp.HTTP = &cp
	}
	if resp.DNS != nil {
		if net.ParseIP(strings.TrimSpace(resp.DNS.PrimaryIP)) == nil {
			return fmt.Errorf("port_oast: invalid DNS PrimaryIP %q", resp.DNS.PrimaryIP)
		}
		if sec := strings.TrimSpace(resp.DNS.SecondaryIP); sec != "" && net.ParseIP(sec) == nil {
			return fmt.Errorf("port_oast: invalid DNS SecondaryIP %q", resp.DNS.SecondaryIP)
		}
		cp := *resp.DNS
		if cp.PrimaryCount < 1 {
			cp.PrimaryCount = 1
		}
		if len(resp.DNS.TXT) > 0 {
			cp.TXT = append([]string(nil), resp.DNS.TXT...)
		}
		resp.DNS = &cp
	}

	now := o.now()
	o.respMu.Lock()
	if o.responders == nil {
		o.responders = make(map[string]*tokenResponderEntry)
	}
	if len(o.responders) >= maxRespondersCap {
		for k, ent := range o.responders {
			if !ent.expiresAt.IsZero() && now.After(ent.expiresAt) {
				delete(o.responders, k)
			}
		}
		if len(o.responders) >= maxRespondersCap {
			for k := range o.responders {
				delete(o.responders, k)
				break
			}
		}
	}
	o.responders[token] = &tokenResponderEntry{
		resp:      resp,
		expiresAt: expiresAt,
	}
	o.respMu.Unlock()
	return nil
}

// GetTokenResponder returns a copy of the registered responder for token, if present.
func (o *OAST) GetTokenResponder(token string) (TokenResponder, bool) {
	if o == nil {
		return TokenResponder{}, false
	}
	token = strings.ToLower(strings.TrimSpace(token))
	o.respMu.RLock()
	ent, ok := o.responders[token]
	if !ok {
		o.respMu.RUnlock()
		return TokenResponder{}, false
	}
	out := ent.resp
	o.respMu.RUnlock()
	return out, true
}

// ClearTokenResponder removes any programmable responder registered for token.
func (o *OAST) ClearTokenResponder(token string) {
	if o == nil {
		return
	}
	token = strings.ToLower(strings.TrimSpace(token))
	o.respMu.Lock()
	delete(o.responders, token)
	o.respMu.Unlock()
}

func (o *OAST) lookupHTTPResponder(token string) (HTTPResponder, bool) {
	o.respMu.RLock()
	ent, ok := o.responders[token]
	if !ok || ent.resp.HTTP == nil {
		o.respMu.RUnlock()
		return HTTPResponder{}, false
	}
	if !ent.expiresAt.IsZero() && o.now().After(ent.expiresAt) {
		o.respMu.RUnlock()
		return HTTPResponder{}, false
	}
	cp := *ent.resp.HTTP
	o.respMu.RUnlock()
	return cp, true
}

func (o *OAST) nextDNSAnswer(token string) (ip net.IP, ttl uint32, txt []string, step int64, custom bool) {
	o.respMu.RLock()
	ent, ok := o.responders[token]
	if !ok || ent.resp.DNS == nil {
		o.respMu.RUnlock()
		return nil, 0, nil, 0, false
	}
	if !ent.expiresAt.IsZero() && o.now().After(ent.expiresAt) {
		o.respMu.RUnlock()
		return nil, 0, nil, 0, false
	}
	cfg := ent.resp.DNS
	hit := ent.dnsHits.Add(1)
	o.respMu.RUnlock()

	primary := net.ParseIP(strings.TrimSpace(cfg.PrimaryIP))
	secondary := net.ParseIP(strings.TrimSpace(cfg.SecondaryIP))
	chosen := primary
	if hit > int64(cfg.PrimaryCount) && secondary != nil {
		chosen = secondary
	}
	return chosen, cfg.TTL, cfg.TXT, hit, true
}

// startMultiProto brings up optional DNS/LDAP/SMTP/RMI/SMB canary listeners independently so one
// port conflict never brings down HTTP OAST delivery.
func (o *OAST) startMultiProto() error {
	o.mu.RLock()
	cfg := o.cfg
	o.mu.RUnlock()

	if strings.TrimSpace(cfg.DNSListenAddr) != "" {
		if err := o.startDNSListener(cfg.DNSListenAddr); err != nil {
			log.Printf("[oast-multi] DNS listener warning (%s): %v", cfg.DNSListenAddr, err)
		}
	}
	if strings.TrimSpace(cfg.LDAPListenAddr) != "" {
		if err := o.startCanaryTCPListener("ldap", cfg.LDAPListenAddr, o.handleLDAPConn, &o.ldapAddr); err != nil {
			log.Printf("[oast-multi] LDAP listener warning (%s): %v", cfg.LDAPListenAddr, err)
		}
	}
	if strings.TrimSpace(cfg.SMTPListenAddr) != "" {
		if err := o.startCanaryTCPListener("smtp", cfg.SMTPListenAddr, o.handleSMTPConn, &o.smtpAddr); err != nil {
			log.Printf("[oast-multi] SMTP listener warning (%s): %v", cfg.SMTPListenAddr, err)
		}
	}
	if strings.TrimSpace(cfg.RMIListenAddr) != "" {
		if err := o.startCanaryTCPListener("rmi", cfg.RMIListenAddr, o.handleRMIConn, &o.rmiAddr); err != nil {
			log.Printf("[oast-multi] RMI listener warning (%s): %v", cfg.RMIListenAddr, err)
		}
	}
	if strings.TrimSpace(cfg.SMBListenAddr) != "" {
		if err := o.startCanaryTCPListener("smb", cfg.SMBListenAddr, o.handleSMBConn, &o.smbAddr); err != nil {
			log.Printf("[oast-multi] SMB listener warning (%s): %v", cfg.SMBListenAddr, err)
		}
	}
	return nil
}

func (o *OAST) startDNSListener(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	bound := pc.LocalAddr().String()
	o.mu.Lock()
	o.dnsAddr = bound
	o.mu.Unlock()

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		peer := remoteHost(w.RemoteAddr().String())

		matchedAny := false
		for _, q := range r.Question {
			qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
			tok := o.extractTokenFromLabels(qname)
			if tok == "" {
				// Never answer unregistered DNS queries with 127.0.0.1 / ::1 / artex-oast.
				continue
			}
			matchedAny = true

			qtype := dns.TypeToString[q.Qtype]
			if qtype == "" {
				qtype = fmt.Sprintf("TYPE%d", q.Qtype)
			}

			customIP, customTTL, customTXT, step, isCustom := o.nextDNSAnswer(tok)
			bodyNote := ""
			if isCustom {
				if customIP != nil {
					bodyNote = fmt.Sprintf("step=%d ip=%s ttl=%d", step, customIP.String(), customTTL)
				}
				if q.Qtype == dns.TypeA {
					if ip4 := customIP.To4(); ip4 != nil {
						msg.Answer = append(msg.Answer, &dns.A{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: customTTL},
							A:   ip4,
						})
					}
				} else if q.Qtype == dns.TypeAAAA {
					if customIP != nil && customIP.To4() == nil {
						msg.Answer = append(msg.Answer, &dns.AAAA{
							Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: customTTL},
							AAAA: customIP,
						})
					}
				} else if q.Qtype == dns.TypeTXT && len(customTXT) > 0 {
					msg.Answer = append(msg.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: customTTL},
						Txt: customTXT,
					})
				}
			} else {
				if q.Qtype == dns.TypeA {
					msg.Answer = append(msg.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 15},
						A:   net.ParseIP("127.0.0.1"),
					})
				} else if q.Qtype == dns.TypeAAAA {
					msg.Answer = append(msg.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 15},
						AAAA: net.ParseIP("::1"),
					})
				} else if q.Qtype == dns.TypeTXT {
					msg.Answer = append(msg.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 15},
						Txt: []string{"artex-oast"},
					})
				}
			}

			o.recordMultiProtoInteraction("dns", tok, qtype, qname, "/", peer, "", bodyNote)
		}

		if !matchedAny {
			msg.Rcode = dns.RcodeNameError
		}
		if werr := w.WriteMsg(msg); werr != nil {
			log.Printf("[oast-dns] write response: %v", werr)
		}
	})

	udpSrv := &dns.Server{Addr: bound, Net: "udp", PacketConn: pc, Handler: handler}
	o.multiWG.Add(1)
	go func() {
		defer o.multiWG.Done()
		if err := udpSrv.ActivateAndServe(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "closed") {
			log.Printf("[oast-dns-udp] stopped: %v", err)
		}
	}()
	o.mu.Lock()
	o.multiClosers = append(o.multiClosers, func() {
		// Always close the underlying PacketConn too in case Shutdown ran before
		// miekg/dns.ActivateAndServe transitioned to started=true.
		_ = udpSrv.Shutdown()
		_ = pc.Close()
	})
	o.mu.Unlock()

	// Bind matching TCP DNS on the resolved host:port when available (ignore conflict if ephemeral :0 shared only UDP).
	if tcpLn, err := net.Listen("tcp", bound); err == nil {
		tcpSrv := &dns.Server{Addr: bound, Net: "tcp", Listener: tcpLn, Handler: handler}
		o.multiWG.Add(1)
		go func() {
			defer o.multiWG.Done()
			if err := tcpSrv.ActivateAndServe(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "closed") {
				log.Printf("[oast-dns-tcp] stopped: %v", err)
			}
		}()
		o.mu.Lock()
		o.multiClosers = append(o.multiClosers, func() {
			_ = tcpSrv.Shutdown()
			_ = tcpLn.Close()
		})
		o.mu.Unlock()
	}
	return nil
}

func (o *OAST) startCanaryTCPListener(proto, addr string, fn func(net.Conn, string), boundOut *string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	bound := ln.Addr().String()
	o.mu.Lock()
	*boundOut = bound
	o.multiClosers = append(o.multiClosers, func() { _ = ln.Close() })
	o.mu.Unlock()

	sem := make(chan struct{}, 64)
	o.multiWG.Add(1)
	go func() {
		defer o.multiWG.Done()
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			select {
			case sem <- struct{}{}:
				o.multiWG.Add(1)
				go func(c net.Conn) {
					defer o.multiWG.Done()
					defer func() { <-sem }()
					fn(c, bound)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	return nil
}

// handleLDAPConn logs Bind/Search token occurrences and BER LDAP query/attribute metadata
// safely without ever serving JNDI reference classes.
func (o *OAST) handleLDAPConn(conn net.Conn, boundAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return
	}
	data := buf[:n]
	peer := remoteHost(conn.RemoteAddr().String())
	parsed := parseLDAPMessage(data)
	connTok := o.extractRegisteredToken(string(data))
	if connTok == "" && parsed.Summary != "" {
		connTok = o.extractRegisteredToken(parsed.Summary)
	}
	if connTok != "" {
		body := safeASCIIPreview(data, 512)
		if parsed.Summary != "" {
			body = parsed.Summary + " | " + body
		}
		method := "LDAP"
		if parsed.Op == "SearchRequest" {
			method = "SEARCH"
		}
		o.recordMultiProtoInteraction("ldap", connTok, method, boundAddr, "/ldap", peer, "", body)
	}

	// Minimal LDAP BindResponse success (ResultCode=0) echoing request messageID when available.
	bindResp := buildLDAPBindResponse(parsed.MessageID)
	if _, err := conn.Write(bindResp); err == nil {
		n2, _ := conn.Read(buf)
		if n2 > 0 {
			data2 := buf[:n2]
			parsed2 := parseLDAPMessage(data2)
			tok2 := o.extractRegisteredToken(string(data2))
			if tok2 == "" && parsed2.Summary != "" {
				tok2 = o.extractRegisteredToken(parsed2.Summary)
			}
			if tok2 == "" {
				tok2 = connTok
			}
			if tok2 != "" {
				body2 := safeASCIIPreview(data2, 1024)
				if parsed2.Summary != "" {
					body2 = parsed2.Summary + " | " + body2
				}
				o.recordMultiProtoInteraction("ldap", tok2, "SEARCH", boundAddr, "/ldap/search", peer, "", body2)
			}
		}
	}
}

func buildLDAPBindResponse(msgID int) []byte {
	if msgID <= 0 || msgID > 127 {
		msgID = 1
	}
	return []byte{0x30, 0x0c, 0x02, 0x01, byte(msgID), 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
}

type ldapParsed struct {
	MessageID int
	Op        string
	Summary   string
}

func parseLDAPMessage(pkt []byte) ldapParsed {
	var out ldapParsed
	tag, body, _, ok := readBERElement(pkt)
	if !ok || tag != 0x30 {
		return out
	}
	idTag, idVal, rest, ok := readBERElement(body)
	if !ok || idTag != 0x02 {
		return out
	}
	out.MessageID = berInt(idVal)
	opTag, opVal, _, ok := readBERElement(rest)
	if !ok {
		return out
	}
	switch opTag {
	case 0x60: // BindRequest
		out.Op = "BindRequest"
		_, verVal, r1, ok1 := readBERElement(opVal)
		_, nameVal, _, ok2 := readBERElement(r1)
		var parts []string
		parts = append(parts, "op=BindRequest")
		if ok1 {
			parts = append(parts, fmt.Sprintf("ver=%d", berInt(verVal)))
		}
		if ok2 && len(nameVal) > 0 {
			parts = append(parts, fmt.Sprintf("bind=%q", safeASCIIPreview(nameVal, 256)))
		}
		out.Summary = strings.Join(parts, " ")
	case 0x63: // SearchRequest
		out.Op = "SearchRequest"
		_, baseVal, r1, ok1 := readBERElement(opVal)
		_, scopeVal, r2, ok2 := readBERElement(r1)
		_, _, r3, ok3 := readBERElement(r2)     // derefAliases
		_, _, r4, ok4 := readBERElement(r3)     // sizeLimit
		_, _, r5, ok5 := readBERElement(r4)     // timeLimit
		_, _, r6, ok6 := readBERElement(r5)     // typesOnly
		fTag, fVal, r7, ok7 := readBERElement(r6)
		aTag, aVal, _, ok8 := readBERElement(r7)

		var parts []string
		parts = append(parts, "op=SearchRequest")
		if ok1 {
			parts = append(parts, fmt.Sprintf("base=%q", safeASCIIPreview(baseVal, 256)))
		}
		if ok2 {
			scopeName := "unknown"
			switch berInt(scopeVal) {
			case 0:
				scopeName = "base"
			case 1:
				scopeName = "single"
			case 2:
				scopeName = "sub"
			}
			parts = append(parts, "scope="+scopeName)
		}
		if ok3 && ok4 && ok5 && ok6 && ok7 {
			if f := parseLDAPFilter(fTag, fVal); f != "" {
				parts = append(parts, "filter="+f)
			}
		}
		if ok8 && aTag == 0x30 {
			var attrs []string
			cur := aVal
			for len(cur) > 0 && len(attrs) < 32 {
				t, v, next, aok := readBERElement(cur)
				if !aok {
					break
				}
				if t == 0x04 {
					attrs = append(attrs, safeASCIIPreview(v, 128))
				}
				cur = next
			}
			if len(attrs) > 0 {
				parts = append(parts, "attrs=["+strings.Join(attrs, ",")+"]")
			}
		}
		out.Summary = strings.Join(parts, " ")
	}
	return out
}

func parseLDAPFilter(tag byte, val []byte) string {
	switch tag {
	case 0x87: // present
		return "(" + safeASCIIPreview(val, 64) + "=*)"
	case 0xa3, 0xa5, 0xa6, 0xa8: // equalityMatch / greaterOrEqual / lessOrEqual / approxMatch
		_, attr, r1, ok1 := readBERElement(val)
		_, av, _, ok2 := readBERElement(r1)
		if ok1 && ok2 {
			op := "="
			switch tag {
			case 0xa5:
				op = ">="
			case 0xa6:
				op = "<="
			case 0xa8:
				op = "~="
			}
			return "(" + safeASCIIPreview(attr, 64) + op + safeASCIIPreview(av, 128) + ")"
		}
	case 0xa0, 0xa1: // and / or
		prefix := "&"
		if tag == 0xa1 {
			prefix = "|"
		}
		var sub []string
		cur := val
		for len(cur) > 0 && len(sub) < 8 {
			t, v, next, ok := readBERElement(cur)
			if !ok {
				break
			}
			if s := parseLDAPFilter(t, v); s != "" {
				sub = append(sub, s)
			}
			cur = next
		}
		if len(sub) > 0 {
			return "(" + prefix + strings.Join(sub, "") + ")"
		}
	}
	return safeASCIIPreview(val, 128)
}

func readBERElement(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	lByte := b[1]
	idx := 2
	var length int
	if lByte&0x80 == 0 {
		length = int(lByte)
	} else {
		numOctets := int(lByte & 0x7f)
		if numOctets == 0 || numOctets > 4 || len(b) < idx+numOctets {
			return 0, nil, nil, false
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int(b[idx+i])
		}
		idx += numOctets
	}
	if length < 0 || idx+length > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[idx : idx+length], b[idx+length:], true
}

func berInt(b []byte) int {
	v := 0
	for _, x := range b {
		v = (v << 8) | int(x)
	}
	return v
}

// handleRMIConn records JRMI protocol handshakes/call lookups carrying an OAST token without instantiating gadgets.
func (o *OAST) handleRMIConn(conn net.Conn, boundAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return
	}
	peer := remoteHost(conn.RemoteAddr().String())
	if n >= 4 && string(buf[:4]) == "JRMI" {
		// Standard JRMI ProtocolAck + localhost endpoint echo so caller proceeds to Call packet carrying object/path
		_, _ = conn.Write([]byte{0x4e, 0x00, 0x09, '1', '2', '7', '.', '0', '.', '0', '.', '1', 0x00, 0x00, 0x04, 0x4b})
		n2, _ := conn.Read(buf)
		if n2 > 0 {
			if tok := o.extractRegisteredToken(string(buf[:n2])); tok != "" {
				o.recordMultiProtoInteraction("rmi", tok, "JRMI", boundAddr, "/rmi", peer, "", safeASCIIPreview(buf[:n2], 1024))
				return
			}
		}
	}
	if tok := o.extractRegisteredToken(string(buf[:n])); tok != "" {
		o.recordMultiProtoInteraction("rmi", tok, "TCP", boundAddr, "/rmi", peer, "", safeASCIIPreview(buf[:n], 1024))
	}
}

func (o *OAST) smtpBannerLine() string {
	o.mu.RLock()
	banner := strings.TrimSpace(o.cfg.SMTPBanner)
	o.mu.RUnlock()
	if banner == "" {
		return "220 artex-oast.local ESMTP Canary\r\n"
	}
	if !strings.HasPrefix(banner, "220 ") && !strings.HasPrefix(banner, "220-") {
		banner = "220 " + banner
	}
	return banner + "\r\n"
}

// handleSMTPConn runs an SMTP canary capturing tokens in envelope commands and DATA.
// Payloads transmitted after DATA are only finalized once the closing "." terminator arrives.
func (o *OAST) handleSMTPConn(conn net.Conn, boundAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	_, _ = io.WriteString(conn, o.smtpBannerLine())

	sc := bufio.NewScanner(io.LimitReader(conn, MaxBodyBytes))
	sc.Buffer(make([]byte, 4096), MaxBodyBytes)

	var captured []string
	var dataBuf []string
	var foundToken string
	var dataToken string
	inData := false

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if inData {
			if line == "." {
				inData = false
				captured = append(captured, dataBuf...)
				captured = append(captured, ".")
				if foundToken == "" && dataToken != "" {
					foundToken = dataToken
				}
				dataBuf = nil
				dataToken = ""
				_, _ = io.WriteString(conn, "250 2.0.0 OK queued\r\n")
			} else {
				dataBuf = append(dataBuf, line)
				if tok := o.extractRegisteredToken(line); tok != "" && dataToken == "" {
					dataToken = tok
				}
			}
			continue
		}

		captured = append(captured, line)
		if tok := o.extractRegisteredToken(line); tok != "" && foundToken == "" {
			foundToken = tok
		}
		upper := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(upper, "QUIT"):
			_, _ = io.WriteString(conn, "221 2.0.0 Bye\r\n")
			goto done
		case upper == "DATA" || strings.HasPrefix(upper, "DATA "):
			inData = true
			dataBuf = nil
			dataToken = ""
			_, _ = io.WriteString(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"),
			strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			_, _ = io.WriteString(conn, "250 OK\r\n")
		default:
			_, _ = io.WriteString(conn, "250 OK\r\n")
		}
	}
done:
	// Unterminated DATA (no closing ".") is intentionally discarded so partial payloads are never finalized.
	if foundToken != "" {
		o.recordMultiProtoInteraction("smtp", foundToken, "SMTP", boundAddr, "/smtp", remoteHost(conn.RemoteAddr().String()), "", truncate(strings.Join(captured, "\n"), MaxBodyBytes))
	}
}

// handleSMBConn runs a read-only SMB2 Negotiate + NTLMSSP challenge canary capturing UNC token callbacks
// (requiring registered token lookup on every packet) and NTLMSSP authentication handshake metadata.
func (o *OAST) handleSMBConn(conn net.Conn, boundAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return
	}
	peer := remoteHost(conn.RemoteAddr().String())
	pkt1 := buf[:n]
	rawASCII := safeASCIIPreview(pkt1, 1024)
	tok := o.extractRegisteredToken(string(pkt1))
	if tok == "" {
		stripped := strings.ReplaceAll(string(pkt1), "\x00", "")
		if t1 := o.extractRegisteredToken(stripped); t1 != "" {
			tok = t1
			rawASCII = safeASCIIPreview([]byte(stripped), 1024)
		}
	}

	var ntlmNotes []string
	if meta := parseNTLMSSPMetadata(pkt1, nil); meta != "" {
		ntlmNotes = append(ntlmNotes, meta)
	}

	// Minimal SMB2 Negotiate response header so clients advance to SessionSetup (sending NTLM Negotiate/Auth metadata).
	if n >= 8 && (string(pkt1[4:8]) == "\xfeSMB" || string(pkt1[4:8]) == "\xffSMB") {
		resp := buildSMB2NegotiateResp()
		if _, werr := conn.Write(resp); werr == nil {
			n2, _ := conn.Read(buf)
			if n2 > 0 {
				pkt2 := buf[:n2]
				stripped2 := strings.ReplaceAll(string(pkt2), "\x00", "")
				if t2 := o.extractRegisteredToken(string(pkt2)); t2 != "" && tok == "" {
					tok = t2
				}
				if t2 := o.extractRegisteredToken(stripped2); t2 != "" && tok == "" {
					tok = t2
				}
				rawASCII += " | " + safeASCIIPreview([]byte(stripped2), 1024)
				if meta2 := parseNTLMSSPMetadata(pkt2, nil); meta2 != "" {
					ntlmNotes = append(ntlmNotes, meta2)
				}

				if msgType, hasNTLM := findNTLMSSPMessageType(pkt2); hasNTLM && msgType == 1 {
					challenge := make([]byte, 8)
					if _, rerr := rand.Read(challenge); rerr != nil {
						copy(challenge, []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
					}
					chalResp := buildSMB2SessionSetupChallengeResp(extractSMB2MsgID(pkt2), challenge)
					if _, werr2 := conn.Write(chalResp); werr2 == nil {
						n3, _ := conn.Read(buf)
						if n3 > 0 {
							pkt3 := buf[:n3]
							stripped3 := strings.ReplaceAll(string(pkt3), "\x00", "")
							if t3 := o.extractRegisteredToken(string(pkt3)); t3 != "" && tok == "" {
								tok = t3
							}
							if t3 := o.extractRegisteredToken(stripped3); t3 != "" && tok == "" {
								tok = t3
							}
							rawASCII += " | " + safeASCIIPreview([]byte(stripped3), 1024)
							if meta3 := parseNTLMSSPMetadata(pkt3, challenge); meta3 != "" {
								ntlmNotes = append(ntlmNotes, meta3)
							}
						}
					}
				}
			}
		}
	}

	if tok != "" {
		if len(ntlmNotes) > 0 {
			rawASCII = strings.Join(ntlmNotes, " ; ") + " | " + rawASCII
		}
		o.recordMultiProtoInteraction("smb", tok, "SMB", boundAddr, "/smb/unc", peer, "", rawASCII)
	}
}

func buildSMB2NegotiateResp() []byte {
	resp := make([]byte, 4+64+65)
	binary.BigEndian.PutUint32(resp[:4], uint32(64+65))
	copy(resp[4:8], []byte("\xfeSMB"))
	binary.LittleEndian.PutUint16(resp[4+4:4+6], 64)    // StructureSize
	binary.LittleEndian.PutUint32(resp[4+16:4+20], 1)   // Flags = Response
	binary.LittleEndian.PutUint16(resp[4+64:4+66], 65)  // NegotiateResponse StructureSize
	binary.LittleEndian.PutUint16(resp[4+66:4+68], 1)   // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(resp[4+68:4+70], 0x0202)
	return resp
}

func extractSMB2MsgID(pkt []byte) uint64 {
	if len(pkt) >= 4+32 && string(pkt[4:8]) == "\xfeSMB" {
		return binary.LittleEndian.Uint64(pkt[4+24 : 4+32])
	}
	return 1
}

func buildSMB2SessionSetupChallengeResp(msgID uint64, serverChallenge []byte) []byte {
	ntlmType2 := buildNTLMSSPType2Challenge(serverChallenge)
	secOff := uint16(64 + 8)
	bodyLen := 8 + len(ntlmType2)
	total := 64 + bodyLen
	resp := make([]byte, 4+total)
	binary.BigEndian.PutUint32(resp[:4], uint32(total))

	hdr := resp[4 : 4+64]
	copy(hdr[0:4], []byte("\xfeSMB"))
	binary.LittleEndian.PutUint16(hdr[4:6], 64)           // StructureSize
	binary.LittleEndian.PutUint32(hdr[8:12], 0xC0000016)  // STATUS_MORE_PROCESSING_REQUIRED
	binary.LittleEndian.PutUint16(hdr[12:14], 1)          // Command = SessionSetup
	binary.LittleEndian.PutUint16(hdr[14:16], 1)          // CreditResponse
	binary.LittleEndian.PutUint32(hdr[16:20], 1)          // Flags = Response
	binary.LittleEndian.PutUint64(hdr[24:32], msgID)      // MessageID
	binary.LittleEndian.PutUint64(hdr[40:48], 0x10001)    // SessionID

	body := resp[4+64:]
	binary.LittleEndian.PutUint16(body[0:2], 9)                     // SessionSetupResponse StructureSize
	binary.LittleEndian.PutUint16(body[4:6], secOff)                // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(ntlmType2))) // SecurityBufferLength
	copy(body[8:], ntlmType2)
	return resp
}

func buildNTLMSSPType2Challenge(serverChallenge []byte) []byte {
	targetName := encodeUTF16LE("ARTEX-OAST")
	msg := make([]byte, 56+len(targetName))
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 2) // Type 2 Challenge
	binary.LittleEndian.PutUint16(msg[12:14], uint16(len(targetName)))
	binary.LittleEndian.PutUint16(msg[14:16], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(msg[16:20], 56) // TargetNameBufferOffset
	// Flags: NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_REQUEST_TARGET | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
	binary.LittleEndian.PutUint32(msg[20:24], 0x00088205)
	if len(serverChallenge) >= 8 {
		copy(msg[24:32], serverChallenge[:8])
	}
	copy(msg[56:], targetName)
	return msg
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u))
}

func findNTLMSSPMessageType(pkt []byte) (uint32, bool) {
	idx := bytes.Index(pkt, []byte("NTLMSSP\x00"))
	if idx < 0 || idx+12 > len(pkt) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(pkt[idx+8 : idx+12]), true
}

func parseNTLMSSPMetadata(pkt []byte, serverChallenge []byte) string {
	idx := bytes.Index(pkt, []byte("NTLMSSP\x00"))
	if idx < 0 || idx+12 > len(pkt) {
		return ""
	}
	msg := pkt[idx:]
	msgType := binary.LittleEndian.Uint32(msg[8:12])
	readSecBuf := func(off int) []byte {
		if off+8 > len(msg) {
			return nil
		}
		l := int(binary.LittleEndian.Uint16(msg[off : off+2]))
		ptr := int(binary.LittleEndian.Uint32(msg[off+4 : off+8]))
		if l <= 0 || ptr < 0 || ptr+l > len(msg) {
			return nil
		}
		return msg[ptr : ptr+l]
	}

	switch msgType {
	case 1: // Negotiate
		if len(msg) < 16 {
			return "ntlmssp=type1"
		}
		flags := binary.LittleEndian.Uint32(msg[12:16])
		dom := safeASCIIPreview(readSecBuf(16), 128)
		wks := safeASCIIPreview(readSecBuf(24), 128)
		return fmt.Sprintf("ntlmssp=type1 flags=0x%08x domain=%q workstation=%q", flags, dom, wks)
	case 3: // Authenticate
		if len(msg) < 64 {
			return "ntlmssp=type3"
		}
		flags := binary.LittleEndian.Uint32(msg[60:64])
		unicodeFlag := (flags & 0x00000001) != 0
		decodeField := func(raw []byte) string {
			if len(raw) == 0 {
				return ""
			}
			if unicodeFlag {
				return strings.TrimSpace(decodeUTF16LE(raw))
			}
			return safeASCIIPreview(raw, 256)
		}
		lmResp := readSecBuf(12)
		ntResp := readSecBuf(20)
		dom := decodeField(readSecBuf(28))
		user := decodeField(readSecBuf(36))
		wks := decodeField(readSecBuf(44))

		var parts []string
		parts = append(parts, fmt.Sprintf("ntlmssp=type3 flags=0x%08x", flags))
		if user != "" {
			parts = append(parts, fmt.Sprintf("user=%q", user))
		}
		if dom != "" {
			parts = append(parts, fmt.Sprintf("domain=%q", dom))
		}
		if wks != "" {
			parts = append(parts, fmt.Sprintf("workstation=%q", wks))
		}
		if len(serverChallenge) == 8 {
			parts = append(parts, "challenge="+hex.EncodeToString(serverChallenge))
		}
		if len(ntResp) > 16 && len(serverChallenge) == 8 {
			ntProof := hex.EncodeToString(ntResp[:16])
			ntRest := hex.EncodeToString(ntResp[16:])
			parts = append(parts, fmt.Sprintf("ntlmv2=%s::%s:%s:%s:%s", user, dom, hex.EncodeToString(serverChallenge), ntProof, ntRest))
		} else if len(ntResp) > 0 {
			parts = append(parts, fmt.Sprintf("nt_resp_len=%d lm_resp_len=%d", len(ntResp), len(lmResp)))
		}
		return strings.Join(parts, " ")
	default:
		return fmt.Sprintf("ntlmssp=type%d", msgType)
	}
}

func (o *OAST) extractTokenFromLabels(domain string) string {
	for _, lbl := range strings.Split(strings.ToLower(domain), ".") {
		if o.validToken(lbl) {
			if o == nil || o.store == nil {
				return lbl
			}
			if row, found, err := o.store.LookupOASTToken(lbl); err == nil && found && !o.now().After(row.ExpiresAt) {
				return lbl
			}
		}
	}
	return o.extractRegisteredToken(domain)
}

func (o *OAST) extractRegisteredToken(raw string) string {
	re := o.tokenExtractRE()
	firstSyntax := ""
	for _, m := range re.FindAllString(raw, -1) {
		low := strings.ToLower(m)
		if !o.validToken(low) {
			continue
		}
		if o != nil && o.store != nil {
			if row, found, err := o.store.LookupOASTToken(low); err == nil && found && !o.now().After(row.ExpiresAt) {
				return low
			}
			continue
		}
		if firstSyntax == "" {
			firstSyntax = low
		}
	}
	return firstSyntax
}

func extractTokenFromLabels(domain string) string {
	for _, lbl := range strings.Split(strings.ToLower(domain), ".") {
		if validToken(lbl) {
			return lbl
		}
	}
	return extractFirstValidToken(domain)
}

func extractFirstValidToken(raw string) string {
	re := tokenExtractRE(effectiveDefaultTokenLength())
	for _, m := range re.FindAllString(raw, -1) {
		low := strings.ToLower(m)
		if validToken(low) {
			return low
		}
	}
	return ""
}

func safeASCIIPreview(b []byte, max int) string {
	var sb strings.Builder
	for _, c := range b {
		if sb.Len() >= max {
			break
		}
		if c >= 0x20 && c <= 0x7e {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func (o *OAST) recordMultiProtoInteraction(proto, token, method, host, path, peer, ua, bodyText string) {
	if o == nil || o.store == nil || !o.validToken(token) {
		return
	}
	// Lookup valid registered tokens first so unauthenticated noise never pollutes the rate limiter.
	row, found, err := o.store.LookupOASTToken(token)
	if err != nil || !found || o.now().After(row.ExpiresAt) {
		return
	}
	if !o.limiter.allow(token, o.now()) {
		return
	}
	bodyText = strings.ToValidUTF8(bodyText, "")
	if len(bodyText) > MaxBodyBytes {
		bodyText = trimUTF8Bytes(bodyText, MaxBodyBytes)
	}
	it := OASTInteraction{
		Token:     token,
		TaskID:    row.TaskID,
		Proto:     proto,
		Method:    truncate(method, 16),
		Host:      truncate(host, 255),
		Path:      truncate(path, 2048),
		Peer:      truncate(peer, 64),
		UserAgent: truncate(ua, 512),
		Body:      bodyText,
		Received:  o.now(),
	}
	id, err := o.store.InsertOASTInteraction(it)
	if err != nil {
		log.Printf("[oast-%s] record interaction: %v", proto, err)
		return
	}
	if id > 0 {
		it.ID = id
		o.publish(it)
		if h := o.hookFn(); h != nil {
			if fid, err := h(it); err == nil && fid > 0 {
				_ = o.store.MarkOASTInteractionFinding(id, fid)
			}
		}
	}
}
