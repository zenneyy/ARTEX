package port_oast

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/miekg/dns"
)

var base32TokenExtractRE = regexp.MustCompile(`(?i)[a-z2-7]{12}`)

// startMultiProto brings up optional DNS/LDAP/SMTP/RMI/SMB canary listeners independently so one
// port conflict never brings down HTTP OAST delivery.
func (o *OAST) startMultiProto() error {
	if strings.TrimSpace(o.cfg.DNSListenAddr) != "" {
		if err := o.startDNSListener(o.cfg.DNSListenAddr); err != nil {
			log.Printf("[oast-multi] DNS listener warning (%s): %v", o.cfg.DNSListenAddr, err)
		}
	}
	if strings.TrimSpace(o.cfg.LDAPListenAddr) != "" {
		if err := o.startCanaryTCPListener("ldap", o.cfg.LDAPListenAddr, o.handleLDAPConn, &o.ldapAddr); err != nil {
			log.Printf("[oast-multi] LDAP listener warning (%s): %v", o.cfg.LDAPListenAddr, err)
		}
	}
	if strings.TrimSpace(o.cfg.SMTPListenAddr) != "" {
		if err := o.startCanaryTCPListener("smtp", o.cfg.SMTPListenAddr, o.handleSMTPConn, &o.smtpAddr); err != nil {
			log.Printf("[oast-multi] SMTP listener warning (%s): %v", o.cfg.SMTPListenAddr, err)
		}
	}
	if strings.TrimSpace(o.cfg.RMIListenAddr) != "" {
		if err := o.startCanaryTCPListener("rmi", o.cfg.RMIListenAddr, o.handleRMIConn, &o.rmiAddr); err != nil {
			log.Printf("[oast-multi] RMI listener warning (%s): %v", o.cfg.RMIListenAddr, err)
		}
	}
	if strings.TrimSpace(o.cfg.SMBListenAddr) != "" {
		if err := o.startCanaryTCPListener("smb", o.cfg.SMBListenAddr, o.handleSMBConn, &o.smbAddr); err != nil {
			log.Printf("[oast-multi] SMB listener warning (%s): %v", o.cfg.SMBListenAddr, err)
		}
	}
	return nil
}

func (o *OAST) startDNSListener(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	o.dnsAddr = pc.LocalAddr().String()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		peer := remoteHost(w.RemoteAddr().String())
		for _, q := range r.Question {
			qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
			tok := o.extractTokenFromLabels(qname)
			if tok != "" {
				qtype := dns.TypeToString[q.Qtype]
				if qtype == "" {
					qtype = fmt.Sprintf("TYPE%d", q.Qtype)
				}
				o.recordMultiProtoInteraction("dns", tok, qtype, qname, "/", peer, "", "")
			}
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
		_ = w.WriteMsg(msg)
	})

	udpSrv := &dns.Server{Addr: o.dnsAddr, Net: "udp", PacketConn: pc, Handler: handler}
	go func() {
		if err := udpSrv.ActivateAndServe(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "closed") {
			log.Printf("[oast-dns-udp] stopped: %v", err)
		}
	}()
	o.multiClosers = append(o.multiClosers, func() { _ = udpSrv.Shutdown() })

	// Bind matching TCP DNS on the resolved host:port when available (ignore conflict if ephemeral :0 shared only UDP).
	if tcpLn, err := net.Listen("tcp", o.dnsAddr); err == nil {
		tcpSrv := &dns.Server{Addr: o.dnsAddr, Net: "tcp", Listener: tcpLn, Handler: handler}
		go func() {
			if err := tcpSrv.ActivateAndServe(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "closed") {
				log.Printf("[oast-dns-tcp] stopped: %v", err)
			}
		}()
		o.multiClosers = append(o.multiClosers, func() { _ = tcpSrv.Shutdown() })
	}
	return nil
}

func (o *OAST) startCanaryTCPListener(proto, addr string, fn func(net.Conn), boundOut *string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	*boundOut = ln.Addr().String()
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
					fn(c)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	o.multiClosers = append(o.multiClosers, func() { _ = ln.Close() })
	return nil
}

// handleLDAPConn logs Bind/Search token occurrences safely without ever serving JNDI reference classes.
func (o *OAST) handleLDAPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n > 0 {
		data := buf[:n]
		tok := o.extractRegisteredToken(string(data))
		if tok != "" {
			o.recordMultiProtoInteraction("ldap", tok, "LDAP", o.ldapAddr, "/ldap", remoteHost(conn.RemoteAddr().String()), "", safeASCIIPreview(data, 512))
		}
		// Minimal LDAP BindResponse success (ResultCode=0) so clients advance to SearchRequest if needed.
		if _, err := conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}); err == nil {
			n2, _ := conn.Read(buf)
			if n2 > 0 {
				if tok2 := o.extractRegisteredToken(string(buf[:n2])); tok2 != "" {
					o.recordMultiProtoInteraction("ldap", tok2, "SEARCH", o.ldapAddr, "/ldap/search", remoteHost(conn.RemoteAddr().String()), "", safeASCIIPreview(buf[:n2], 1024))
				}
			}
		}
	}
}

// handleRMIConn records JRMI protocol handshakes/call lookups carrying an OAST token without instantiating gadgets.
func (o *OAST) handleRMIConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return
	}
	if n >= 4 && string(buf[:4]) == "JRMI" {
		// Standard JRMI ProtocolAck + localhost endpoint echo so caller proceeds to Call packet carrying object/path
		_, _ = conn.Write([]byte{0x4e, 0x00, 0x09, '1', '2', '7', '.', '0', '.', '0', '.', '1', 0x00, 0x00, 0x04, 0x4b})
		n2, _ := conn.Read(buf)
		if n2 > 0 {
			if tok := o.extractRegisteredToken(string(buf[:n2])); tok != "" {
				o.recordMultiProtoInteraction("rmi", tok, "JRMI", o.rmiAddr, "/rmi", remoteHost(conn.RemoteAddr().String()), "", safeASCIIPreview(buf[:n2], 1024))
				return
			}
		}
	}
	if tok := o.extractRegisteredToken(string(buf[:n])); tok != "" {
		o.recordMultiProtoInteraction("rmi", tok, "TCP", o.rmiAddr, "/rmi", remoteHost(conn.RemoteAddr().String()), "", safeASCIIPreview(buf[:n], 1024))
	}
}

// handleSMTPConn runs a minimal SMTP handshake canary capturing tokens in EHLO/MAIL FROM/RCPT TO/DATA.
func (o *OAST) handleSMTPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	_, _ = io.WriteString(conn, "220 artex-oast.local ESMTP Canary\r\n")
	sc := bufio.NewScanner(io.LimitReader(conn, 8192))
	var captured []string
	var foundToken string
	inData := false
	for sc.Scan() {
		line := sc.Text()
		captured = append(captured, line)
		if tok := o.extractRegisteredToken(line); tok != "" && foundToken == "" {
			foundToken = tok
		}
		upper := strings.ToUpper(strings.TrimSpace(line))
		if inData {
			if line == "." {
				inData = false
				_, _ = io.WriteString(conn, "250 2.0.0 OK queued\r\n")
			}
			continue
		}
		switch {
		case strings.HasPrefix(upper, "QUIT"):
			_, _ = io.WriteString(conn, "221 2.0.0 Bye\r\n")
			goto done
		case strings.HasPrefix(upper, "DATA"):
			inData = true
			_, _ = io.WriteString(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"),
			strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			_, _ = io.WriteString(conn, "250 OK\r\n")
		default:
			_, _ = io.WriteString(conn, "250 OK\r\n")
		}
	}
done:
	if foundToken != "" {
		o.recordMultiProtoInteraction("smtp", foundToken, "SMTP", o.smtpAddr, "/smtp", remoteHost(conn.RemoteAddr().String()), "", truncate(strings.Join(captured, "\n"), MaxBodyBytes))
	}
}

// handleSMBConn runs a minimal read-only TCP SMB Negotiate canary capturing UNC token callbacks & NTLM metadata.
func (o *OAST) handleSMBConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return
	}
	rawASCII := safeASCIIPreview(buf[:n], 1024)
	tok := o.extractRegisteredToken(string(buf[:n]))
	// Also inspect UTF-16LE-ish ASCII stripped bytes (common in Windows SMB SessionSetup/TreeConnect UNC paths)
	if tok == "" {
		stripped := strings.ReplaceAll(string(buf[:n]), "\x00", "")
		tok = o.extractRegisteredToken(stripped)
		if tok != "" {
			rawASCII = safeASCIIPreview([]byte(stripped), 1024)
		}
	}
	// Minimal SMB2 Negotiate response header so clients advance to SessionSetup (sending NTLM Negotiate/User metadata)
	if n >= 8 && (string(buf[4:8]) == "\xfeSMB" || string(buf[4:8]) == "\xffSMB") {
		resp := make([]byte, 4+64+65)
		resp[0], resp[1], resp[2], resp[3] = 0x00, 0x00, 0x00, byte(64+65)
		copy(resp[4:8], []byte("\xfeSMB"))
		resp[8] = 64  // StructureSize
		resp[16] = 1 // Flags = Response
		resp[68] = 65
		resp[70] = 0x01 // Signing enabled
		resp[72] = 0x02
		resp[73] = 0x02 // SMB 2.0.2 dialect
		_, _ = conn.Write(resp)
		n2, _ := conn.Read(buf)
		if n2 > 0 {
			stripped2 := strings.ReplaceAll(string(buf[:n2]), "\x00", "")
			if t2 := extractFirstValidToken(stripped2); t2 != "" && tok == "" {
				tok = t2
			}
			rawASCII += " | " + safeASCIIPreview([]byte(stripped2), 1024)
		}
	}
	if tok != "" {
		o.recordMultiProtoInteraction("smb", tok, "SMB", o.smbAddr, "/smb/unc", remoteHost(conn.RemoteAddr().String()), "", rawASCII)
	}
}

func (o *OAST) extractTokenFromLabels(domain string) string {
	for _, lbl := range strings.Split(strings.ToLower(domain), ".") {
		if validToken(lbl) {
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
	firstSyntax := ""
	for _, m := range base32TokenExtractRE.FindAllString(raw, -1) {
		low := strings.ToLower(m)
		if !validToken(low) {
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
	for _, m := range base32TokenExtractRE.FindAllString(raw, -1) {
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
	if o == nil || o.store == nil || !validToken(token) {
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
		bodyText = bodyText[:MaxBodyBytes]
	}
	it := db.OASTInteraction{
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
		if h := o.hookFn(); h != nil {
			it.ID = id
			if fid, err := h(it); err == nil && fid > 0 {
				_ = o.store.MarkOASTInteractionFinding(id, fid)
			}
		}
	}
}
