package port_oast

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestOAST_MultiProtoCallbacksAndLoopbackCheck(t *testing.T) {
	st := newMemStore()

	if _, err := Open(st, Config{
		ListenAddr:    "127.0.0.1:0",
		DNSListenAddr: "0.0.0.0:5353",
	}); err == nil {
		t.Fatal("expected non-loopback dns_listen_addr to be rejected")
	}

	o, err := Open(st, Config{
		ListenAddr:     "127.0.0.1:0",
		DNSListenAddr:  "127.0.0.1:0",
		LDAPListenAddr: "127.0.0.1:0",
		SMTPListenAddr: "127.0.0.1:0",
		RMIListenAddr:  "127.0.0.1:0",
		Zone:           "oast.example.invalid",
	})
	if err != nil {
		t.Fatalf("open multi-proto OAST: %v", err)
	}
	defer o.Close()

	tok, err := o.Mint(42, "multi-proto-test", 5*time.Minute)
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	if tok.CallbackDNS == "" || tok.CallbackLDAP == "" || tok.CallbackRMI == "" || tok.CallbackSMTP == "" {
		t.Fatalf("expected all multi-protocol callback addresses populated, got %+v", tok)
	}

	// 1. DNS UDP query carrying token
	c := new(dns.Client)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(tok.Token+".oast.example.invalid"), dns.TypeA)
	if _, _, err := c.Exchange(m, o.DNSAddr()); err != nil {
		t.Fatalf("dns exchange failed: %v", err)
	}

	// 2. LDAP canary connection carrying token
	if conn, err := net.DialTimeout("tcp", o.LDAPAddr(), 2*time.Second); err == nil {
		_, _ = fmt.Fprintf(conn, "\x30\x20\x02\x01\x01\x60\x1b cn=%s", tok.Token)
		_ = conn.Close()
	}

	// 3. RMI JRMI handshake + object token
	if conn, err := net.DialTimeout("tcp", o.RMIAddr(), 2*time.Second); err == nil {
		_, _ = conn.Write([]byte("JRMI\x00\x02K"))
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "/%s", tok.Token)
		_ = conn.Close()
	}

	// 4. SMTP canary RCPT TO carrying token
	if conn, err := net.DialTimeout("tcp", o.SMTPAddr(), 2*time.Second); err == nil {
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "EHLO scanner.local\r\nMAIL FROM:<a@b.local>\r\nRCPT TO:<%s@oast.example.invalid>\r\nQUIT\r\n", tok.Token)
		_ = conn.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	seenProto := map[string]bool{}
	for time.Now().Before(deadline) {
		hits, _ := o.Poll(42, tok.Token, 0, 20)
		for _, h := range hits {
			seenProto[h.Proto] = true
		}
		if seenProto["dns"] && seenProto["ldap"] && seenProto["rmi"] && seenProto["smtp"] {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, want := range []string{"dns", "ldap", "rmi", "smtp"} {
		if !seenProto[want] {
			t.Fatalf("missing recorded OAST callback for proto=%q (seen=%v)", want, seenProto)
		}
	}
}

func TestOAST_SMBAddrAndEmailFormat(t *testing.T) {
	st := newMemStore()
	o, err := Open(st, Config{
		ListenAddr:     "127.0.0.1:0",
		SMTPListenAddr: "127.0.0.1:0",
		SMBListenAddr:  "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("open OAST with SMB+SMTP: %v", err)
	}
	defer o.Close()

	if o.SMBAddr() == "" {
		t.Fatal("expected SMBAddr() non-empty")
	}
	tok, err := o.Mint(77, "smb-smtp-test", 5*time.Minute)
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	if tok.CallbackSMB == "" || tok.CallbackSMTP == "" {
		t.Fatalf("expected CallbackSMB and CallbackSMTP populated, got %+v", tok)
	}
	// RFC SMTP domain without external zone should not contain ":port"
	parts := strings.SplitN(tok.CallbackSMTP, "@", 2)
	if len(parts) != 2 || strings.Contains(parts[1], ":") {
		t.Fatalf("unexpected CallbackSMTP format (contains port?): %q", tok.CallbackSMTP)
	}

	// Send SMB canary bytes over TCP carrying token
	conn, err := net.DialTimeout("tcp", o.SMBAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial SMBAddr %s: %v", o.SMBAddr(), err)
	}
	_, _ = fmt.Fprintf(conn, "\x00\x00\x00\x24\xfeSMB\\\\%s\\share\r\n", tok.Token)
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	hitSMB := false
	for time.Now().Before(deadline) {
		hits, _ := o.Poll(77, tok.Token, 0, 10)
		for _, h := range hits {
			if h.Proto == "smb" {
				hitSMB = true
				break
			}
		}
		if hitSMB {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !hitSMB {
		t.Fatal("expected recorded OAST callback for proto='smb'")
	}
}

func TestDNSUnregisteredReturnsNXDOMAIN(t *testing.T) {
	o, store := openTestOAST(t, Config{
		DNSListenAddr: "127.0.0.1:0",
		Zone:          "oast.example.invalid",
	})

	c := new(dns.Client)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT} {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn("unregistered.oast.example.invalid"), qtype)
		resp, _, err := c.Exchange(m, o.DNSAddr())
		if err != nil {
			t.Fatalf("dns exchange qtype=%d: %v", qtype, err)
		}
		if resp.Rcode != dns.RcodeNameError {
			t.Fatalf("qtype=%d: rcode=%d want NXDOMAIN (%d)", qtype, resp.Rcode, dns.RcodeNameError)
		}
		if len(resp.Answer) != 0 {
			t.Fatalf("qtype=%d: unexpected answers for unregistered query: %v", qtype, resp.Answer)
		}
	}
	if len(store.ints) != 0 {
		t.Fatalf("expected 0 recorded interactions for unregistered DNS queries, got %d", len(store.ints))
	}
}

func TestDNSRebindingStateMachineAndRace(t *testing.T) {
	o, _ := openTestOAST(t, Config{
		DNSListenAddr: "127.0.0.1:0",
		Zone:          "oast.example.invalid",
	})
	tok, err := o.Mint(55, "dns-rebind", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SetTokenResponder(tok.Token, TokenResponder{
		DNS: func() *DNSResponder {
			r := NewDNSRebindResponder("93.184.216.34", "169.254.169.254", 2, 0)
			return &r
		}(),
	}); err != nil {
		t.Fatal(err)
	}

	c := new(dns.Client)
	queryA := func() (string, uint32) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(tok.CallbackDNS), dns.TypeA)
		resp, _, qerr := c.Exchange(m, o.DNSAddr())
		if qerr != nil {
			t.Fatalf("dns exchange: %v", qerr)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("expected 1 A answer, got %v", resp.Answer)
		}
		a := resp.Answer[0].(*dns.A)
		return a.A.String(), a.Hdr.Ttl
	}

	for i := 1; i <= 2; i++ {
		ip, ttl := queryA()
		if ip != "93.184.216.34" || ttl != 0 {
			t.Fatalf("query #%d: ip=%s ttl=%d want 93.184.216.34 ttl=0", i, ip, ttl)
		}
	}
	for i := 3; i <= 4; i++ {
		ip, ttl := queryA()
		if ip != "169.254.169.254" || ttl != 0 {
			t.Fatalf("query #%d: ip=%s ttl=%d want 169.254.169.254 ttl=0", i, ip, ttl)
		}
	}

	// Concurrent DNS queries under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, _ := queryA()
			if ip != "169.254.169.254" {
				t.Errorf("concurrent query got %s want 169.254.169.254", ip)
			}
		}()
	}
	wg.Wait()
}

func TestHTTPRespondersXXEDTDAndRedirect(t *testing.T) {
	o, _ := openTestOAST(t, Config{})

	tokDTD, err := o.Mint(61, "xxe-dtd", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dtd := NewXXEDTDResponder(`<!ENTITY % d "ok"><!ENTITY exfil SYSTEM "{{CALLBACK_URL}}/?tok={{TOKEN}}">`)
	if err := o.SetTokenResponder(tokDTD.Token, TokenResponder{HTTP: &dtd}); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(tokDTD.CallbackURL + "/evil.dtd")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/xml-dtd" {
		t.Fatalf("status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	wantSub := tokDTD.CallbackURL + "/?tok=" + tokDTD.Token
	if !strings.Contains(string(bodyBytes), wantSub) {
		t.Fatalf("DTD body=%q missing %q", string(bodyBytes), wantSub)
	}

	tokRedir, err := o.Mint(61, "ssrf-302", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	redir := NewRedirectResponder(http.StatusFound, "http://169.254.169.254/latest/meta-data/")
	if err := o.SetTokenResponder(tokRedir.Token, TokenResponder{HTTP: &redir}); err != nil {
		t.Fatal(err)
	}
	noFollow := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp2, err := noFollow.Get(tokRedir.CallbackURL + "/hop")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusFound || resp2.Header.Get("Location") != "http://169.254.169.254/latest/meta-data/" {
		t.Fatalf("status=%d location=%q", resp2.StatusCode, resp2.Header.Get("Location"))
	}

	hits, err := o.Poll(61, tokRedir.Token, 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("expected recorded redirect callback, got len=%d err=%v", len(hits), err)
	}
}

func TestSMTPRequiresDotTerminatorAndCustomBanner(t *testing.T) {
	o, _ := openTestOAST(t, Config{
		SMTPListenAddr: "127.0.0.1:0",
		SMTPBanner:     "mail.target.local ESMTP Ready",
	})
	tok, err := o.Mint(62, "smtp-dot", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Connection closing inside DATA without "." must NOT record DATA-only token.
	conn1, err := net.DialTimeout("tcp", o.SMTPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, _ := conn1.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "220 mail.target.local ESMTP Ready") {
		_ = conn1.Close()
		t.Fatalf("unexpected SMTP banner: %q", string(buf[:n]))
	}
	_, _ = fmt.Fprintf(conn1, "EHLO probe\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\nDATA\r\nSubject: unterminated\r\n%s\r\n", tok.Token)
	_ = conn1.Close()

	time.Sleep(100 * time.Millisecond)
	if hits, _ := o.Poll(62, tok.Token, 0, 10); len(hits) != 0 {
		t.Fatalf("unterminated DATA should not record interaction, got %+v", hits)
	}

	// 2. Properly terminated DATA with "\r\n.\r\n" MUST record interaction.
	conn2, err := net.DialTimeout("tcp", o.SMTPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn2.Read(buf)
	_, _ = fmt.Fprintf(conn2, "EHLO probe\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\nDATA\r\nSubject: complete\r\n\r\nbody=%s\r\n.\r\nQUIT\r\n", tok.Token)
	_ = conn2.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hits, _ := o.Poll(62, tok.Token, 0, 10); len(hits) == 1 {
			if !strings.Contains(hits[0].Body, "Subject: complete") || !strings.Contains(hits[0].Body, tok.Token) {
				t.Fatalf("unexpected SMTP body: %q", hits[0].Body)
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("timed out waiting for terminated SMTP DATA interaction")
}

func buildTestBER(tag byte, payload []byte) []byte {
	var lenBytes []byte
	if len(payload) < 128 {
		lenBytes = []byte{byte(len(payload))}
	} else {
		lenBytes = []byte{0x81, byte(len(payload))}
	}
	out := make([]byte, 0, 1+len(lenBytes)+len(payload))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, payload...)
	return out
}

func TestLDAPQueryAndAttributeCapture(t *testing.T) {
	o, _ := openTestOAST(t, Config{LDAPListenAddr: "127.0.0.1:0"})
	tok, err := o.Mint(63, "ldap-attrs", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Build BER SearchRequest: baseObject=cn=<tok>,dc=corp, scope=0 (base), filter=(objectClass=*), attrs=[javaClassName, javaCodeBase]
	base := buildTestBER(0x04, []byte("cn="+tok.Token+",dc=corp"))
	scope := buildTestBER(0x0a, []byte{0})
	deref := buildTestBER(0x0a, []byte{0})
	sizeLim := buildTestBER(0x02, []byte{0})
	timeLim := buildTestBER(0x02, []byte{0})
	typesOnly := buildTestBER(0x01, []byte{0})
	filter := buildTestBER(0x87, []byte("objectClass"))
	attr1 := buildTestBER(0x04, []byte("javaClassName"))
	attr2 := buildTestBER(0x04, []byte("javaCodeBase"))
	attrs := buildTestBER(0x30, append(attr1, attr2...))

	var srBody []byte
	for _, part := range [][]byte{base, scope, deref, sizeLim, timeLim, typesOnly, filter, attrs} {
		srBody = append(srBody, part...)
	}
	sr := buildTestBER(0x63, srBody)
	msgID := buildTestBER(0x02, []byte{2})
	ldapSearch := buildTestBER(0x30, append(msgID, sr...))

	// Send simple BindRequest first, read BindResponse, then send SearchRequest.
	bindPkt := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	conn, err := net.DialTimeout("tcp", o.LDAPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(bindPkt)
	respBuf := make([]byte, 64)
	_, _ = conn.Read(respBuf)
	_, _ = conn.Write(ldapSearch)
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hits, _ := o.Poll(63, tok.Token, 0, 10)
		if len(hits) > 0 {
			b := hits[0].Body
			for _, want := range []string{"op=SearchRequest", "scope=base", "filter=(objectClass=*)", "attrs=[javaClassName,javaCodeBase]"} {
				if !strings.Contains(b, want) {
					t.Fatalf("LDAP body %q missing %q", b, want)
				}
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("timed out waiting for LDAP SearchRequest capture")
}

func buildTestNTLMSSPType1() []byte {
	msg := make([]byte, 32)
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 1)
	binary.LittleEndian.PutUint32(msg[12:16], 0x00088207)
	return msg
}

func buildTestNTLMSSPType3(user, domain, wks string) []byte {
	uBytes := encodeUTF16LE(user)
	dBytes := encodeUTF16LE(domain)
	wBytes := encodeUTF16LE(wks)
	ntProof := make([]byte, 24)
	for i := range ntProof {
		ntProof[i] = byte(0xa0 + i)
	}

	off := 64
	putSec := func(hdr []byte, data []byte) {
		binary.LittleEndian.PutUint16(hdr[0:2], uint16(len(data)))
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(data)))
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(off))
		off += len(data)
	}
	msg := make([]byte, 64)
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 3)
	putSec(msg[12:20], nil)
	putSec(msg[20:28], ntProof)
	putSec(msg[28:36], dBytes)
	putSec(msg[36:44], uBytes)
	putSec(msg[44:52], wBytes)
	putSec(msg[52:60], nil)
	binary.LittleEndian.PutUint32(msg[60:64], 0x00000001) // NTLMSSP_NEGOTIATE_UNICODE

	msg = append(msg, ntProof...)
	msg = append(msg, dBytes...)
	msg = append(msg, uBytes...)
	msg = append(msg, wBytes...)
	return msg
}

func TestSMBRegisteredLookupAndNTLMMetadata(t *testing.T) {
	o, _ := openTestOAST(t, Config{SMBListenAddr: "127.0.0.1:0"})
	tok, err := o.Mint(64, "smb-ntlm", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.DialTimeout("tcp", o.SMBAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Packet 1: SMB2 Negotiate (no token yet).
	negPkt := make([]byte, 4+64)
	binary.BigEndian.PutUint32(negPkt[:4], 64)
	copy(negPkt[4:8], []byte("\xfeSMB"))
	_, _ = conn.Write(negPkt)
	resp := make([]byte, 256)
	n, rerr := conn.Read(resp)
	if rerr != nil || n < 12 || string(resp[4:8]) != "\xfeSMB" {
		t.Fatalf("expected SMB2 Negotiate response, n=%d err=%v", n, rerr)
	}

	// Packet 2: SessionSetup with NTLMSSP Type 1 + unregistered 12-char English word "workstations" + registered token.
	type1 := buildTestNTLMSSPType1()
	ss1 := append([]byte("\x00\x00\x00\x40\xfeSMBworkstations "), type1...)
	_, _ = conn.Write(ss1)
	n2, rerr2 := conn.Read(resp)
	if rerr2 != nil || n2 < 64 {
		t.Fatalf("expected SMB2 SessionSetup challenge response, n=%d err=%v", n2, rerr2)
	}

	// Packet 3: SessionSetup with NTLMSSP Type 3 Auth + registered token.
	type3 := buildTestNTLMSSPType3("alice", "CORP", "WS01")
	ss2 := append([]byte("\x00\x00\x00\x80\xfeSMB\\\\"+tok.Token+"\\share "), type3...)
	_, _ = conn.Write(ss2)
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hits, _ := o.Poll(64, tok.Token, 0, 10)
		if len(hits) > 0 {
			b := hits[0].Body
			for _, want := range []string{`ntlmssp=type3`, `user="alice"`, `domain="CORP"`, `workstation="WS01"`, `ntlmv2=alice::CORP:`} {
				if !strings.Contains(b, want) {
					t.Fatalf("SMB body %q missing %q", b, want)
				}
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("timed out waiting for SMB NTLMSSP metadata interaction")
}

func TestDynamicTokenLengthMultiProto(t *testing.T) {
	o, _ := openTestOAST(t, Config{
		DNSListenAddr: "127.0.0.1:0",
		Zone:          "dyn.oast.invalid",
		TokenLength:   16,
	})
	tok, err := o.Mint(65, "dyn-16", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Token) != 16 {
		t.Fatalf("token len=%d want 16", len(tok.Token))
	}
	c := new(dns.Client)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(tok.CallbackDNS), dns.TypeA)
	resp, _, err := c.Exchange(m, o.DNSAddr())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		t.Fatalf("expected DNS success for 16-char token, got rcode=%d answers=%v", resp.Rcode, resp.Answer)
	}
	hits, err := o.Poll(65, tok.Token, 0, 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("expected 1 DNS hit for 16-char token, got len=%d err=%v", len(hits), err)
	}
}
