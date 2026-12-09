package port_oast

import (
	"fmt"
	"net"
	"strings"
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
