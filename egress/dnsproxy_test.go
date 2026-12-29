package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// fakeTCPDNS 是假远端 DNS 服务器：收 TCP DNS 帧（2 字节长度前缀 + 报文），
// 记录查询，按配置回响应（默认回显查询并置 QR 位）。
type fakeTCPDNS struct {
	ln        net.Listener
	queries   chan []byte
	responder func(query []byte) []byte
}

func newFakeTCPDNS(t *testing.T, responder func(query []byte) []byte) *fakeTCPDNS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTCPDNS{
		ln:        ln,
		queries:   make(chan []byte, 8),
		responder: responder,
	}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeTCPDNS) addr() string { return f.ln.Addr().String() }

func (f *fakeTCPDNS) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				return
			}
			n := int(lenBuf[0])<<8 | int(lenBuf[1])
			query := make([]byte, n)
			if _, err := io.ReadFull(conn, query); err != nil {
				return
			}
			f.queries <- query
			resp := f.responder(query)
			frame := []byte{byte(len(resp) >> 8), byte(len(resp))}
			frame = append(frame, resp...)
			_, _ = conn.Write(frame)
		}(c)
	}
}

// buildDNSQuery 构造一个最小 DNS 查询（头 12 字节 + 1 问题：example.com A）。
func buildDNSQuery(id uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[4:6], 1) // QDCOUNT=1
	// 问题：example.com A IN
	label := func(out []byte, s string) []byte {
		start := 0
		for i := 0; i < len(s); i++ {
			if s[i] == '.' {
				out = append(out, byte(i-start))
				out = append(out, s[start:i]...)
				start = i + 1
			}
		}
		out = append(out, byte(len(s)-start))
		out = append(out, s[start:]...)
		return append(out, 0)
	}
	q = label(q, "example.com")
	q = binary.BigEndian.AppendUint16(q, 1) // QTYPE A
	q = binary.BigEndian.AppendUint16(q, 1) // QCLASS IN
	return q
}

// echoResponder 回显查询并把 QR 位置 1（合法的最小应答形态，测试只看搬运）。
func echoResponder(query []byte) []byte {
	resp := append([]byte(nil), query...)
	resp[2] |= 0x80
	return resp
}

func startTestDNSForwarder(t *testing.T, remote string) *dnsForwarder {
	t.Helper()
	f, err := startDNSForwarder(dnsForwardConfig{
		Addr:   "127.0.0.1:0",
		Remote: remote,
		Dial: func(ctx context.Context, target string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", target)
		},
		Timeout:       5 * time.Second,
		MaxConcurrent: 16,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestDNSForwardUDPToTCP 验证：UDP 查询被完整搬运到 TCP DNS 远端，应答回显
// 到客户端且 ID 一致。
func TestDNSForwardUDPToTCP(t *testing.T) {
	t.Parallel()
	fake := newFakeTCPDNS(t, echoResponder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	query := buildDNSQuery(0xBEEF)
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 4096)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	resp = resp[:n]
	if len(resp) < 12 {
		t.Fatalf("应答过短: %d 字节", len(resp))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xBEEF {
		t.Fatalf("应答 ID = 0x%04x，应回显查询 ID", binary.BigEndian.Uint16(resp[0:2]))
	}
	if resp[2]&0x80 == 0 {
		t.Fatal("应答未置 QR 位（搬运的是查询而非应答）")
	}
	select {
	case got := <-fake.queries:
		if string(got) != string(query) {
			t.Fatal("远端收到的查询与客户端发送的不一致")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("远端 DNS 未收到查询")
	}
}

// TestDNSForwardDropsResponses 只应答查询（QR=0）；QR=1 的报文直接丢弃。
func TestDNSForwardDropsResponses(t *testing.T) {
	t.Parallel()
	fake := newFakeTCPDNS(t, echoResponder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	response := buildDNSQuery(0x1234)
	response[2] |= 0x80 // QR=1：这是应答
	if _, err := client.Write(response); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1024)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("QR=1 的报文不应被转发/应答")
	}
	select {
	case <-fake.queries:
		t.Fatal("远端不应收到 QR=1 的报文")
	default:
	}
}

// TestDNSForwardTruncatesOversizedResponse 响应超过 UDP 封装上限时在 RR 边界截断并置
// TC 位（客户端按协议回退 TCP 重查）。
func TestDNSForwardTruncatesOversizedResponse(t *testing.T) {
	t.Parallel()
	const rrCount = 120
	responder := func(query []byte) []byte {
		resp := echoResponder(query)
		binary.BigEndian.PutUint16(resp[6:8], rrCount) // ANCOUNT
		// Each RR: compression ptr (2B) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA(4) = 16 bytes
		for i := 0; i < rrCount; i++ {
			resp = append(resp, 0xC0, 0x0C) // pointer to query name
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 4)
			resp = append(resp, 93, 184, 216, byte(i))
		}
		return resp
	}
	fake := newFakeTCPDNS(t, responder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	query := buildDNSQuery(0x0007)
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 65535)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	resp = resp[:n]
	if len(resp) > maxUDPDNSResponse || len(resp) < len(query)+16 {
		t.Fatalf("截断长度 = %d，应在 [%d, %d] 内", len(resp), len(query)+16, maxUDPDNSResponse)
	}
	if resp[2]&0x02 == 0 {
		t.Fatal("截断应答未置 TC 位")
	}
	keptAN := int(binary.BigEndian.Uint16(resp[6:8]))
	if keptAN <= 0 || keptAN >= rrCount {
		t.Fatalf("ANCOUNT 应按完整 RR 边界更新，got %d", keptAN)
	}
	if len(resp) != len(query)+keptAN*16 {
		t.Fatalf("未对齐到 RR 边界：len=%d want=%d", len(resp), len(query)+keptAN*16)
	}
}
