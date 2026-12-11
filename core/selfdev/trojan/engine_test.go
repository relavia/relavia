package trojan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"openproxy/core/selfdev/shadowsocks"
)

// testCert creates a self-signed certificate for 127.0.0.1 /
// localhost and a pool trusting it. Test-only.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// fakeServer is a minimal Trojan server written from the spec
// text (not from any implementation): it reads the request
// header, checks the auth string, then echoes the payload
// back for CONNECT, or echoes each UDP datagram back for UDP
// ASSOCIATE. A wrong auth string closes the connection with
// no response, mirroring the protocol's unobservable auth
// failure.
type fakeServer struct {
	t        *testing.T
	ln       net.Listener
	password string
	authHex  string
}

func startFakeServer(t *testing.T, password string) (*fakeServer, *x509.CertPool) {
	t.Helper()
	cert, pool := testCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, ln: ln, password: password, authHex: AuthHex(password)}
	t.Cleanup(func() { _ = ln.Close() })
	go s.acceptLoop()
	return s, pool
}

func (s *fakeServer) addr() string { return s.ln.Addr().String() }

func (s *fakeServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *fakeServer) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	// auth hex (56) + CRLF
	head := make([]byte, 58)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if string(head[:56]) != s.authHex || head[56] != 0x0D || head[57] != 0x0A {
		return // wrong auth: close silently, no response
	}
	cmd := make([]byte, 1)
	if _, err := io.ReadFull(br, cmd); err != nil {
		return
	}
	// address header
	atyp := make([]byte, 1)
	if _, err := io.ReadFull(br, atyp); err != nil {
		return
	}
	var addrLen int
	switch atyp[0] {
	case 0x01:
		addrLen = 4 + 2
	case 0x04:
		addrLen = 16 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return
		}
		addrLen = int(lb[0]) + 2
	default:
		return
	}
	rest := make([]byte, addrLen+2) // address+port+CRLF
	if _, err := io.ReadFull(br, rest); err != nil {
		return
	}
	switch cmd[0] {
	case CmdConnect:
		_, _ = io.Copy(c, br) // echo payload back
	case CmdUDPAssociate:
		s.handleUDP(c, br)
	}
}

func (s *fakeServer) handleUDP(c net.Conn, br *bufio.Reader) {
	buf := make([]byte, 0, 65535)
	tmp := make([]byte, 4096)
	for {
		// Accumulate until one full packet is decodable.
		for {
			if len(buf) > 0 {
				if _, _, n, err := decodePacket(buf); err == nil {
					pkt := buf[:n]
					buf = append([]byte(nil), buf[n:]...)
					if _, err := c.Write(pkt); err != nil {
						return
					}
					break
				}
			}
			n, err := br.Read(tmp)
			if err != nil {
				return
			}
			buf = append(buf, tmp[:n]...)
		}
	}
}

func testClient(t *testing.T, password string, pool *x509.CertPool) *Client {
	t.Helper()
	c, err := NewClient(Config{Password: password, RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthHex(t *testing.T) {
	// Independent check against the frozen vector A-01
	// (cross-checked in Python by testdata/crosscheck.py).
	if got := AuthHex("trojan-test-001"); got != "f233eaf45239d1c5f64870aa3d5904daacfe7c498d923223efe34508" {
		t.Fatalf("AuthHex mismatch: %s", got)
	}
	if len(AuthHex("x")) != 56 {
		t.Fatalf("auth hex is not 56 chars")
	}
}

func TestDialTCPEcho(t *testing.T) {
	srv, pool := startFakeServer(t, "trojan-test-001")
	client := testClient(t, "trojan-test-001", pool)
	ctx := context.Background()
	conn, err := client.DialTCP(ctx, srv.addr(), shadowsocks.Addr{Host: "203.0.113.7", Port: 443})
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()
	payload := []byte("hello trojan tcp")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: %q", got)
	}
}

func TestDialTCPWrongPassword(t *testing.T) {
	srv, pool := startFakeServer(t, "trojan-test-001")
	client := testClient(t, "wrong-password", pool)
	ctx := context.Background()
	conn, err := client.DialTCP(ctx, srv.addr(), shadowsocks.Addr{Host: "203.0.113.7", Port: 443})
	if err != nil {
		t.Fatalf("DialTCP should succeed at the header stage (auth failure is unobservable): %v", err)
	}
	defer conn.Close()
	// The server closed without answering: a read must fail.
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Write([]byte("probe")); err != nil {
		t.Skipf("write failed first: %v", err)
	}
	if _, err := io.ReadFull(conn, buf); err == nil {
		t.Fatalf("expected a read failure against the wrong-password server, got data")
	}
}

func TestDialUDPEcho(t *testing.T) {
	srv, pool := startFakeServer(t, "trojan-test-001")
	client := testClient(t, "trojan-test-001", pool)
	ctx := context.Background()
	pc, err := client.DialUDP(ctx, srv.addr())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()
	target := shadowsocks.Addr{Host: "8.8.8.8", Port: 53}
	payload := []byte("dns-like payload")
	if _, err := pc.WriteTo(payload, target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 65535)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("udp echo mismatch: %q", buf[:n])
	}
	if from.Host != target.Host || from.Port != target.Port {
		t.Fatalf("udp echo from %v, want %v", from, target)
	}
	// Empty payload packet (spec section 6 item 2: the encoding
	// is defined; acceptance is adjudicated by the rig).
	if _, err := pc.WriteTo(nil, target); err != nil {
		t.Fatalf("WriteTo empty: %v", err)
	}
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom empty: %v", err)
	}
	if n != 0 {
		t.Fatalf("empty echo returned %d bytes", n)
	}
}

func TestDecodePacketErrors(t *testing.T) {
	// Length field longer than the available payload.
	if _, _, _, err := decodePacket([]byte{0x01, 127, 0, 0, 1, 0, 53, 0, 10, 0x0D, 0x0A, 'a', 'b', 'c'}); err == nil {
		t.Fatalf("expected an error for a length field overrunning the packet")
	}
	// Zero length with trailing bytes in a single-packet buffer.
	if _, _, _, err := decodePacket([]byte{0x01, 127, 0, 0, 1, 0, 53, 0, 0, 0x0D, 0x0A, 'x', 'y', 'z', 'w'}); err == nil {
		t.Fatalf("expected an error for a zero-length packet with trailing bytes")
	}
	// Unknown address type.
	if _, _, _, err := decodePacket([]byte{0x02, 0, 0}); err == nil {
		t.Fatalf("expected an error for unknown ATYP")
	}
	// Truncated IPv4 address.
	if _, _, _, err := decodePacket([]byte{0x01, 127, 0}); err == nil {
		t.Fatalf("expected an error for a truncated address")
	}
	// Missing CRLF after the length field.
	pkt, err := EncodeUDPPacket(shadowsocks.Addr{Host: "1.2.3.4", Port: 80}, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	pkt[len(pkt)-3] = 0x00 // corrupt the CR of the CRLF
	if _, _, _, err := decodePacket(pkt); err == nil {
		t.Fatalf("expected an error for a missing CRLF")
	}
	// Round trip: encode then decode.
	pkt, err = EncodeUDPPacket(shadowsocks.Addr{Host: "example.com", Port: 443}, []byte("round-trip"))
	if err != nil {
		t.Fatal(err)
	}
	addr, payload, n, err := decodePacket(pkt)
	if err != nil {
		t.Fatalf("decodePacket: %v", err)
	}
	if n != len(pkt) || string(payload) != "round-trip" || addr.Host != "example.com" || addr.Port != 443 {
		t.Fatalf("round trip mismatch: addr=%v payload=%q consumed=%d/%d", addr, payload, n, len(pkt))
	}
	// UDP packet longer than the 16-bit length field is refused.
	big := make([]byte, 65536)
	if _, err := EncodeUDPPacket(shadowsocks.Addr{Host: "1.2.3.4", Port: 80}, big); err == nil {
		t.Fatalf("expected an error for a >64KiB udp payload")
	}
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(Config{Password: ""}); err == nil {
		t.Fatalf("empty password must be rejected")
	}
	if _, err := NewClient(Config{Password: "ok"}); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
	if _, err := BuildRequestHeader(AuthHex("pw"), 0x02, shadowsocks.Addr{Host: "example.com", Port: 80}); err == nil {
		t.Fatalf("unknown command must be rejected")
	}
	if _, err := BuildRequestHeader(AuthHex("pw"), CmdConnect, shadowsocks.Addr{Host: string(make([]byte, 256)), Port: 80}); err == nil {
		t.Fatalf("256-char domain must be rejected")
	}
	// Binary port encoding spot-check.
	h, err := BuildRequestHeader(AuthHex("trojan-test-001"), CmdConnect, shadowsocks.Addr{Host: "203.0.113.7", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 56+2+1+7+2 {
		t.Fatalf("header length %d, want %d", len(h), 56+2+1+7+2)
	}
	if binary.BigEndian.Uint16(h[len(h)-4:len(h)-2]) != 443 {
		t.Fatalf("header port bytes wrong: %x", h[len(h)-4:])
	}
}
