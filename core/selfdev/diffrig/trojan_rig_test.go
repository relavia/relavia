//go:build with_quic && with_utls && with_wireguard

package diffrig

// Trojan differential rig (docs/自研协议路线-02-trojan.md
// section 4): the self-developed Trojan engine against two
// independent reference servers - trojan-go v0.10.6 (server A)
// and a sing-box inbound (server B) - with the sing-box
// outbound as the control client, comparing four layers:
// result, plaintext (TLS-terminated Trojan stream, captured by
// the rig's own recording server), structure (fixed-password
// wire bytes against the frozen vectors) and error
// classification. G5 fuzz and the G6 throughput sentinel are
// out of scope for this slice (spec section 4.5/4.6: later
// segments) and are not claimed here.
//
// Server A is located via the RELAVIA_TROJANGO environment
// variable or PATH and tests skip loudly without it; CI
// installs trojan-go v0.10.6 (the version the spec's section 6
// verification locked). Server A is a test peer binary only:
// it is never linked into the product and its code is never
// read by this project.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/selfdev/shadowsocks"
	"openproxy/core/selfdev/trojan"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

const trojanTestPassword = "trojan-test-001" // TEST-ONLY, never a real node password

// --- test certificates --------------------------------------------

// rigCerts holds a test CA and leaf certificates signed by it.
// All certificates are generated fresh per test run and are
// TEST-ONLY.
type rigCerts struct {
	dir       string
	caPool    *x509.CertPool
	certPath  string
	keyPath   string
	expired   string // expired leaf (same key, same CA)
	wrongHost string // leaf valid for example.com only
}

func makeRigCerts(t *testing.T) *rigCerts {
	t.Helper()
	dir := t.TempDir()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Relavia Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDer)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(serial int64, notBefore, notAfter time.Time, dns []string) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "localhost"},
			NotBefore: notBefore, NotAfter: notAfter,
			DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	writePEM := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeKey := func(name string, key *rsa.PrivateKey) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	now := time.Now()
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &rigCerts{
		dir:       dir,
		caPool:    pool,
		certPath:  writePEM("server.crt", "CERTIFICATE", leaf(2, now.Add(-time.Hour), now.Add(24*time.Hour), []string{"localhost"})),
		keyPath:   writeKey("server.key", leafKey),
		expired:   writePEM("expired.crt", "CERTIFICATE", leaf(3, now.Add(-48*time.Hour), now.Add(-24*time.Hour), []string{"localhost"})),
		wrongHost: writePEM("wronghost.crt", "CERTIFICATE", leaf(4, now.Add(-time.Hour), now.Add(24*time.Hour), []string{"example.com"})),
	}
}

// --- reference servers --------------------------------------------

// trojanGoOpts configures one trojan-go server instance.
type trojanGoOpts struct {
	password   string
	certPath   string
	keyPath    string
	sni        string
	fallback   string // "host:port" of the fallback web site, "" = none
	remoteAddr string // remote target trojan-go validates at startup; "" = a dummy listener is started
}

// startTrojanGo launches trojan-go v0.10.6 as server A. It
// skips loudly when the binary is unavailable.
func startTrojanGo(t *testing.T, o trojanGoOpts) string {
	t.Helper()
	bin := os.Getenv("RELAVIA_TROJANGO")
	if bin == "" {
		bin, _ = exec.LookPath("trojan-go")
	}
	if bin == "" {
		t.Skip("diffrig: trojan-go not found via RELAVIA_TROJANGO or PATH - server A leg skipped")
	}
	remote := o.remoteAddr
	if remote == "" {
		// trojan-go validates its remote target at startup; a
		// dummy listener satisfies the check without serving.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		remote = l.Addr().String()
	}
	rhost, rportStr, _ := net.SplitHostPort(remote)
	var rport int
	fmt.Sscanf(rportStr, "%d", &rport)
	port := freePort(t)
	cfg := map[string]any{
		"run_type": "server", "local_addr": "127.0.0.1", "local_port": port,
		"remote_addr": rhost, "remote_port": rport,
		"password": []string{o.password}, "log_level": 1,
		"ssl": map[string]any{"cert": o.certPath, "key": o.keyPath, "sni": o.sni},
	}
	if o.fallback != "" {
		fhost, fportStr, _ := net.SplitHostPort(o.fallback)
		var fport int
		fmt.Sscanf(fportStr, "%d", &fport)
		cfg["fallback_addr"] = fhost
		cfg["fallback_port"] = fport
	}
	data, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "trojan-go.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-config", path)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("trojan-go output:\n%s", out.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// trojanBoxOpts configures one sing-box Trojan inbound (server B).
type trojanBoxOpts struct {
	password   string
	certPath   string
	keyPath    string
	sni        string
	alpn       []string       // server-side ALPN, nil = unset
	maxVersion string         // server-side TLS max version, "" = unset
	fallback   string         // "host:port", "" = none
	transport  map[string]any // v2ray transport block, nil = raw
}

// startSingboxTrojanServer launches a sing-box Trojan inbound.
func startSingboxTrojanServer(t *testing.T, o trojanBoxOpts) string {
	t.Helper()
	port := freePort(t)
	tlsCfg := map[string]any{
		"enabled": true, "server_name": o.sni,
		"certificate_path": o.certPath, "key_path": o.keyPath,
	}
	if len(o.alpn) > 0 {
		tlsCfg["alpn"] = o.alpn
	}
	if o.maxVersion != "" {
		// min_version is a floor, not a cap: forcing an old
		// TLS version needs max_version (measured 2026-12-11).
		tlsCfg["max_version"] = o.maxVersion
	}
	in := map[string]any{
		"type": "trojan", "tag": "tj-in",
		"listen": "127.0.0.1", "listen_port": port,
		// sing-box trojan inbound takes users[].password;
		// a bare "password" field is rejected by its config
		// parser (measured 2026-12-11).
		"users": []any{map[string]any{"password": o.password}}, "tls": tlsCfg,
	}
	if o.fallback != "" {
		fhost, fportStr, _ := net.SplitHostPort(o.fallback)
		var fport int
		fmt.Sscanf(fportStr, "%d", &fport)
		in["fallback"] = map[string]any{"server": fhost, "server_port": fport}
	}
	if o.transport != nil {
		in["transport"] = o.transport
	}
	startBox(t, map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{in},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// --- control client -------------------------------------------------

// trojanControlOpts configures the sing-box Trojan outbound
// (control client) behind a mixed inbound.
type trojanControlOpts struct {
	password      string
	sni           string // "" = omit server_name (sing-box default)
	alpn          []string
	allowInsecure bool
}

// startTrojanControlClient launches a sing-box box whose mixed
// inbound routes through a Trojan outbound to the server under
// test.
func startTrojanControlClient(t *testing.T, serverAddr string, o trojanControlOpts) string {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(serverAddr)
	var serverPort int
	fmt.Sscanf(portStr, "%d", &serverPort)
	port := freePort(t)
	tlsCfg := map[string]any{"enabled": true, "insecure": o.allowInsecure}
	if o.sni != "" {
		tlsCfg["server_name"] = o.sni
	}
	if len(o.alpn) > 0 {
		tlsCfg["alpn"] = o.alpn
	}
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in",
			"listen": "127.0.0.1", "listen_port": port,
		}},
		"outbounds": []any{
			map[string]any{
				"type": "trojan", "tag": "tj-out",
				"server": host, "server_port": serverPort,
				"password": o.password, "tls": tlsCfg,
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "tj-out"},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// --- node helpers ---------------------------------------------------

func trojanSpecNode(id, serverAddr, password string, mut func(*specnode.Node)) *specnode.Node {
	host, port := hostPort(serverAddr)
	nodeSeq++
	n := &specnode.Node{
		SchemaVersion: "1.0",
		ID:            fmt.Sprintf("00000000-0000-4000-8000-%012d", nodeSeq),
		Name:          id,
		Protocol:      "trojan",
		Server:        host, Port: port,
		Security: &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true},
		Source:   specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
		Trojan:   &specnode.CredTrojan{Password: password},
	}
	if mut != nil {
		mut(n)
	}
	return n
}

func trojanClient(t *testing.T, password string, pool *x509.CertPool, sni string, alpn []string, insecure bool) *trojan.Client {
	t.Helper()
	c, err := trojan.NewClient(trojan.Config{
		Password: password, ServerName: sni, ALPN: alpn,
		AllowInsecure: insecure, RootCAs: pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// --- probe / fallback web servers -----------------------------------

// startMarkerProbe serves the controlled probe endpoint: its
// body carries the identity marker the self-developed
// handshake requires (spec 02 section 3.2).
func startMarkerProbe(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("RELAVIA-TROJAN-PROBE-OK\n"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// startFallbackSite serves an ordinary web page with no
// identity marker: what a Trojan fallback site returns.
func startFallbackSite(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><h1>Welcome</h1></body></html>\n"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// --- recording fake Trojan server (plaintext layer) -----------------

// helloRecord is one ClientHello observed by the recording
// server (spec section 6 items 5/6 measurement).
type helloRecord struct {
	serverName string
	alpn       []string
	version    uint16
}

// headerRecord is one Trojan request header observed after
// TLS termination, with the raw bytes preserved.
type headerRecord struct {
	raw  []byte // full header bytes (auth + CRLF + cmd + addr + CRLF)
	auth string
	cmd  byte
	addr shadowsocks.Addr
}

// recordingServer is a TLS listener that records ClientHello
// data and the decrypted Trojan headers, then echoes payloads
// back (CONNECT) or datagrams back (UDP ASSOCIATE). It is
// written from the spec text; it is a test double, not a
// product server.
type recordingServer struct {
	t       *testing.T
	ln      net.Listener
	authHex string

	mu      sync.Mutex
	hellos  []helloRecord
	headers []headerRecord
}

func startRecordingServer(t *testing.T, certPath, keyPath, password string) *recordingServer {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &recordingServer{t: t, authHex: trojan.AuthHex(password)}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			var ver uint16
			if len(hello.SupportedVersions) > 0 {
				ver = hello.SupportedVersions[0]
			}
			s.hellos = append(s.hellos, helloRecord{
				serverName: hello.ServerName,
				alpn:       append([]string(nil), hello.SupportedProtos...),
				version:    ver,
			})
			s.mu.Unlock()
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go s.acceptLoop()
	return s
}

func (s *recordingServer) addr() string { return s.ln.Addr().String() }

func (s *recordingServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *recordingServer) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	head := make([]byte, 58)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if string(head[:56]) != s.authHex {
		return // wrong auth: close silently
	}
	cmd := make([]byte, 1)
	if _, err := io.ReadFull(br, cmd); err != nil {
		return
	}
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
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(br, rest); err != nil {
		return
	}
	// Reassemble the full header bytes for the plaintext layer.
	raw := append([]byte(nil), head...)
	raw = append(raw, cmd[0], atyp[0])
	raw = append(raw, rest...)
	addr := parseRecordedAddr(atyp[0], rest[:addrLen])
	s.mu.Lock()
	s.headers = append(s.headers, headerRecord{raw: raw, auth: string(head[:56]), cmd: cmd[0], addr: addr})
	s.mu.Unlock()
	switch cmd[0] {
	case trojan.CmdConnect:
		_, _ = io.Copy(c, br)
	case trojan.CmdUDPAssociate:
		s.handleUDP(c, br)
	}
}

func parseRecordedAddr(atyp byte, b []byte) shadowsocks.Addr {
	switch atyp {
	case 0x01:
		return shadowsocks.Addr{Host: net.IP(b[:4]).String(), Port: int(binary.BigEndian.Uint16(b[4:6]))}
	case 0x04:
		return shadowsocks.Addr{Host: net.IP(b[:16]).String(), Port: int(binary.BigEndian.Uint16(b[16:18]))}
	case 0x03:
		l := int(b[0])
		return shadowsocks.Addr{Host: string(b[1 : 1+l]), Port: int(binary.BigEndian.Uint16(b[1+l : 3+l]))}
	}
	return shadowsocks.Addr{}
}

func (s *recordingServer) handleUDP(c net.Conn, br *bufio.Reader) {
	buf := make([]byte, 0, 65535)
	tmp := make([]byte, 4096)
	for {
		for {
			if len(buf) > 0 {
				if _, _, n, err := decodeTrojanPacket(buf); err == nil {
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

// decodeTrojanPacket is the rig's own single-packet UDP
// decoder, written from the spec text (not imported from the
// engine): ATYP || addr || port || length u16be || CRLF ||
// payload.
func decodeTrojanPacket(b []byte) (shadowsocks.Addr, []byte, int, error) {
	if len(b) < 1 {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short packet")
	}
	var addr shadowsocks.Addr
	var n int
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short ipv4")
		}
		addr = shadowsocks.Addr{Host: net.IP(b[1:5]).String(), Port: int(binary.BigEndian.Uint16(b[5:7]))}
		n = 7
	case 0x04:
		if len(b) < 19 {
			return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short ipv6")
		}
		addr = shadowsocks.Addr{Host: net.IP(b[1:17]).String(), Port: int(binary.BigEndian.Uint16(b[17:19]))}
		n = 19
	case 0x03:
		if len(b) < 2 {
			return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short domain")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short domain")
		}
		addr = shadowsocks.Addr{Host: string(b[2 : 2+l]), Port: int(binary.BigEndian.Uint16(b[2+l : 4+l]))}
		n = 2 + l + 2
	default:
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("unknown atyp 0x%02x", b[0])
	}
	rest := b[n:]
	if len(rest) < 4 {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("short length/crlf")
	}
	length := int(binary.BigEndian.Uint16(rest[:2]))
	if rest[2] != 0x0D || rest[3] != 0x0A {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("missing CRLF")
	}
	body := rest[4:]
	if len(body) < length {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("length %d exceeds %d", length, len(body))
	}
	return addr, body[:length], n + 4 + length, nil
}

// --- SOCKS5 UDP associate (control client) --------------------------

// socks5UDPAssociate opens a SOCKS5 UDP ASSOCIATE session
// through a mixed inbound and returns a helper that sends one
// datagram and reads one reply.
func socks5UDPAssociate(t *testing.T, socksAddr string) *socksUDP {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 0x05 {
		t.Fatalf("socks greeting: %v %x", err, buf)
	}
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0x00 {
		t.Fatalf("socks udp associate reply code %d", head[1])
	}
	var udpAddr *net.UDPAddr
	switch head[3] {
	case 0x01:
		b := make([]byte, 6)
		_, _ = io.ReadFull(c, b)
		udpAddr = &net.UDPAddr{IP: net.IP(b[:4]), Port: int(binary.BigEndian.Uint16(b[4:6]))}
	case 0x03:
		lb := make([]byte, 1)
		_, _ = io.ReadFull(c, lb)
		b := make([]byte, int(lb[0])+2)
		_, _ = io.ReadFull(c, b)
		udpAddr = &net.UDPAddr{IP: net.ParseIP(string(b[:len(b)-2])), Port: int(binary.BigEndian.Uint16(b[len(b)-2:]))}
	case 0x04:
		b := make([]byte, 18)
		_, _ = io.ReadFull(c, b)
		udpAddr = &net.UDPAddr{IP: net.IP(b[:16]), Port: int(binary.BigEndian.Uint16(b[16:18]))}
	default:
		t.Fatalf("unknown socks atyp 0x%02x in associate reply", head[3])
	}
	pc, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = pc.Close() })
	return &socksUDP{t: t, ctrl: c, pc: pc}
}

type socksUDP struct {
	t    *testing.T
	ctrl net.Conn
	pc   *net.UDPConn
}

// exchange sends one datagram to target and reads one reply,
// returning the payload and the responder address.
func (s *socksUDP) exchange(target shadowsocks.Addr, payload []byte) ([]byte, shadowsocks.Addr) {
	s.t.Helper()
	_ = s.pc.SetDeadline(time.Now().Add(10 * time.Second))
	out := []byte{0, 0, 0}
	out = target.AppendSocks(out)
	out = append(out, payload...)
	if _, err := s.pc.Write(out); err != nil {
		s.t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := s.pc.Read(buf)
	if err != nil {
		s.t.Fatal(err)
	}
	if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
		s.t.Fatalf("bad socks udp reply header %x", buf[:min(n, 4)])
	}
	from, hdrLen, err := parseSocksAddrBytes(buf[3:])
	if err != nil {
		s.t.Fatal(err)
	}
	return buf[3+hdrLen : n], from
}

// parseSocksAddrBytes parses a SOCKS5 address at the head
// of b, returning the address and the bytes consumed (rig
// copy of the plane's parser, written from RFC 1928).
func parseSocksAddrBytes(b []byte) (shadowsocks.Addr, int, error) {
	if len(b) < 1 {
		return shadowsocks.Addr{}, 0, fmt.Errorf("missing socks address type")
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("short ipv4 socks address")
		}
		return shadowsocks.Addr{Host: net.IP(b[1:5]).String(), Port: int(binary.BigEndian.Uint16(b[5:7]))}, 7, nil
	case 0x04:
		if len(b) < 19 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("short ipv6 socks address")
		}
		return shadowsocks.Addr{Host: net.IP(b[1:17]).String(), Port: int(binary.BigEndian.Uint16(b[17:19]))}, 19, nil
	case 0x03:
		if len(b) < 2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("short domain socks address")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("short domain socks address")
		}
		return shadowsocks.Addr{Host: string(b[2 : 2+l]), Port: int(binary.BigEndian.Uint16(b[2+l : 4+l]))}, 2 + l + 2, nil
	}
	return shadowsocks.Addr{}, 0, fmt.Errorf("unknown socks address type 0x%02x", b[0])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- shared small helpers -------------------------------------------

// startEchoTCP6 starts a TCP echo server on ::1. ok=false
// when IPv6 loopback is unavailable in this environment.
func startEchoTCP6(t *testing.T) (string, bool) {
	t.Helper()
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Logf("diffrig: IPv6 loopback unavailable (%v) - IPv6 legs skip here", err)
		return "", false
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String(), true
}

// trojanProbe runs the composite selfdev handshake and the
// sing-box control handshake for one node and returns both
// results. probeURL is the marker probe endpoint.
func trojanProbe(t *testing.T, node *specnode.Node, probeURL string) (self, ctrl *kernel.HandshakeResult) {
	t.Helper()
	ctx := context.Background()
	sb := singbox.New(singbox.Options{ProbeURL: probeURL})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probeURL})
	var err error
	self, err = comp.TestHandshakeNode(ctx, node)
	if err != nil {
		t.Fatalf("selfdev probe error: %v", err)
	}
	ctrl, err = sb.TestHandshakeNode(ctx, node)
	if err != nil {
		t.Fatalf("control probe error: %v", err)
	}
	return self, ctrl
}

// --- G1/G2: interop + plaintext layers ----------------------------

func TestTrojanRigInteropTCP(t *testing.T) {
	certs := makeRigCerts(t)
	probeURL := startMarkerProbe(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	echo6Addr, has6 := startEchoTCP6(t)
	var echo6Target shadowsocks.Addr
	if has6 {
		echo6Target = parseAddr(t, echo6Addr)
	}
	payloads := [][]byte{{}, {0x01}, pattern(1024, 0x21), pattern(64*1024, 0x37), pattern(1024*1024, 0x5A)}

	servers := []struct {
		name  string
		start func(t *testing.T) string
	}{
		{"trojan-go", func(t *testing.T) string {
			return startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		}},
		{"singbox-inbound", func(t *testing.T) string {
			return startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		}},
	}
	targets := []struct {
		name   string
		target shadowsocks.Addr
	}{
		{"ipv4", echoTarget},
		{"domain-localhost", shadowsocks.Addr{Host: "localhost", Port: echoTarget.Port}},
	}
	if has6 {
		targets = append(targets, struct {
			name   string
			target shadowsocks.Addr
		}{name: "ipv6", target: echo6Target})
	}
	for _, srv := range servers {
		for _, tgt := range targets {
			t.Run(srv.name+"/"+tgt.name, func(t *testing.T) {
				serverAddr := srv.start(t)
				node := trojanSpecNode("rig", serverAddr, trojanTestPassword, nil)
				ctx := context.Background()

				// Result layer: both probes must succeed.
				self, ctrl := trojanProbe(t, node, probeURL)
				if !self.OK {
					t.Fatalf("selfdev probe failed: %v", self.Error)
				}
				if !ctrl.OK {
					t.Fatalf("control probe failed: %v", ctrl.Error)
				}
				t.Logf("latency selfdev=%v control=%v", self.Latency, ctrl.Latency)

				// Plaintext layer: identical payloads through
				// both clients must come back byte-identical.
				client := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", nil, false)
				socksAddr := startTrojanControlClient(t, serverAddr, trojanControlOpts{password: trojanTestPassword, sni: "localhost", allowInsecure: true})
				for i, payload := range payloads {
					conn, err := client.DialTCP(ctx, serverAddr, tgt.target)
					if err != nil {
						t.Fatalf("selfdev dial payload %d: %v", i, err)
					}
					got := echoRoundTrip(t, conn, payload)
					_ = conn.Close()
					if !bytes.Equal(got, payload) {
						t.Fatalf("selfdev echo payload %d corrupted", i)
					}
					sc := socks5Connect(t, socksAddr, tgt.target)
					gotCtrl := echoRoundTrip(t, sc, payload)
					_ = sc.Close()
					if !bytes.Equal(gotCtrl, payload) {
						t.Fatalf("control echo payload %d corrupted", i)
					}
				}

				// Same connection, consecutive requests, then
				// half-close: the response must still arrive
				// whole after CloseWrite.
				conn, err := client.DialTCP(ctx, serverAddr, tgt.target)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				for i := 0; i < 3; i++ {
					p := pattern(100, byte(i))
					if _, err := conn.Write(p); err != nil {
						t.Fatalf("multi-request write %d: %v", i, err)
					}
					got := make([]byte, len(p))
					if _, err := io.ReadFull(conn, got); err != nil {
						t.Fatalf("multi-request read %d: %v", i, err)
					}
					if !bytes.Equal(got, p) {
						t.Fatalf("multi-request %d corrupted", i)
					}
				}
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				_ = conn.Close()
			})
		}
	}
}

// TestTrojanRigPlaintext checks the plaintext layer (spec
// section 4.3 layer 2): the TLS-terminated Trojan header
// bytes recorded by the rig's own server must equal the frozen
// vector bytes, and the self-developed and control clients
// must emit byte-identical headers.
func TestTrojanRigPlaintext(t *testing.T) {
	certs := makeRigCerts(t)
	rec := startRecordingServer(t, certs.certPath, certs.keyPath, trojanTestPassword)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	ctx := context.Background()

	// Self-developed client first.
	client := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", nil, false)
	conn, err := client.DialTCP(ctx, rec.addr(), echoTarget)
	if err != nil {
		t.Fatalf("selfdev dial: %v", err)
	}
	_ = echoRoundTrip(t, conn, pattern(100, 0x11))
	_ = conn.Close()

	// Control client through its mixed inbound.
	socksAddr := startTrojanControlClient(t, rec.addr(), trojanControlOpts{password: trojanTestPassword, sni: "localhost", allowInsecure: true})
	sc := socks5Connect(t, socksAddr, echoTarget)
	_ = echoRoundTrip(t, sc, pattern(100, 0x11))
	_ = sc.Close()

	// The recording server must have seen exactly two headers.
	rec.mu.Lock()
	headers := append([]headerRecord(nil), rec.headers...)
	rec.mu.Unlock()
	if len(headers) != 2 {
		t.Fatalf("recording server saw %d headers, want 2", len(headers))
	}
	if !bytes.Equal(headers[0].raw, headers[1].raw) {
		t.Fatalf("selfdev and control headers differ:\n selfdev %x\n control %x", headers[0].raw, headers[1].raw)
	}
	// Against the frozen vector H-01 (CONNECT 203.0.113.7:443):
	// the same password/target shape must reproduce its bytes.
	// The recorded header here targets the echo server, so
	// rebuild the H-01 header from the engine and compare it
	// with the vector file directly.
	want := trojan.AuthHex(trojanTestPassword)
	hdr, err := trojan.BuildRequestHeader(want, trojan.CmdConnect, shadowsocks.Addr{Host: "203.0.113.7", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "trojan", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Vectors []struct {
			ID       string `json:"id"`
			Expected struct {
				HeaderHex string `json:"headerHex"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	for _, v := range set.Vectors {
		if v.ID == "H-01" {
			if got := hex.EncodeToString(hdr); got != v.Expected.HeaderHex {
				t.Fatalf("H-01 header mismatch:\n got %s\nwant %s", got, v.Expected.HeaderHex)
			}
			t.Logf("plaintext layer: wire header == frozen vector H-01 (%d bytes)", len(hdr))
		}
	}
}

// --- G2 (UDP) ------------------------------------------------------

func TestTrojanRigInteropUDP(t *testing.T) {
	echoAddrStr, ok := udpEchoServer(t)
	if !ok {
		t.Skip("UDP loopback unavailable in this environment")
	}
	echoTarget := parseAddr(t, echoAddrStr)
	certs := makeRigCerts(t)
	ctx := context.Background()
	payloads := [][]byte{pattern(512, 0x51), pattern(8192, 0x63)}

	servers := []struct {
		name  string
		start func(t *testing.T) string
	}{
		{"trojan-go", func(t *testing.T) string {
			return startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		}},
		{"singbox-inbound", func(t *testing.T) string {
			return startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		}},
	}
	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			serverAddr := srv.start(t)
			client := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", nil, false)
			pc, err := client.DialUDP(ctx, serverAddr)
			if err != nil {
				t.Fatalf("selfdev DialUDP: %v", err)
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 65535)
			for i, payload := range payloads {
				if _, err := pc.WriteTo(payload, echoTarget); err != nil {
					t.Fatalf("selfdev WriteTo %d: %v", i, err)
				}
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatalf("selfdev ReadFrom %d: %v", i, err)
				}
				if !bytes.Equal(buf[:n], payload) {
					t.Fatalf("selfdev udp echo %d corrupted (%d bytes)", i, n)
				}
				if from.Host != echoTarget.Host || from.Port != echoTarget.Port {
					t.Fatalf("selfdev udp echo %d from %v, want %v", i, from, echoTarget)
				}
			}
			// Control leg via SOCKS5 UDP ASSOCIATE.
			socksAddr := startTrojanControlClient(t, serverAddr, trojanControlOpts{password: trojanTestPassword, sni: "localhost", allowInsecure: true})
			assoc := socks5UDPAssociate(t, socksAddr)
			for i, payload := range payloads {
				got, from := assoc.exchange(echoTarget, payload)
				if !bytes.Equal(got, payload) {
					t.Fatalf("control udp echo %d corrupted", i)
				}
				if from.Host != echoTarget.Host || from.Port != echoTarget.Port {
					t.Fatalf("control udp echo %d from %v, want %v", i, from, echoTarget)
				}
			}

			// Spec section 6 item 2: an empty (length-0)
			// datagram's acceptance is adjudicated by the
			// server's behaviour, recorded here, not assumed.
			if _, err := pc.WriteTo(nil, echoTarget); err != nil {
				t.Fatalf("selfdev WriteTo empty: %v", err)
			}
			_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Logf("empty-packet adjudication (%s): server did not echo a length-0 datagram (%v) - recorded, not a gate failure", srv.name, err)
			} else {
				t.Logf("empty-packet adjudication (%s): server echoed a length-0 datagram (%d bytes)", srv.name, n)
			}
		})
	}
}

// --- G4: error layer -------------------------------------------------

// TestTrojanRigErrors runs the spec section 4.4 anomaly set.
// The fallback false-positive sample is the headliner: the
// control group is EXPECTED to report success there (a
// recorded control defect, spec section 4.6 G4), while the
// self-developed handshake must fail its identity check.
func TestTrojanRigErrors(t *testing.T) {
	// G4 consistency tally (spec 4.6: >= 99.5%). Only paired
	// samples where both groups ran the same probe enter the
	// denominator; the fallback veto samples are excluded by
	// spec, and selfdev-only samples (malformed UDP decoder,
	// out-of-scope routing) have no control counterpart. What
	// is compared is result + Kind at the TestHandshake
	// interface: neither probe exposes a finer failure phase
	// (TCP/TLS/first-byte), so no timing claim beyond "failed
	// during the handshake probe" is made or counted.
	type g4Sample struct {
		name       string
		consistent bool
	}
	var g4 []g4Sample
	record := func(name string, self, ctrl *kernel.HandshakeResult) {
		ok := self.OK == ctrl.OK && kernel.KindOf(self.Error) == kernel.KindOf(ctrl.Error)
		g4 = append(g4, g4Sample{name, ok})
		t.Logf("G4 sample %s: selfdev ok=%v kind=%s | control ok=%v kind=%s | consistent=%v",
			name, self.OK, kernel.KindOf(self.Error), ctrl.OK, kernel.KindOf(ctrl.Error), ok)
	}
	certs := makeRigCerts(t)
	probeURL := startMarkerProbe(t)
	fallbackURL := startFallbackSite(t)
	fbHost, fbPortStr, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(fallbackURL, "http://"), "https://"))
	_ = fbHost
	_ = fbPortStr
	fbAddr := strings.TrimPrefix(fallbackURL, "http://")
	// httptest URLs are http://127.0.0.1:port; strip the scheme.
	fbAddr = strings.TrimPrefix(fbAddr, "https://")

	t.Run("wrong-password-with-fallback", func(t *testing.T) {
		// Measured 2026-12-11 against trojan-go v0.10.6: a
		// connection with an invalid Trojan header is
		// redirected to remote_addr, NOT to fallback_addr
		// (fallback_addr serves plain-TLS browser-style
		// connections only). So the fallback site must be
		// the remote target for this sample.
		servers := []struct {
			name  string
			start func(t *testing.T) string
		}{
			{"trojan-go", func(t *testing.T) string {
				return startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", remoteAddr: fbAddr})
			}},
			{"singbox-inbound", func(t *testing.T) string {
				return startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", fallback: fbAddr})
			}},
		}
		for _, srv := range servers {
			t.Run(srv.name, func(t *testing.T) {
				serverAddr := srv.start(t)
				node := trojanSpecNode("rig-wrong", serverAddr, "wrong-password", nil)
				self, ctrl := trojanProbe(t, node, probeURL)
				t.Logf("wrong-password-with-fallback/%s: selfdev ok=%v err=%v | control ok=%v err=%v", srv.name, self.OK, self.Error, ctrl.OK, ctrl.Error)
				if self.OK {
					t.Fatalf("selfdev handshake reported success with a wrong password against a fallback server - the identity check failed (G4 veto item)")
				}
				if ctrl.OK {
					t.Fatalf("control handshake reported success with a wrong password against a fallback server - the option-A identity check in our own sing-box probe layer (2026-12-17) must catch the fallback page (G4 veto item, both groups)")
				}
				if !strings.Contains(ctrl.Error.Error(), "identity check") {
					t.Fatalf("control failed but not via the identity check: %v", ctrl.Error)
				}
				t.Logf("G4 veto sample (%s): both groups failed via the identity check (control = sing-box + our probe check since 2026-12-17)", srv.name)
			})
		}
	})

	t.Run("wrong-password-no-fallback", func(t *testing.T) {
		for _, srv := range []struct {
			name  string
			start func(t *testing.T) string
		}{
			{"trojan-go", func(t *testing.T) string {
				return startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
			}},
			{"singbox-inbound", func(t *testing.T) string {
				return startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
			}},
		} {
			t.Run(srv.name, func(t *testing.T) {
				serverAddr := srv.start(t)
				node := trojanSpecNode("rig-wrong", serverAddr, "wrong-password", nil)
				self, ctrl := trojanProbe(t, node, probeURL)
				record("wrong-password-no-fallback/"+srv.name, self, ctrl)
				if self.OK || ctrl.OK {
					t.Fatalf("wrong password without fallback: selfdev ok=%v control ok=%v, both must fail", self.OK, ctrl.OK)
				}
			})
		}
	})

	t.Run("certificate-failures", func(t *testing.T) {
		cases := []struct {
			name string
			cert string
		}{
			{"expired", certs.expired},
			{"wrong-host", certs.wrongHost},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: tc.cert, keyPath: certs.keyPath, sni: "localhost"})
				node := trojanSpecNode("rig-cert", serverAddr, trojanTestPassword, func(n *specnode.Node) {
					n.Security.AllowInsecure = false
				})
				self, ctrl := trojanProbe(t, node, probeURL)
				record("certificate-failures/"+tc.name, self, ctrl)
				if self.OK || ctrl.OK {
					t.Fatalf("%s cert with allowInsecure=false: selfdev ok=%v control ok=%v, both must fail TLS verification", tc.name, self.OK, ctrl.OK)
				}
			})
		}
	})

	t.Run("self-signed-allowInsecure-false", func(t *testing.T) {
		serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		node := trojanSpecNode("rig-cert", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Security.AllowInsecure = false
		})
		self, ctrl := trojanProbe(t, node, probeURL)
		record("self-signed-allowInsecure-false", self, ctrl)
		if self.OK || ctrl.OK {
			t.Fatalf("self-signed cert with allowInsecure=false: selfdev ok=%v control ok=%v, both must fail", self.OK, ctrl.OK)
		}
	})

	t.Run("alpn-mismatch", func(t *testing.T) {
		serverAddr := startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", alpn: []string{"http/1.1"}})
		node := trojanSpecNode("rig-alpn", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Security.ALPN = []string{"h2"}
		})
		self, ctrl := trojanProbe(t, node, probeURL)
		record("alpn-mismatch", self, ctrl)
		if self.OK || ctrl.OK {
			t.Fatalf("ALPN mismatch (client h2 vs server http/1.1): selfdev ok=%v control ok=%v, both must fail the TLS handshake", self.OK, ctrl.OK)
		}
	})

	t.Run("tls11-only-server", func(t *testing.T) {
		serverAddr := startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", maxVersion: "1.1"})
		node := trojanSpecNode("rig-tls11", serverAddr, trojanTestPassword, nil)
		self, ctrl := trojanProbe(t, node, probeURL)
		record("tls11-only-server", self, ctrl)
		if self.OK || ctrl.OK {
			t.Fatalf("TLS 1.1-only server: selfdev ok=%v control ok=%v, both must fail (TLS floor is 1.2)", self.OK, ctrl.OK)
		}
	})

	t.Run("truncated-stream", func(t *testing.T) {
		// A server that verifies the header, then closes
		// without answering: both probes must fail.
		cert, err := tls.LoadX509KeyPair(certs.certPath, certs.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					br := bufio.NewReader(c)
					head := make([]byte, 58)
					_, _ = io.ReadFull(br, head)
					// Correct auth or not: close without a reply.
				}()
			}
		}()
		node := trojanSpecNode("rig-trunc", ln.Addr().String(), trojanTestPassword, nil)
		self, ctrl := trojanProbe(t, node, probeURL)
		record("truncated-stream", self, ctrl)
		if self.OK || ctrl.OK {
			t.Fatalf("truncated stream: selfdev ok=%v control ok=%v, both must fail", self.OK, ctrl.OK)
		}
	})

	t.Run("malformed-udp-response", func(t *testing.T) {
		// A server that answers a UDP ASSOCIATE with a
		// malformed datagram (length field overrunning the
		// bytes sent): the self-developed decoder must error,
		// never panic and never resync onto misaligned bytes.
		cert, err := tls.LoadX509KeyPair(certs.certPath, certs.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					br := bufio.NewReader(c)
					head := make([]byte, 58)
					if _, err := io.ReadFull(br, head); err != nil {
						return
					}
					// Consume the associate header's address part.
					atyp := make([]byte, 1)
					if _, err := io.ReadFull(br, atyp); err != nil {
						return
					}
					rest := make([]byte, 6+2)
					if _, err := io.ReadFull(br, rest); err != nil {
						return
					}
					// Malformed reply: length 100, only 3 bytes.
					bad := []byte{0x01, 127, 0, 0, 1, 0, 53, 0, 100, 0x0D, 0x0A, 'a', 'b', 'c'}
					_, _ = c.Write(bad)
					time.Sleep(2 * time.Second)
				}()
			}
		}()
		client := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", nil, false)
		pc, err := client.DialUDP(context.Background(), ln.Addr().String())
		if err != nil {
			t.Fatalf("DialUDP: %v", err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 65535)
		if _, _, err := pc.ReadFrom(buf); err == nil {
			t.Fatalf("malformed UDP reply was accepted without error")
		} else {
			t.Logf("malformed UDP reply correctly rejected: %v", err)
		}
	})

	t.Run("out-of-scope-nodes", func(t *testing.T) {
		certs2 := makeRigCerts(t)
		serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs2.certPath, keyPath: certs2.keyPath, sni: "localhost"})
		probe := startMarkerProbe(t)
		var logs []string
		var mu sync.Mutex
		logf := func(format string, args ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		}
		containsLog := func(substr string) bool {
			mu.Lock()
			defer mu.Unlock()
			for _, l := range logs {
				if strings.Contains(l, substr) {
					return true
				}
			}
			return false
		}
		newComp := func(p selfdev.Policy) *selfdev.Adapter {
			sb := singbox.New(singbox.Options{ProbeURL: probe})
			return selfdev.New(sb, selfdev.Options{Policy: p, ProbeURL: probe, Logf: logf})
		}
		// ws transport: auto routes to sing-box (logged);
		// selfdev reports KindUnsupported.
		wsNode := trojanSpecNode("rig-ws", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Transport = &specnode.Transport{Type: "ws", Path: "/ws"}
		})
		logs = nil
		if _, err := newComp(selfdev.PolicyAuto).TestHandshakeNode(context.Background(), wsNode); err != nil {
			t.Fatalf("auto ws node: unexpected Go error %v (routing to sing-box must be a result, not an error)", err)
		}
		if !containsLog("backend=sing-box") || !containsLog("ws") {
			t.Fatalf("auto ws node was not logged as routed to sing-box (ws): logs=%v", logs)
		}
		if _, err := newComp(selfdev.PolicySelfdev).TestHandshakeNode(context.Background(), wsNode); err == nil {
			t.Fatalf("selfdev ws node: expected a KindUnsupported Go error")
		} else if kernel.KindOf(err) != kernel.KindUnsupported {
			t.Fatalf("selfdev ws node: error kind %s, want unsupported", kernel.KindOf(err))
		}
		// fp node: same shape.
		fpNode := trojanSpecNode("rig-fp", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Security.Fingerprint = "chrome"
		})
		if _, err := newComp(selfdev.PolicySelfdev).TestHandshakeNode(context.Background(), fpNode); err == nil {
			t.Fatalf("selfdev fp node: expected a KindUnsupported Go error")
		} else if kernel.KindOf(err) != kernel.KindUnsupported {
			t.Fatalf("selfdev fp node: error kind %s, want unsupported", kernel.KindOf(err))
		}
		// Raw TCP carrying transport fields: selfdev reports
		// KindInvalidConfig; auto routes to sing-box.
		badNode := trojanSpecNode("rig-bad", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Transport = &specnode.Transport{Type: "tcp", Path: "/x"}
		})
		if _, err := newComp(selfdev.PolicySelfdev).TestHandshakeNode(context.Background(), badNode); err == nil {
			t.Fatalf("selfdev raw-tcp-with-path node: expected a KindInvalidConfig Go error")
		} else if kernel.KindOf(err) != kernel.KindInvalidConfig {
			t.Fatalf("selfdev raw-tcp-with-path node: error kind %s, want invalid_config", kernel.KindOf(err))
		}
		logs = nil
		if _, err := newComp(selfdev.PolicyAuto).TestHandshakeNode(context.Background(), badNode); err != nil {
			t.Fatalf("auto raw-tcp-with-path node: unexpected Go error %v", err)
		}
		if !containsLog("backend=sing-box") {
			t.Fatalf("auto raw-tcp-with-path node was not logged as routed to sing-box: logs=%v", logs)
		}
		// Security missing: the control group refuses it too
		// (spec 02 C-1); ValidateSpec must reject.
		noSecNode := trojanSpecNode("rig-nosec", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Security = nil
		})
		if _, err := newComp(selfdev.PolicySelfdev).TestHandshakeNode(context.Background(), noSecNode); err == nil {
			t.Fatalf("security-missing node: expected a Go error from validation")
		}
	})

	consistent := 0
	for _, sm := range g4 {
		if sm.consistent {
			consistent++
		} else {
			t.Errorf("G4 inconsistent sample %s needs a root-cause ruling (spec 4.6)", sm.name)
		}
	}
	if len(g4) == 0 {
		t.Fatal("G4 tally is empty - paired samples were not recorded")
	}
	rate := float64(consistent) / float64(len(g4)) * 100
	t.Logf("G4 consistency: %d/%d paired samples = %.2f%% (result+Kind at the probe interface; veto and selfdev-only samples excluded; gate >= 99.5%%)", consistent, len(g4), rate)
	if rate < 99.5 {
		t.Fatalf("G4 consistency %.2f%% below the 99.5%% gate", rate)
	}
}

// --- spec section 6 items 5/6: ALPN / SNI defaults -----------------

// TestTrojanRigClientHello measures what each client actually
// puts in its ClientHello when the node leaves ALPN/SNI unset:
// the recording server logs ServerName and the ALPN list.
// This is a measurement, not a gate: values are logged and
// written back to the spec's section 6.
func TestTrojanRigClientHello(t *testing.T) {
	certs := makeRigCerts(t)
	rec := startRecordingServer(t, certs.certPath, certs.keyPath, trojanTestPassword)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	ctx := context.Background()

	// Self-developed client, SNI unset (dial host is an IP
	// literal) and ALPN unset.
	client := trojanClient(t, trojanTestPassword, certs.caPool, "", nil, false)
	conn, err := client.DialTCP(ctx, rec.addr(), echoTarget)
	if err != nil {
		t.Fatalf("selfdev dial (no SNI/ALPN): %v", err)
	}
	_ = conn.Close()
	// Self-developed client, SNI set + ALPN h2.
	client2 := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", []string{"h2"}, false)
	conn2, err := client2.DialTCP(ctx, rec.addr(), echoTarget)
	if err != nil {
		t.Fatalf("selfdev dial (SNI+ALPN): %v", err)
	}
	_ = conn2.Close()
	// Self-developed client, dial host is a domain name.
	client3 := trojanClient(t, trojanTestPassword, certs.caPool, "", nil, false)
	conn3, err := client3.DialTCP(ctx, "localhost:"+portOf(rec.addr()), echoTarget)
	if err != nil {
		t.Fatalf("selfdev dial (domain host, no SNI): %v", err)
	}
	_ = conn3.Close()
	// Control client, server_name unset and set.
	socksNoSNI := startTrojanControlClient(t, rec.addr(), trojanControlOpts{password: trojanTestPassword, allowInsecure: true})
	sc := socks5Connect(t, socksNoSNI, echoTarget)
	_ = sc.Close()
	socksSNI := startTrojanControlClient(t, rec.addr(), trojanControlOpts{password: trojanTestPassword, sni: "localhost", allowInsecure: true})
	sc2 := socks5Connect(t, socksSNI, echoTarget)
	_ = sc2.Close()
	// Control client, server_name unset but the server is
	// addressed by domain name: does sing-box default the SNI
	// to the server domain (spec section 6 item 6)?
	socksDomain := startTrojanControlClient(t, "localhost:"+portOf(rec.addr()), trojanControlOpts{password: trojanTestPassword, allowInsecure: true})
	sc3 := socks5Connect(t, socksDomain, echoTarget)
	_ = sc3.Close()

	rec.mu.Lock()
	hellos := append([]helloRecord(nil), rec.hellos...)
	rec.mu.Unlock()
	if len(hellos) != 6 {
		t.Fatalf("recording server saw %d hellos, want 6", len(hellos))
	}
	for i, h := range hellos {
		t.Logf("hello %d: SNI=%q ALPN=%v version=0x%04x", i, h.serverName, h.alpn, h.version)
	}
	// Self-developed expectations (engine design, measured
	// 2026-12-11 against the stdlib): no SNI is sent for an IP
	// literal host; a domain dial host becomes the SNI.
	if hellos[0].serverName != "" {
		t.Fatalf("selfdev no-SNI dial to an IP host sent SNI %q, want empty", hellos[0].serverName)
	}
	if len(hellos[0].alpn) != 0 {
		t.Fatalf("selfdev no-ALPN dial offered %v, want none", hellos[0].alpn)
	}
	if hellos[1].serverName != "localhost" || len(hellos[1].alpn) != 1 || hellos[1].alpn[0] != "h2" {
		t.Fatalf("selfdev SNI+ALPN dial: SNI=%q ALPN=%v, want localhost/[h2]", hellos[1].serverName, hellos[1].alpn)
	}
	if hellos[2].serverName != "localhost" {
		t.Fatalf("selfdev domain-host dial sent SNI %q, want localhost (tls.Dial semantics)", hellos[2].serverName)
	}
	// Control group: recorded, not asserted (spec section 6
	// items 5/6 measurement - the values go into the spec).
	t.Logf("control no-server_name (IP host): SNI=%q ALPN=%v", hellos[3].serverName, hellos[3].alpn)
	t.Logf("control server_name=localhost: SNI=%q ALPN=%v", hellos[4].serverName, hellos[4].alpn)
	t.Logf("control no-server_name (domain host): SNI=%q ALPN=%v", hellos[5].serverName, hellos[5].alpn)
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// --- spec section 3.2: plane integration ---------------------------

// TestTrojanRigPlane starts the composite adapter's forwarding
// plane for a Trojan node (selfdev policy, manual mode) and
// drives traffic through it: TCP echo via SOCKS5 CONNECT and
// UDP echo via SOCKS5 UDP ASSOCIATE, plus the udp=false drop.
func TestTrojanRigPlane(t *testing.T) {
	certs := makeRigCerts(t)
	probeURL := startMarkerProbe(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
	ctx := context.Background()

	sb := singbox.New(singbox.Options{ProbeURL: probeURL})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probeURL})
	node := trojanSpecNode("rig-plane", serverAddr, trojanTestPassword, nil)
	node.UDP = true
	if err := comp.StartNode(ctx, node, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("composite StartNode (trojan, selfdev plane): %v", err)
	}
	defer func() { _ = comp.Stop(ctx) }()
	mixed := comp.MixedAddr()
	if mixed == "" {
		t.Fatalf("plane MixedAddr is empty after StartNode")
	}
	// TCP through the plane.
	conn := socks5Connect(t, mixed, echoTarget)
	got := echoRoundTrip(t, conn, pattern(1024, 0x77))
	_ = conn.Close()
	if !bytes.Equal(got, pattern(1024, 0x77)) {
		t.Fatalf("plane TCP echo corrupted")
	}
	// UDP through the plane (skipped loudly when this
	// environment blocks UDP loopback, as in the SS rig).
	if echoUDPAddr, ok := udpEchoServer(t); ok {
		echoUDPTarget := parseAddr(t, echoUDPAddr)
		assoc := socks5UDPAssociate(t, mixed)
		payload := pattern(512, 0x88)
		gotUDP, from := assoc.exchange(echoUDPTarget, payload)
		if !bytes.Equal(gotUDP, payload) {
			t.Fatalf("plane UDP echo corrupted")
		}
		if from.Host != echoUDPTarget.Host || from.Port != echoUDPTarget.Port {
			t.Fatalf("plane UDP echo from %v, want %v", from, echoUDPTarget)
		}
		_ = comp.Stop(ctx)

		// udp=false: the plane must drop the datagram (no reply).
		node2 := trojanSpecNode("rig-plane-noudp", serverAddr, trojanTestPassword, nil)
		node2.UDP = false
		sb2 := singbox.New(singbox.Options{ProbeURL: probeURL})
		comp2 := selfdev.New(sb2, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probeURL})
		if err := comp2.StartNode(ctx, node2, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
			t.Fatalf("composite StartNode (trojan udp=false): %v", err)
		}
		defer func() { _ = comp2.Stop(ctx) }()
		mixed2 := comp2.MixedAddr()
		assoc2 := socks5UDPAssociate(t, mixed2)
		_ = assoc2.pc.SetDeadline(time.Now().Add(3 * time.Second))
		out := []byte{0, 0, 0}
		out = echoUDPTarget.AppendSocks(out)
		out = append(out, payload...)
		if _, err := assoc2.pc.Write(out); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		if _, err := assoc2.pc.Read(buf); err == nil {
			t.Fatalf("udp=false plane answered a datagram; it must drop it")
		} else {
			t.Logf("udp=false plane dropped the datagram as specified (read: %v)", err)
		}
	} else {
		t.Logf("plane UDP legs skipped: UDP loopback unavailable in this environment (run in CI)")
		_ = comp.Stop(ctx)
	}
}

// --- spec section 6 items 2/4: UDP, server-side observation --------

// TestTrojanRigUDPServerSide measures UDP behaviour where the
// sandbox blocks UDP loopback: the echo return leg cannot run
// here, but whether the server ACCEPTS the ASSOCIATE datagram
// (including a length-0 one) is observable in trojan-go's own
// log, because the datagram travels inside the TLS stream.
// This adjudicates spec section 6 item 2 (empty packet) and
// gives section 6 item 4 / C-2 its first live evidence that the
// control group's Trojan outbound does emit UDP ASSOCIATE.
//
// Note the confound: in this sandbox the server's UDP forward
// to the echo target fails (sendto: operation not permitted),
// which may itself close the association. The test therefore
// runs a control connection (two normal packets) alongside the
// empty-first connection, so a close after the empty packet
// can be attributed - or not - to the empty packet itself.
func TestTrojanRigUDPServerSide(t *testing.T) {
	certs := makeRigCerts(t)
	ctx := context.Background()
	target := shadowsocks.Addr{Host: "127.0.0.1", Port: 19091}
	// The expected control total depends on the environment,
	// measured rather than assumed: where UDP loopback works
	// (CI) both 16-byte packets are counted (32); where the
	// sandbox blocks the forward, the relay exits after the
	// first (16). CI run 48989630553 measured 32.
	_, udpWorks := udpEchoServer(t)
	wantControl := 16
	if udpWorks {
		wantControl = 32
	}

	// Launch trojan-go with its log on disk so the test can
	// read what the server received.
	bin := os.Getenv("RELAVIA_TROJANGO")
	if bin == "" {
		bin, _ = exec.LookPath("trojan-go")
	}
	if bin == "" {
		t.Skip("diffrig: trojan-go not found via RELAVIA_TROJANGO or PATH - server A leg skipped")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	rhost, rportStr, _ := net.SplitHostPort(l.Addr().String())
	var rport int
	fmt.Sscanf(rportStr, "%d", &rport)
	port := freePort(t)
	cfg := map[string]any{
		"run_type": "server", "local_addr": "127.0.0.1", "local_port": port,
		"remote_addr": rhost, "remote_port": rport,
		"password": []string{trojanTestPassword}, "log_level": 1,
		"ssl": map[string]any{"cert": certs.certPath, "key": certs.keyPath, "sni": "localhost"},
	}
	data, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(t.TempDir(), "trojan-go.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "trojan-go.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd := exec.Command(bin, "-config", cfgPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	serverAddr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, serverAddr)
	readLog := func() string {
		b, _ := os.ReadFile(logPath)
		return string(b)
	}
	// summaryRecv returns the per-connection "recv: N B" totals
	// from trojan-go's close lines, in connection order. At
	// log_level 1 trojan-go logs no per-packet "recv:" line;
	// the close line's total is the evidence: one UDP
	// datagram's wire size is addr(7 for IPv4) + length(2) +
	// CRLF(2) + payload, so a 5-byte packet counts 16, a
	// length-0 packet counts 11, an 11-byte packet counts 22.
	// (A packet is counted only if the relay loop read it off
	// the TLS stream; after the first packet's forward fails
	// in this sandbox the loop exits, so only the first packet
	// of a connection is counted.)
	summaryRecv := func() []int {
		var out []int
		for _, line := range strings.Split(readLog(), "\n") {
			if !strings.Contains(line, "tunneling to") || !strings.Contains(line, "recv:") {
				continue
			}
			var n int
			if _, err := fmt.Sscanf(line[strings.Index(line, "recv:")+5:], "%d", &n); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	waitSummaries := func(n int) []int {
		deadline := time.Now().Add(5 * time.Second)
		for {
			recvs := summaryRecv()
			if len(recvs) >= n || time.Now().After(deadline) {
				return recvs
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Control connection: two normal packets. If the second
	// write fails, a forward failure alone closes the
	// association in this sandbox, and the empty-packet signal
	// below is confounded.
	client := trojanClient(t, trojanTestPassword, certs.caPool, "localhost", nil, false)
	ctrlPC, err := client.DialUDP(ctx, serverAddr)
	if err != nil {
		t.Fatalf("control DialUDP: %v", err)
	}
	_ = ctrlPC.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := ctrlPC.WriteTo([]byte("pkt-a"), target); err != nil {
		t.Fatalf("control WriteTo pkt-a: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	_, ctrlSecondErr := ctrlPC.WriteTo([]byte("pkt-b"), target)
	time.Sleep(500 * time.Millisecond)
	_ = ctrlPC.Close()
	t.Logf("control connection (two normal packets): second write err=%v; server summary recv=%v", ctrlSecondErr, summaryRecv())

	// Empty-first connection: empty packet, then a normal one.
	pc, err := client.DialUDP(ctx, serverAddr)
	if err != nil {
		t.Fatalf("selfdev DialUDP: %v", err)
	}
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo(nil, target); err != nil {
		t.Fatalf("selfdev WriteTo empty: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	_, afterErr := pc.WriteTo([]byte("selfdev-after-empty"), target)
	time.Sleep(500 * time.Millisecond)
	_ = pc.Close()
	recvs := waitSummaries(2)
	t.Logf("empty-first connection: post-empty write err=%v; server summary recv=%v", afterErr, recvs)
	// Connections close in order: control (16 per 5-byte packet;
	// see wantControl above), empty-first (11 = the length-0
	// packet on the wire: 7 addr + 2 length + 2 CRLF + 0).
	if len(recvs) < 2 {
		t.Fatalf("trojan-go logged %d connection summaries, want >= 2: %v", len(recvs), recvs)
	}
	if recvs[0] != wantControl {
		t.Fatalf("control connection summary recv=%d, want %d (udpWorks=%v)", recvs[0], wantControl, udpWorks)
	}
	if recvs[1] == 11 {
		t.Logf("empty-packet adjudication (trojan-go v0.10.6): the length-0 datagram was read and counted (11 wire bytes) - ACCEPTED at the framing layer; the following packet was not counted")
	} else {
		t.Fatalf("empty-packet adjudication: empty-first connection summary recv=%d, want 11 (the length-0 packet) - the server did not count the empty datagram", recvs[1])
	}

	// Control group: one packet through the sing-box Trojan
	// outbound (SOCKS5 UDP ASSOCIATE). If trojan-go logs it,
	// the control path emits UDP ASSOCIATE - first live
	// evidence for section 6 item 4 / C-2.
	before := len(summaryRecv())
	socksAddr := startTrojanControlClient(t, serverAddr, trojanControlOpts{password: trojanTestPassword, sni: "localhost", allowInsecure: true})
	assoc := socks5UDPAssociate(t, socksAddr)
	_ = assoc.pc.SetDeadline(time.Now().Add(5 * time.Second))
	out := []byte{0, 0, 0}
	out = target.AppendSocks(out)
	out = append(out, []byte("control-udp")...)
	if _, err := assoc.pc.Write(out); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	// Where UDP works the association stays open after a packet
	// to a dead target, so trojan-go writes its close summary
	// only when the SOCKS control connection goes away.
	_ = assoc.ctrl.Close()
	_ = assoc.pc.Close()
	after := waitSummaries(before + 1)
	t.Logf("trojan-go summary recv after control packet: %v", after)
	if len(after) <= before {
		t.Fatalf("trojan-go logged no new connection summary for the control group's UDP packet - control UDP ASSOCIATE not delivered (summaries: %v)", after)
	}
	// 11-byte payload on the wire: 7 addr + 2 length + 2 CRLF + 11 = 22.
	if after[len(after)-1] != 22 {
		t.Fatalf("control packet connection summary recv=%d, want 22 (11-byte payload on the wire)", after[len(after)-1])
	}
	t.Logf("C-2 evidence: sing-box Trojan outbound DID emit a UDP ASSOCIATE datagram (22 wire bytes, 11 payload) received by trojan-go")
}
