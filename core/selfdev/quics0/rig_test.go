//go:build with_quic && with_utls && with_wireguard

package quics0

// QUIC family (Hysteria2/TUIC) S0 supplement rig (spec:
// docs/自研协议路线-05-quic家族-hysteria2-tuic.md section 7;
// S0 report: docs/自研协议路线-05-quic家族-S0核对报告.md).
// The S0 pass closed the desk items, but this sandbox blocks
// UDP outright (three probe shapes measured: unconnected
// sendto EPERM, quic-go dial sendmsg EPERM, connected-UDP
// replies never delivered), so every leg needing a real QUIC
// round trip stayed half-verified. This rig closes them in CI
// (an unrestricted Linux runner), the same disposition as the
// VMess/VLESS S0 supplements.
//
// Everything here is test scaffolding, not an engine: the
// probes and the recording servers are assembled directly
// from the public protocol texts (Hysteria protocol page,
// TUIC SPEC.md) and the locked upstream quic-go public API.
// No third-party implementation source was read (NO-PEEKING);
// servers A/B are black-box binaries / the sing-box library
// used exactly the way the differential rig uses them.
//
// Servers: Hysteria2 A = official hysteria app/v2.14.2 binary
// (RELAVIA_HYSTERIA), B = sing-box Hysteria2 inbound. TUIC
// A = Itsusinn/tuic v2.5.1 binary (RELAVIA_TUIC_SERVER),
// B = sing-box TUIC inbound. Versions and SHA2-256 are
// locked by the S0 report items 7 and 13.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// --- environment gate -------------------------------------------------

// udpLoopbackOK probes plain UDP loopback the same way the
// VLESS supplement rig does: in the local sandbox the return
// packet never arrives, so every QUIC leg skips here and runs
// in CI. A skip is never a closing verdict (the CI evidence
// annotation prints SKIP lines as such).
func udpLoopbackOK(t *testing.T) bool {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Logf("QUICS0-EVIDENCE: udp probe listen failed: %v", err)
		return false
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("quics0-probe")); err != nil {
		t.Logf("QUICS0-EVIDENCE: udp probe write failed: %v", err)
		return false
	}
	buf := make([]byte, 64)
	if _, err := c.Read(buf); err != nil {
		t.Logf("QUICS0-EVIDENCE: udp probe read failed (loopback UDP blocked here): %v", err)
		return false
	}
	return true
}

func requireUDP(t *testing.T) {
	t.Helper()
	if !udpLoopbackOK(t) {
		t.Skip("UDP loopback unavailable in this environment - QUIC legs run in CI")
	}
}

// --- small helpers ------------------------------------------------------

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i%251)
	}
	return b
}

// --- certificates -------------------------------------------------------

type testCert struct {
	CertFile string
	KeyFile  string
	Leaf     *x509.Certificate
	DER      []byte
	// The two pinSHA256 dialects (S0 item 11).
	DERHexColon string // openssl -fingerprint form: AA:BB:...
	DERHex      string // bare hex of SHA-256(DER)
	DERB64      string // base64 of SHA-256(DER)
	SPKIB64     string // base64 of SHA-256(SPKI) — sing-box form
	SPKIHex     string
}

func makeCert(t *testing.T) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	derSum := sha256.Sum256(der)
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	hexParts := make([]string, 0, len(derSum))
	for _, b := range derSum {
		hexParts = append(hexParts, fmt.Sprintf("%02X", b))
	}
	return testCert{
		CertFile:    certPath,
		KeyFile:     keyPath,
		Leaf:        leaf,
		DER:         der,
		DERHexColon: strings.Join(hexParts, ":"),
		DERHex:      hex.EncodeToString(derSum[:]),
		DERB64:      base64.StdEncoding.EncodeToString(derSum[:]),
		SPKIB64:     base64.StdEncoding.EncodeToString(spkiSum[:]),
		SPKIHex:     hex.EncodeToString(spkiSum[:]),
	}
}

func (c testCert) tlsConfig() *tls.Config {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		panic(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

// --- sing-box harness (mirrors the differential rig) --------------------

func startBox(t *testing.T, cfg map[string]any) *box.Box {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(service.ContextWith(context.Background(),
		deprecated.NewStderrManager(log.StdLogger())))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("parse box config: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("create box: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("start box: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

// tryStartBox is startBox without the fatal: it reports a
// config rejection as an error (some legs probe whether the
// control group accepts a field at all).
func tryStartBox(cfg map[string]any) (*box.Box, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	ctx := include.Context(service.ContextWith(context.Background(),
		deprecated.NewStderrManager(log.StdLogger())))
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return nil, err
	}
	return instance, nil
}

// startControlClient starts the control group: a sing-box
// mixed inbound routing everything through the given
// outbound (the own adapter's compile shape).
func startControlClient(t *testing.T, outbound map[string]any) string {
	t.Helper()
	port := freeTCPPort(t)
	ob := map[string]any{"tag": "out"}
	for k, v := range outbound {
		ob[k] = v
	}
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in",
			"listen": "127.0.0.1", "listen_port": port,
		}},
		"outbounds": []any{ob, map[string]any{"type": "direct", "tag": "direct"}},
		"route":    map[string]any{"final": "out"},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitTCP(t, addr)
	return addr
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("port %s never came up", addr)
}

// --- echo targets ---------------------------------------------------------

func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

type udpRecord struct {
	At   time.Duration
	Size int
	From string
}

// recordingUDPEcho echoes every datagram and records size +
// source address, so legs can distinguish forward-path from
// return-path behaviour and observe session/source changes.
type recordingUDPEcho struct {
	mu      sync.Mutex
	start   time.Time
	records []udpRecord
}

func startRecordingUDPEcho(t *testing.T) (*recordingUDPEcho, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	e := &recordingUDPEcho{start: time.Now()}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.records = append(e.records, udpRecord{At: time.Since(e.start), Size: n, From: addr.String()})
			e.mu.Unlock()
			payload := append([]byte(nil), buf[:n]...)
			_, _ = pc.WriteTo(payload, addr)
		}
	}()
	return e, pc.LocalAddr().String()
}

func (e *recordingUDPEcho) snapshot() []udpRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]udpRecord(nil), e.records...)
}

// sources returns the distinct source addresses seen, in
// first-seen order.
func (e *recordingUDPEcho) sources() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, r := range e.records {
		if !seen[r.From] {
			seen[r.From] = true
			out = append(out, r.From)
		}
	}
	return out
}

// --- SOCKS5 client (through the control group's mixed inbound) -----------

func socks5Connect(t *testing.T, mixedAddr, target string) net.Conn {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconvAtoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", mixedAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial mixed inbound: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("socks greeting reply %v err %v", rep, err)
	}
	req := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	case ip != nil:
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	default:
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("socks connect write: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("socks connect reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("socks connect refused: rep=%d", head[1])
	}
	switch head[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, c, 4+2)
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err == nil {
			_, err = io.CopyN(io.Discard, c, int64(lb[0])+2)
		}
	case 0x04:
		_, err = io.CopyN(io.Discard, c, 16+2)
	}
	if err != nil {
		t.Fatalf("socks connect reply addr: %v", err)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func strconvAtoi(s string) (int, error) {
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("bad port %q", s)
		}
		n = n*10 + int(ch-'0')
	}
	return n, nil
}

// socksUDPRelay is a SOCKS5 UDP-associate session through the
// control group's mixed inbound.
type socksUDPRelay struct {
	tcp  net.Conn
	udp  *net.UDPConn
	addr *net.UDPAddr // relay address reported by the server
}

func socks5UDPAssociate(t *testing.T, mixedAddr string) *socksUDPRelay {
	t.Helper()
	c, err := net.DialTimeout("tcp", mixedAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial mixed inbound: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks greeting reply %v err %v", rep, err)
	}
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("udp associate write: %v", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("udp associate reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("udp associate refused: rep=%d", head[1])
	}
	var relayIP net.IP
	var relayPort int
	switch head[3] {
	case 0x01:
		b := make([]byte, 6)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		relayIP = net.IP(b[:4])
		relayPort = int(binary.BigEndian.Uint16(b[4:]))
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", string(b[:len(b)-2]))
		if err != nil || len(ips) == 0 {
			t.Fatalf("resolve relay host: %v", err)
		}
		relayIP = ips[0]
		relayPort = int(binary.BigEndian.Uint16(b[len(b)-2:]))
	default:
		t.Fatalf("udp associate reply atyp=%d", head[3])
	}
	if relayIP.IsUnspecified() {
		relayIP = net.ParseIP("127.0.0.1")
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	r := &socksUDPRelay{tcp: c, udp: udp, addr: &net.UDPAddr{IP: relayIP, Port: relayPort}}
	t.Cleanup(func() { r.Close() })
	return r
}

func (r *socksUDPRelay) Close() {
	_ = r.udp.Close()
	_ = r.tcp.Close()
}

// Send frames payload to target (host:port) in SOCKS UDP form.
func (r *socksUDPRelay) Send(target string, payload []byte) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconvAtoi(portStr)
	if err != nil {
		return err
	}
	frame := []byte{0x00, 0x00, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		frame = append(frame, 0x01)
		frame = append(frame, ip.To4()...)
	case ip != nil:
		frame = append(frame, 0x04)
		frame = append(frame, ip.To16()...)
	default:
		frame = append(frame, 0x03, byte(len(host)))
		frame = append(frame, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	frame = append(frame, pb[:]...)
	frame = append(frame, payload...)
	_, err = r.udp.WriteToUDP(frame, r.addr)
	return err
}

// Recv reads one SOCKS-framed datagram; returns payload and
// the framed source address string.
func (r *socksUDPRelay) Recv(timeout time.Duration) ([]byte, string, error) {
	_ = r.udp.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65536)
	n, _, err := r.udp.ReadFromUDP(buf)
	if err != nil {
		return nil, "", err
	}
	b := buf[:n]
	if len(b) < 4 || b[2] != 0x00 {
		return nil, "", fmt.Errorf("bad socks udp frame: % x", b[:min(8, len(b))])
	}
	off := 3
	var src string
	switch b[off] {
	case 0x01:
		src = net.IP(b[off+1 : off+5]).String()
		off += 5
	case 0x03:
		l := int(b[off+1])
		src = string(b[off+2 : off+2+l])
		off += 2 + l
	case 0x04:
		src = net.IP(b[off+1 : off+17]).String()
		off += 17
	default:
		return nil, "", fmt.Errorf("bad atyp %d", b[off])
	}
	port := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	return b[off:], fmt.Sprintf("%s:%d", src, port), nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- black-box server binaries ---------------------------------------------

func findBinary(t *testing.T, env, name string) string {
	t.Helper()
	if p := os.Getenv(env); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		t.Fatalf("%s=%s does not exist", env, p)
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s binary not found (set %s): server legs skip", name, env)
	}
	return p
}

func writeConf(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// runCmd starts a black-box server binary; its combined
// output is captured and tailed into the test log on failure.
func runCmd(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			s := out.String()
			lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
			if len(lines) > 12 {
				lines = lines[len(lines)-12:]
			}
			for _, ln := range lines {
				t.Logf("QUICS0-EVIDENCE: srv %s| %s", filepath.Base(bin), ln)
			}
		}
	})
	// Give the process a moment to bind; the legs themselves
	// dial with retries.
	time.Sleep(700 * time.Millisecond)
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		t.Fatalf("server %s exited early:\n%s", filepath.Base(bin), out.String())
	}
}
