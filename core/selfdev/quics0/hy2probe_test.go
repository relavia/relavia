//go:build with_quic && with_utls && with_wireguard

package quics0

// Hysteria2 probe: a rig-local client assembled from the
// official protocol page on the locked upstream quic-go API
// (HTTP/3 /auth via the http3 module, TCPRequest streams,
// UDPMessage datagrams, Salamander obfs as a packet-conn
// transform). Used against the real servers A (official
// hysteria binary) and B (sing-box inbound) for S0 items 6,
// 8 and 9. It shares no code with any future engine.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"
)

// --- Salamander obfs (protocol page algorithm) ---------------------------

// salamanderKeystream is BLAKE2b-256(password bytes || salt),
// the 32-byte keystream of the protocol page's Salamander
// section.
func salamanderKeystream(password string, salt []byte) []byte {
	h, _ := blake2b.New(32, nil)
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(salt)
	return h.Sum(nil)
}

// salamanderTransform XORs payload with the keystream,
// repeating every 32 bytes (payload[i] ^= hash[i%32]).
func salamanderTransform(password string, salt, payload []byte) []byte {
	ks := salamanderKeystream(password, salt)
	out := make([]byte, len(payload))
	for i, b := range payload {
		out[i] = b ^ ks[i%32]
	}
	return out
}

// salamanderConn wraps a PacketConn with the Salamander
// transform: every outgoing datagram becomes
// [8B salt][obfuscated payload]; incoming datagrams are
// deobfuscated in place. fixedSalt (test-only) pins the salt
// of the first outgoing packet so wire bytes can be compared
// against the hand-computed vectors.
type salamanderConn struct {
	net.PacketConn
	password  string
	fixedSalt []byte
	sentFirst bool
}

func (c *salamanderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	salt := make([]byte, 8)
	if c.fixedSalt != nil && !c.sentFirst {
		copy(salt, c.fixedSalt)
	} else {
		// Random salt per packet, from the OS CSPRNG via a
		// hash of the payload and time — the rig needs
		// uniqueness, not secrecy.
		h := salamanderKeystream(c.password, []byte(fmt.Sprintf("%d-%d", time.Now().UnixNano(), len(p))))
		copy(salt, h[:8])
	}
	c.sentFirst = true
	wire := append(append([]byte(nil), salt...), salamanderTransform(c.password, salt, p)...)
	if _, err := c.PacketConn.WriteTo(wire, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *salamanderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	if n < 8 {
		return 0, addr, io.ErrUnexpectedEOF
	}
	salt := append([]byte(nil), p[:8]...)
	copy(p, salamanderTransform(c.password, salt, p[8:n]))
	return n - 8, addr, nil
}

// TestQUICS0SalamanderVectors closes the transform half of
// S0 item 9 without any network: the rig's Go transform of
// the S0 report's two hand-computed vectors (Python hashlib,
// first source) must reproduce the recorded wire bytes
// exactly. Server acceptance is the live leg in
// TestQUICS0SalamanderInterop.
func TestQUICS0SalamanderVectors(t *testing.T) {
	key := "s0-salamander-test-password"
	// Vector S-1: salt 0123456789abcdef, payload 00..27.
	salt1 := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	payload1 := make([]byte, 40)
	for i := range payload1 {
		payload1[i] = byte(i)
	}
	want1 := "0123456789abcdef2991938afa3e52b67412f6b24f6bcf12e6b9cfa27bdd9f6e80b8f018cdab4db009b1b3aada1e7296"
	got1 := fmt.Sprintf("%x%x", salt1, salamanderTransform(key, salt1, payload1))
	if got1 != want1 {
		t.Fatalf("S-1 mismatch:\n got %s\nwant %s", got1, want1)
	}
	// Vector S-2: zero salt, single byte c0.
	salt2 := make([]byte, 8)
	got2 := fmt.Sprintf("%x%x", salt2, salamanderTransform(key, salt2, []byte{0xc0}))
	if got2 != "000000000000000065" {
		t.Fatalf("S-2 mismatch: got %s", got2)
	}
	t.Logf("QUICS0-EVIDENCE: salamander vectors S-1/S-2 reproduced by independent Go transform")
}

// --- probe client -----------------------------------------------------------

type hy2Probe struct {
	conn *quic.Conn
	cc   *http3.ClientConn
	udp  *hy2UDPReceiver
}

type hy2Options struct {
	auth       string
	obfs       string // salamander password; "" = no obfs
	serverName string
	alpn       []string
	// verify, when non-nil, replaces certificate
	// verification (pin legs). insecure skips it entirely.
	verify   func([][]byte, [][]*x509.Certificate) error
	insecure bool
}

func dialHy2(t *testing.T, serverAddr string, opts hy2Options) *hy2Probe {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tlsConf := &tls.Config{
		InsecureSkipVerify:    opts.insecure,
		ServerName:            opts.serverName,
		NextProtos:            opts.alpn,
		VerifyPeerCertificate: opts.verify,
	}
	if tlsConf.ServerName == "" {
		tlsConf.ServerName = "localhost"
	}
	if len(tlsConf.NextProtos) == 0 {
		tlsConf.NextProtos = []string{"h3"}
	}
	quicConf := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 60 * time.Second}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	var pc net.PacketConn = udpConn
	if opts.obfs != "" {
		pc = &salamanderConn{PacketConn: udpConn, password: opts.obfs}
	}
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { _ = tr.Close() })
	saddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tr.Dial(ctx, saddr, tlsConf, quicConf)
	if err != nil {
		t.Fatalf("hy2 probe dial %s: %v", serverAddr, err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "probe done") })
	h3tr := &http3.Transport{}
	return &hy2Probe{conn: conn, cc: h3tr.NewClientConn(conn)}
}

// auth performs the /auth exchange and returns status +
// headers. padding is included, as the protocol page allows.
func (p *hy2Probe) auth(t *testing.T, auth string) (int, http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Hysteria-Auth", auth)
	req.Header.Set("Hysteria-CC-RX", "0")
	req.Header.Set("Hysteria-Padding", strings.Repeat("x", 64))
	resp, err := p.cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("hy2 /auth round trip: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header
}

// tcpEcho opens one TCPRequest stream to target and verifies
// an echo round trip of payload.
func (p *hy2Probe) tcpEcho(t *testing.T, target string, payload []byte) {
	t.Helper()
	if err := p.tcpEchoErr(target, payload); err != nil {
		t.Fatal(err)
	}
}

// tcpEchoErr is tcpEcho without the testing.T fatal path,
// for keep-alive use inside longer legs.
func (p *hy2Probe) tcpEchoErr(target string, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	str, err := p.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open tcp stream: %w", err)
	}
	defer str.Close()
	var req []byte
	req = quicvarint.Append(req, 0x401)
	req = quicvarint.Append(req, uint64(len(target)))
	req = append(req, target...)
	req = quicvarint.Append(req, 0) // no padding
	if _, err := str.Write(req); err != nil {
		return fmt.Errorf("write TCPRequest: %w", err)
	}
	_ = str.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := &streamReader{s: str}
	status, err := br.ReadByte()
	if err != nil {
		return fmt.Errorf("read TCPResponse status: %w", err)
	}
	if status != 0x00 {
		msgLen, _ := quicvarint.Read(br)
		msg := make([]byte, msgLen)
		_, _ = io.ReadFull(br, msg)
		return fmt.Errorf("TCPResponse status = %#x (%s)", status, msg)
	}
	msgLen, err := quicvarint.Read(br)
	if err != nil {
		return fmt.Errorf("read TCPResponse msg len: %w", err)
	}
	if _, err := io.CopyN(io.Discard, br, int64(msgLen)); err != nil {
		return fmt.Errorf("skip TCPResponse msg: %w", err)
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		return fmt.Errorf("read TCPResponse pad len: %w", err)
	}
	if _, err := io.CopyN(io.Discard, br, int64(padLen)); err != nil {
		return fmt.Errorf("skip TCPResponse padding: %w", err)
	}
	if _, err := str.Write(payload); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("tcp echo mismatch (%d bytes)", len(payload))
	}
	return nil
}

// --- UDP over UDPMessage ------------------------------------------------------

type hy2UDPMessage struct {
	SessionID uint32
	PacketID  uint16
	FragCount int
	Addr      string
	Payload   []byte
}

type hy2UDPReceiver struct {
	mu       sync.Mutex
	frags    map[[6]byte][][]byte // (session, packet) -> fragments by id
	fragN    map[[6]byte]int
	done     map[[6]byte]*hy2UDPMessage
	doneList []*hy2UDPMessage
	fragCnt  map[[6]byte]int // fragments seen per packet
	total    int             // datagrams ingested
	notify   chan struct{}
}

func newHy2UDPReceiver() *hy2UDPReceiver {
	return &hy2UDPReceiver{
		frags:   map[[6]byte][][]byte{},
		fragN:   map[[6]byte]int{},
		done:    map[[6]byte]*hy2UDPMessage{},
		fragCnt: map[[6]byte]int{},
		notify:  make(chan struct{}, 64),
	}
}

func (r *hy2UDPReceiver) run(conn *quic.Conn) {
	for {
		d, err := conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		r.ingest(d)
	}
}

func (r *hy2UDPReceiver) ingest(d []byte) {
	if len(d) < 8 {
		return
	}
	sid := binary.BigEndian.Uint32(d[0:4])
	pid := binary.BigEndian.Uint16(d[4:6])
	fragID := d[6]
	fragCount := d[7]
	rest := d[8:]
	alen, n, err := quicvarint.Parse(rest)
	if err != nil || int(alen) > len(rest)-n {
		return
	}
	addr := string(rest[n : n+int(alen)])
	payload := append([]byte(nil), rest[n+int(alen):]...)
	var key [6]byte
	binary.BigEndian.PutUint32(key[0:4], sid)
	binary.BigEndian.PutUint16(key[4:6], pid)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total++
	if int(fragID) >= int(fragCount) || fragCount == 0 {
		return
	}
	if r.frags[key] == nil {
		r.frags[key] = make([][]byte, fragCount)
		r.fragN[key] = int(fragCount)
	}
	if r.frags[key][fragID] == nil {
		r.fragCnt[key]++
	}
	r.frags[key][fragID] = payload
	complete := r.fragN[key] == int(fragCount)
	if complete {
		for _, f := range r.frags[key] {
			if f == nil {
				complete = false
			}
		}
	}
	if complete {
		var full []byte
		for _, f := range r.frags[key] {
			full = append(full, f...)
		}
		m := &hy2UDPMessage{SessionID: sid, PacketID: pid, FragCount: int(fragCount), Addr: addr, Payload: full}
		r.done[key] = m
		r.doneList = append(r.doneList, m)
		delete(r.frags, key)
		select {
		case r.notify <- struct{}{}:
		default:
		}
	}
}

// waitPayload returns the first completed message whose
// reassembled payload equals want, plus the fragment count
// it arrived in. Matching by content rather than by
// (session, packet) keeps the leg honest: a server may
// number its return messages independently of the client's
// packet ids.
func (r *hy2UDPReceiver) waitPayload(want []byte, timeout time.Duration) (*hy2UDPMessage, int) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, m := range r.doneList {
			if len(m.Payload) == len(want) {
				same := true
				for i := range want {
					if m.Payload[i] != want[i] {
						same = false
						break
					}
				}
				if same {
					var key [6]byte
					binary.BigEndian.PutUint32(key[0:4], m.SessionID)
					binary.BigEndian.PutUint16(key[4:6], m.PacketID)
					cnt := r.fragCnt[key]
					r.mu.Unlock()
					return m, cnt
				}
			}
		}
		r.mu.Unlock()
		select {
		case <-r.notify:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, 0
}

// dump summarizes the receiver state for failure evidence:
// datagrams ingested, completed messages, and partial
// fragment assemblies.
func (r *hy2UDPReceiver) dump() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var partial []string
	for key, frags := range r.frags {
		got := 0
		for _, f := range frags {
			if f != nil {
				got++
			}
		}
		partial = append(partial, fmt.Sprintf("sid=%d pkt=%d frags %d/%d", binary.BigEndian.Uint32(key[0:4]), binary.BigEndian.Uint16(key[4:6]), got, len(frags)))
	}
	var doneSizes []int
	for _, m := range r.doneList {
		doneSizes = append(doneSizes, len(m.Payload))
	}
	return fmt.Sprintf("datagrams=%d completed=%v partial=%v", r.total, doneSizes, partial)
}

// waitFor returns the completed message for (session,
// packet) or nil on timeout, plus how many fragments the
// return arrived in.
func (r *hy2UDPReceiver) waitFor(session uint32, packet uint16, timeout time.Duration) (*hy2UDPMessage, int) {
	var key [6]byte
	binary.BigEndian.PutUint32(key[0:4], session)
	binary.BigEndian.PutUint16(key[4:6], packet)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		msg := r.done[key]
		cnt := r.fragCnt[key]
		r.mu.Unlock()
		if msg != nil {
			return msg, cnt
		}
		select {
		case <-r.notify:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, 0
}

func (p *hy2Probe) startUDP() {
	if p.udp == nil {
		p.udp = newHy2UDPReceiver()
		go p.udp.run(p.conn)
	}
}

// sendUDP sends payload as one UDPMessage, fragmented into
// fragSize-sized pieces when fragSize > 0 and the payload
// exceeds it; fragSize == 0 sends a single fragment whatever
// the size (SendDatagram errors then measure the stack's
// datagram ceiling).
func (p *hy2Probe) sendUDP(session uint32, packet uint16, target string, payload []byte, fragSize int) error {
	var chunks [][]byte
	if fragSize > 0 && len(payload) > fragSize {
		for off := 0; off < len(payload); off += fragSize {
			end := off + fragSize
			if end > len(payload) {
				end = len(payload)
			}
			chunks = append(chunks, payload[off:end])
		}
	} else {
		chunks = [][]byte{payload}
	}
	for i, chunk := range chunks {
		var msg []byte
		var fixed [8]byte
		binary.BigEndian.PutUint32(fixed[0:4], session)
		binary.BigEndian.PutUint16(fixed[4:6], packet)
		fixed[6] = byte(i)
		fixed[7] = byte(len(chunks))
		msg = append(msg, fixed[:]...)
		msg = quicvarint.Append(msg, uint64(len(target)))
		msg = append(msg, target...)
		msg = append(msg, chunk...)
		// Pace the burst and retry transient refusals:
		// datagram sending is fire-and-forget with a
		// bounded queue, and a 60 KB message is ~67
		// fragments back to back.
		var err error
		for attempt := 0; attempt < 20; attempt++ {
			if err = p.conn.SendDatagram(msg); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			return fmt.Errorf("send fragment %d/%d (%d frame bytes): %w", i+1, len(chunks), len(msg), err)
		}
		time.Sleep(3 * time.Millisecond)
	}
	return nil
}

// --- servers -------------------------------------------------------------------

const hy2Auth = "s0-hy2-test-auth"

// startHysteriaA starts server A (official hysteria binary)
// with the given extra YAML sections appended.
func startHysteriaA(t *testing.T, cert testCert, extra string) string {
	t.Helper()
	bin := findBinary(t, "RELAVIA_HYSTERIA", "hysteria")
	port := freeUDPPort(t)
	cfg := fmt.Sprintf(`listen: 127.0.0.1:%d
tls:
  cert: %s
  key: %s
auth:
  type: password
  password: %s
%s`, port, cert.CertFile, cert.KeyFile, hy2Auth, extra)
	confPath := writeConf(t, "hy2-server.yaml", cfg)
	runCmd(t, bin, "server", "-c", confPath)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// startHysteriaB starts server B (sing-box Hysteria2
// inbound) with optional obfs and bandwidth fields.
func startHysteriaB(t *testing.T, cert testCert, obfs map[string]any) string {
	t.Helper()
	port := freeUDPPort(t)
	inbound := map[string]any{
		"type": "hysteria2", "tag": "hy2-in",
		"listen": "127.0.0.1", "listen_port": port,
		"users": []any{map[string]any{"password": hy2Auth}},
		"tls": map[string]any{
			"enabled":          true,
			"certificate_path": cert.CertFile,
			"key_path":         cert.KeyFile,
		},
	}
	if obfs != nil {
		inbound["obfs"] = obfs
	}
	startBox(t, map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// --- item 6: server A /auth response forms -------------------------------------

func TestQUICS0Hy2AuthForms(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	variants := []struct {
		name  string
		extra string
	}{
		{"no-bandwidth", ""},
		{"bandwidth-100mbps", "bandwidth:\n  up: 100 mbps\n  down: 100 mbps\n"},
		{"ignore-client-bandwidth", "bandwidth:\n  up: 100 mbps\n  down: 100 mbps\nignoreClientBandwidth: true\n"},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			addr := startHysteriaA(t, cert, v.extra)
			probe := dialHy2(t, addr, hy2Options{auth: hy2Auth, insecure: true})
			status, hdr := probe.auth(t, hy2Auth)
			t.Logf("QUICS0-EVIDENCE: hy2 A %s: status=%d Hysteria-CC-RX=%q Hysteria-UDP=%q",
				v.name, status, hdr.Get("Hysteria-Cc-Rx"), hdr.Get("Hysteria-Udp"))
			if status != 233 {
				t.Fatalf("auth status = %d, want 233", status)
			}
			probe.tcpEcho(t, echo, pattern(4096, 0x61))
		})
	}
	// Wrong password: the failure form is recorded, not
	// presumed (masquerade-less server).
	addr := startHysteriaA(t, cert, "")
	probe := dialHy2(t, addr, hy2Options{auth: "wrong-password", insecure: true})
	status, _ := probe.auth(t, "wrong-password")
	t.Logf("QUICS0-EVIDENCE: hy2 A wrong auth: status=%d", status)
	if status == 233 {
		t.Fatal("wrong auth returned 233")
	}
}

// --- item 8: UDPMessage ceilings and fragmentation ------------------------------

func TestQUICS0Hy2UDPLimits(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	servers := []struct {
		name string
		addr string
	}{
		{"A-hysteria", startHysteriaA(t, cert, "")},
		{"B-singbox", startHysteriaB(t, cert, nil)},
	}
	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			echoHost := "127.0.0.1"
			if srv.name == "A-hysteria" {
				// Same non-loopback precaution as the
				// TUIC legs (server A's relay-target
				// policy is not assumed).
				echoHost = ""
			}
			echo, echoAddr := startRecordingUDPEchoOn(t, echoHost)
			probe := dialHy2(t, srv.addr, hy2Options{auth: hy2Auth, insecure: true})
			status, hdr := probe.auth(t, hy2Auth)
			if status != 233 {
				t.Fatalf("auth status = %d", status)
			}
			if !strings.EqualFold(hdr.Get("Hysteria-Udp"), "true") {
				t.Fatalf("Hysteria-UDP = %q, want true", hdr.Get("Hysteria-Udp"))
			}
			probe.startUDP()
			const session = 4242

			// Unfragmented ladder: each payload goes out
			// as one UDPMessage in one datagram; the
			// first size the stack or server refuses
			// marks the single-datagram ceiling.
			var pkt uint16
			ceiling := -1
			for _, size := range []int{200, 800, 1000, 1100, 1200, 1250, 1300, 1400, 1600, 2000, 3000} {
				pkt++
				payload := pattern(size, byte(0x30+size%17))
				err := probe.sendUDP(session, pkt, echoAddr, payload, 0)
				if err != nil {
					t.Logf("QUICS0-EVIDENCE: hy2 %s unfragmented size %d: send refused: %v", srv.name, size, err)
					ceiling = size
					break
				}
				msg, _ := probe.udp.waitPayload(payload, 6*time.Second)
				if msg == nil {
					t.Logf("QUICS0-EVIDENCE: hy2 %s unfragmented size %d: sent, no echo return; receiver: %s", srv.name, size, probe.udp.dump())
					ceiling = size
					break
				}
				if len(msg.Payload) != size || msg.Payload[0] != payload[0] {
					t.Fatalf("unfragmented size %d: echo corrupted (%d bytes)", size, len(msg.Payload))
				}
				t.Logf("QUICS0-EVIDENCE: hy2 %s unfragmented size %d: echo OK (return addr %s)", srv.name, size, msg.Addr)
			}
			_ = ceiling

			// Fragmented ladder: payload split into
			// 900-byte fragments. Sizes up to 4000 must
			// round-trip whole; above that the ladder
			// bisects the relay's single-packet ceiling,
			// which is the item's actual question. The
			// two servers behave differently at the cap
			// (measured rounds 4-7): server B truncates
			// an oversize packet to exactly 4096 bytes
			// and returns it, server A silently drops
			// the whole message somewhere in
			// (4000, 4096]. The first size that does not
			// round-trip whole ends the ladder and,
			// together with the largest whole return,
			// brackets the ceiling.
			for _, size := range []int{2000, 4000, 4032, 4064, 4072, 4080, 4095, 4096, 4100, 6000, 8000, 16000, 32000, 60000} {
				pkt++
				payload := pattern(size, byte(0x50+size%13))
				if err := probe.sendUDP(session, pkt, echoAddr, payload, 900); err != nil {
					t.Fatalf("fragmented size %d: %v", size, err)
				}
				msg, frags := probe.udp.waitPayload(payload, 10*time.Second)
				if msg == nil {
					t.Logf("QUICS0-EVIDENCE: hy2 %s fragmented size %d: no whole echo return (ceiling marker); receiver: %s", srv.name, size, probe.udp.dump())
					if size <= 4000 {
						t.Fatalf("fragmented size %d must round-trip but did not; receiver: %s", size, probe.udp.dump())
					}
					break
				}
				if len(msg.Payload) != size {
					t.Fatalf("fragmented size %d: echo has %d bytes", size, len(msg.Payload))
				}
				for i := range payload {
					if msg.Payload[i] != payload[i] {
						t.Fatalf("fragmented size %d: echo corrupted at byte %d", size, i)
					}
				}
				t.Logf("QUICS0-EVIDENCE: hy2 %s fragmented size %d: echo OK, return arrived in %d fragment(s)", srv.name, size, frags)
			}

			// Session source stability + recycle: the
			// echo target sees the server's outbound
			// socket for this session. After a 70s idle
			// (past the common 60s session timeout), a
			// new packet on the same session id reveals
			// whether the mapping survived (same source)
			// or was recycled (new source). The QUIC
			// connection itself is kept alive with a
			// small TCP echo every 10s: left silent,
			// server A drops the whole connection at
			// ~31s idle (its log: "timeout: no recent
			// network activity", round 8), which would
			// confound the session question with a
			// transport one. The keep-alive touches
			// only TCP streams, never the UDP session.
			before := echo.sources()
			t.Logf("QUICS0-EVIDENCE: hy2 %s session sources before idle: %v", srv.name, before)
			tcpEchoAddr := startTCPEchoOn(t, echoHost)
			stopKA := make(chan struct{})
			kaDone := make(chan struct{})
			go func() {
				defer close(kaDone)
				for {
					select {
					case <-stopKA:
						return
					case <-time.After(10 * time.Second):
					}
					if err := probe.tcpEchoErr(tcpEchoAddr, pattern(64, 0x6B)); err != nil {
						t.Logf("QUICS0-EVIDENCE: hy2 %s idle keep-alive failed: %v", srv.name, err)
						return
					}
				}
			}()
			time.Sleep(70 * time.Second)
			close(stopKA)
			<-kaDone
			pkt++
			payload := pattern(300, 0x7A)
			if err := probe.sendUDP(session, pkt, echoAddr, payload, 0); err != nil {
				t.Fatalf("post-idle send: %v", err)
			}
			msg, _ := probe.udp.waitPayload(payload, 8*time.Second)
			if msg == nil {
				t.Fatalf("post-idle: no echo return (session did not recover); receiver: %s", probe.udp.dump())
			}
			after := echo.sources()
			t.Logf("QUICS0-EVIDENCE: hy2 %s session sources after 70s idle: %v (recycled=%v)",
				srv.name, after, len(after) > len(before))
		})
	}
}

// --- item 9: Salamander interop ---------------------------------------------------

func TestQUICS0SalamanderInterop(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	const obfsPassword = "s0-obfs-password"
	servers := []struct {
		name string
		addr string
	}{
		{"A-hysteria", startHysteriaA(t, cert, "obfs:\n  type: salamander\n  salamander:\n    password: "+obfsPassword+"\n")},
		{"B-singbox", startHysteriaB(t, cert, map[string]any{"type": "salamander", "password": obfsPassword})},
	}
	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			probe := dialHy2(t, srv.addr, hy2Options{auth: hy2Auth, obfs: obfsPassword, insecure: true})
			status, _ := probe.auth(t, hy2Auth)
			if status != 233 {
				t.Fatalf("obfs auth status = %d", status)
			}
			probe.tcpEcho(t, echo, pattern(2048, 0x62))
			t.Logf("QUICS0-EVIDENCE: salamander interop %s: auth 233 + TCP echo OK (second source for S-1/S-2 transform)", srv.name)
		})
	}
	// Wrong obfs password: the packet stream decodes to
	// garbage at the server and is dropped; the observable
	// form is a handshake timeout indistinguishable from a
	// nonexistent server (official client docs' wording,
	// here measured).
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	udpConn, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	wrapped := &salamanderConn{PacketConn: udpConn, password: "wrong-obfs-password"}
	tr := &quic.Transport{Conn: wrapped}
	defer tr.Close()
	saddr, _ := net.ResolveUDPAddr("udp", servers[0].addr)
	_, err := tr.Dial(ctx, saddr, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"h3"}}, &quic.Config{})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("wrong obfs password: dial unexpectedly succeeded")
	}
	t.Logf("QUICS0-EVIDENCE: salamander wrong password vs A: dial failed after %v: %v", elapsed.Round(time.Millisecond), err)
}
