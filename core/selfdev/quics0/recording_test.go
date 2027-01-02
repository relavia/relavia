//go:build with_quic && with_utls && with_wireguard

package quics0

// Recording servers for the QUIC S0 supplement. Two
// instruments, both assembled from the public protocol texts
// on top of the locked upstream quic-go public API:
//
//   - a TLS/QUIC-layer capture (GetConfigForClient +
//     ConnectionState) used for the control-group baseline
//     (S0 item 4) and the fingerprint comparison (item 5);
//   - a minimal Hysteria2 endpoint (HTTP/3 /auth by hand over
//     QPACK + TCPRequest echo) that records the control
//     group's /auth header set (item 6) and answers 233 the
//     way the protocol page prescribes;
//   - a minimal TUIC endpoint (SPEC.md command set) that
//     records the channel form of the control group's first
//     Packet (item 15) and its Heartbeat datagrams (item 17),
//     forwarding UDP payloads to a rig echo target and
//     returning them in the same form, as SPEC requires.
//
// These are observation instruments for the control group
// only; every decisive verdict in this supplement is taken
// against the real servers A/B, never against these doubles.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// --- TLS/QUIC layer capture ----------------------------------------------

type helloRecord struct {
	ServerName    string
	ALPNOffered   []string
	CipherSuites  []uint16
	Curves        []tls.CurveID
	SignatureAlgo []tls.SignatureScheme
	Versions      []uint16
}

type connRecord struct {
	NegotiatedALPN  string
	DidResume       bool
	Used0RTT        bool
	DatagramsRemote bool
}

type capture struct {
	mu     sync.Mutex
	hellos []helloRecord
	conns  []connRecord
}

func (c *capture) snapshotHellos() []helloRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]helloRecord(nil), c.hellos...)
}

func (c *capture) snapshotConns() []connRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]connRecord(nil), c.conns...)
}

// recordingListener starts a QUIC listener whose TLS layer
// records every ClientHello and every completed connection's
// state. The returned TLS config echoes the client's offered
// ALPN list back so any client can complete the handshake.
func recordingListener(t *testing.T, cert testCert) (net.Addr, *capture, *quic.Listener) {
	t.Helper()
	cap := &capture{}
	base := cert.tlsConfig()
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		rec := helloRecord{
			ServerName:    hello.ServerName,
			ALPNOffered:   append([]string(nil), hello.SupportedProtos...),
			CipherSuites:  append([]uint16(nil), hello.CipherSuites...),
			Curves:        append([]tls.CurveID(nil), hello.SupportedCurves...),
			SignatureAlgo: append([]tls.SignatureScheme(nil), hello.SignatureSchemes...),
			Versions:      append([]uint16(nil), hello.SupportedVersions...),
		}
		cap.mu.Lock()
		cap.hellos = append(cap.hellos, rec)
		cap.mu.Unlock()
		conf := base.Clone()
		conf.GetConfigForClient = nil
		// Echo exactly what the client offered. Forcing a
		// protocol the client never offered (e.g. "h3" for
		// the TUIC control group, which offers none) makes
		// the peer abort the handshake - measured on the
		// first CI run of this rig.
		conf.NextProtos = hello.SupportedProtos
		return conf, nil
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", base, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("recording listener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr(), cap, ln
}

// acceptLoop accepts connections until the listener closes,
// records connection state, and hands each connection to the
// protocol handler.
func acceptLoop(t *testing.T, ln *quic.Listener, cap *capture, handler func(*quic.Conn)) {
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			st := conn.ConnectionState()
			cap.mu.Lock()
			cap.conns = append(cap.conns, connRecord{
				NegotiatedALPN:  st.TLS.NegotiatedProtocol,
				DidResume:       st.TLS.DidResume,
				Used0RTT:        st.Used0RTT,
				DatagramsRemote: st.SupportsDatagrams.Remote,
			})
			cap.mu.Unlock()
			go handler(conn)
		}
	}()
}

// --- Hysteria2 recording endpoint ------------------------------------------

type hy2AuthRecord struct {
	At      time.Duration
	Headers map[string]string
}

type hy2Recording struct {
	mu       sync.Mutex
	start    time.Time
	auths    []hy2AuthRecord
	status   int    // status to answer /auth with
	ccRX     string // Hysteria-CC-RX value to return; "" = omit
	udpFlag  string // Hysteria-UDP value to return
	tcpEcho  int    // number of TCP proxy streams served
	authDone chan struct{}
	once     sync.Once
}

func newHy2Recording(status int, ccRX string) *hy2Recording {
	return &hy2Recording{start: time.Now(), status: status, ccRX: ccRX, udpFlag: "true", authDone: make(chan struct{})}
}

func (r *hy2Recording) snapshotAuths() []hy2AuthRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hy2AuthRecord(nil), r.auths...)
}

// serveHy2Recording runs the minimal Hysteria2 endpoint on an
// accepted connection: HTTP/3 control stream + SETTINGS, one
// /auth request stream answered per the recording's config,
// then TCPRequest proxy streams echoed.
func serveHy2Recording(t *testing.T, r *hy2Recording) func(*quic.Conn) {
	return func(conn *quic.Conn) {
		ctx := conn.Context()
		// Server control stream: stream type 0x00 + an empty
		// SETTINGS frame. The stream must stay open for the
		// life of the connection: closing a critical stream
		// is a connection error (measured on CI - the
		// control group tore the connection down with
		// H3_CLOSED_CRITICAL_STREAM, 0x104).
		if ctrl, err := conn.OpenUniStream(); err == nil {
			var b []byte
			b = quicvarint.Append(b, 0x00)
			b = quicvarint.Append(b, 0x04)
			b = quicvarint.Append(b, 0)
			_, _ = ctrl.Write(b)
		}
		// Drain client unidirectional streams (control,
		// QPACK encoder/decoder).
		go func() {
			for {
				s, err := conn.AcceptUniStream(ctx)
				if err != nil {
					return
				}
				go func(s *quic.ReceiveStream) {
					_, _ = io.Copy(io.Discard, s)
				}(s)
			}
		}()
		// First bidirectional stream: the /auth request.
		str, err := conn.AcceptStream(ctx)
		if err != nil {
			t.Logf("QUICS0-EVIDENCE: hy2 recording: first AcceptStream failed: %v", err)
			return
		}
		if !r.answerAuth(t, str) {
			t.Logf("QUICS0-EVIDENCE: hy2 recording: answerAuth failed")
			return
		}
		t.Logf("QUICS0-EVIDENCE: hy2 recording: auth answered, waiting for proxy streams")
		r.once.Do(func() { close(r.authDone) })
		// Subsequent streams: TCPRequest proxy echo.
		for {
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				t.Logf("QUICS0-EVIDENCE: hy2 recording: proxy AcceptStream ended: %v", err)
				return
			}
			go r.serveTCPProxy(t, s)
		}
	}
}

// answerAuth reads HTTP/3 frames on the auth stream until the
// HEADERS frame, records the decoded header set, and writes
// the configured response HEADERS.
func (r *hy2Recording) answerAuth(t *testing.T, str *quic.Stream) bool {
	br := &streamReader{s: str}
	dec := qpack.NewDecoder()
	for {
		ftype, err := quicvarint.Read(br)
		if err != nil {
			t.Logf("hy2 recording: read frame type: %v", err)
			return false
		}
		flen, err := quicvarint.Read(br)
		if err != nil {
			t.Logf("hy2 recording: read frame length: %v", err)
			return false
		}
		payload := make([]byte, flen)
		if _, err := io.ReadFull(br, payload); err != nil {
			t.Logf("hy2 recording: read frame payload: %v", err)
			return false
		}
		if ftype != 0x01 { // not HEADERS (e.g. DATA): keep going
			continue
		}
		headers := map[string]string{}
		fields := dec.Decode(payload)
		for {
			hf, err := fields()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Logf("hy2 recording: qpack decode: %v", err)
				return false
			}
			headers[strings.ToLower(hf.Name)] = hf.Value
		}
		r.mu.Lock()
		r.auths = append(r.auths, hy2AuthRecord{At: time.Since(r.start), Headers: headers})
		r.mu.Unlock()
		// Log the header set compactly: the padding value
		// alone is ~2 KB of random text and floods the CI
		// annotation channel; its length is the evidence.
		names := make([]string, 0, len(headers))
		for k := range headers {
			names = append(names, k)
		}
		sort.Strings(names)
		t.Logf("QUICS0-EVIDENCE: hy2 recording /auth header names=%v auth=%q cc-rx=%q padding-len=%d ua=%q",
			names, headers["hysteria-auth"], headers["hysteria-cc-rx"], len(headers["hysteria-padding"]), headers["user-agent"])

		var block bytes.Buffer
		enc := qpack.NewEncoder(&block)
		status := fmt.Sprintf("%d", r.status)
		_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: status})
		if r.status == 233 {
			_ = enc.WriteField(qpack.HeaderField{Name: "hysteria-udp", Value: r.udpFlag})
			if r.ccRX != "" {
				_ = enc.WriteField(qpack.HeaderField{Name: "hysteria-cc-rx", Value: r.ccRX})
			}
		}
		_ = enc.Close()
		var out []byte
		out = quicvarint.Append(out, 0x01)
		out = quicvarint.Append(out, uint64(block.Len()))
		out = append(out, block.Bytes()...)
		if _, err := str.Write(out); err != nil {
			t.Logf("hy2 recording: write auth response: %v", err)
			return false
		}
		// The response ends with the stream's send side,
		// like a real HTTP/3 response; leaving it open
		// leaves the client's RoundTrip waiting for more
		// (first CI run: the control group's relay reset).
		_ = str.Close()
		return true
	}
}

// serveTCPProxy answers one TCPRequest stream and echoes.
func (r *hy2Recording) serveTCPProxy(t *testing.T, str *quic.Stream) {
	br := &streamReader{s: str}
	id, err := quicvarint.Read(br)
	if err != nil {
		t.Logf("QUICS0-EVIDENCE: hy2 recording proxy stream id read failed: %v", err)
		return
	}
	if id != 0x401 {
		t.Logf("QUICS0-EVIDENCE: hy2 recording: proxy stream id = %#x, want 0x401", id)
		return
	}
	addrLen, err := quicvarint.Read(br)
	if err != nil {
		t.Logf("QUICS0-EVIDENCE: hy2 recording proxy addr len read failed: %v", err)
		return
	}
	addr := make([]byte, addrLen)
	if _, err := io.ReadFull(br, addr); err != nil {
		t.Logf("QUICS0-EVIDENCE: hy2 recording proxy addr read failed: %v", err)
		return
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		t.Logf("QUICS0-EVIDENCE: hy2 recording proxy pad len read failed: %v", err)
		return
	}
	if _, err := io.CopyN(io.Discard, br, int64(padLen)); err != nil {
		t.Logf("QUICS0-EVIDENCE: hy2 recording proxy pad skip failed: %v", err)
		return
	}
	var resp []byte
	resp = append(resp, 0x00) // status OK
	resp = quicvarint.Append(resp, 0) // message length 0
	// Padding length 0. The field exists in TCPResponse
	// just as in TCPRequest (protocol text); omitting it
	// makes the peer parse the first payload byte as a
	// padding length - measured on CI as the control
	// group's "invalid padding length" download error.
	resp = quicvarint.Append(resp, 0)
	if _, err := str.Write(resp); err != nil {
		return
	}
	r.mu.Lock()
	r.tcpEcho++
	r.mu.Unlock()
	t.Logf("QUICS0-EVIDENCE: hy2 recording TCP proxy stream to %s served (echo)", string(addr))
	n, cerr := io.Copy(str, br)
	t.Logf("QUICS0-EVIDENCE: hy2 recording proxy copy to client: %d bytes, err=%v", n, cerr)
}

// streamReader adapts a stream to a buffered byte reader
// for quicvarint.Read (which needs io.ByteReader).
type streamReader struct {
	s   io.Reader
	buf [1]byte
}

func (r *streamReader) Read(p []byte) (int, error) { return r.s.Read(p) }

func (r *streamReader) ReadByte() (byte, error) {
	n, err := r.s.Read(r.buf[:])
	if n == 1 {
		return r.buf[0], nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return 0, err
}

// --- TUIC recording endpoint ------------------------------------------------

type tuicAuthRecord struct {
	At    time.Duration
	UUID  string
	Token string
}

type tuicPacketRecord struct {
	At      time.Duration
	Channel string // "datagram" or "stream"
	AssocID uint16
	Size    int
	Target  string
}

type tuicRecording struct {
	mu          sync.Mutex
	start       time.Time
	auths       []tuicAuthRecord
	packets     []tuicPacketRecord
	heartbeats  []time.Duration
	dissociates []uint16
	connects    []string
	echoAddr    string // UDP echo target to forward packets to

	assocMu sync.Mutex
	assoc   map[uint16]*tuicAssoc
}

type tuicAssoc struct {
	conn    *quic.Conn
	channel string // form of the session's first packet
	udp     *net.UDPConn
	nextPkt uint16
}

func newTuicRecording(echoAddr string) *tuicRecording {
	return &tuicRecording{start: time.Now(), echoAddr: echoAddr, assoc: map[uint16]*tuicAssoc{}}
}

func (r *tuicRecording) snapshotPackets() []tuicPacketRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tuicPacketRecord(nil), r.packets...)
}

func (r *tuicRecording) snapshotHeartbeats() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.heartbeats...)
}

// serveTuicRecording runs the minimal TUIC endpoint: it
// records Authenticate, forwards Packet payloads (either
// channel form) to the rig UDP echo target and returns them
// in the same form (SPEC: the server replies in the form of
// the session's first packet), echoes Connect streams, and
// records Dissociate and Heartbeat arrivals.
func serveTuicRecording(t *testing.T, r *tuicRecording) func(*quic.Conn) {
	return func(conn *quic.Conn) {
		ctx := conn.Context()
		go func() { // datagrams: Heartbeat + Packet(native)
			for {
				d, err := conn.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				if len(d) == 2 && d[0] == 0x05 && d[1] == 0x04 {
					r.mu.Lock()
					r.heartbeats = append(r.heartbeats, time.Since(r.start))
					r.mu.Unlock()
					continue
				}
				if len(d) >= 2 && d[0] == 0x05 && d[1] == 0x02 {
					r.handlePacket(t, conn, "datagram", d)
					continue
				}
				t.Logf("tuic recording: unrecognised datagram: % x", d[:min(8, len(d))])
			}
		}()
		go func() { // unidirectional streams: Authenticate / Packet(quic) / Dissociate
			for {
				s, err := conn.AcceptUniStream(ctx)
				if err != nil {
					return
				}
				go r.handleUniStream(t, conn, s)
			}
		}()
		for { // bidirectional streams: Connect
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			go r.handleConnect(t, s)
		}
	}
}

func (r *tuicRecording) handleUniStream(t *testing.T, conn *quic.Conn, s *quic.ReceiveStream) {
	// Commands are parsed incrementally: a sender may keep
	// a stream open (the control group does not close its
	// Packet streams promptly), so reading to EOF before
	// parsing would stall every command until the read
	// deadline - the first CI run's relay-form failure.
	_ = s.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := &streamReader{s: s}
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != 0x05 {
		t.Logf("tuic recording: uni stream ver = %#x", head[0])
		return
	}
	switch head[1] {
	case 0x00: // Authenticate: UUID(16) + TOKEN(32)
		body := make([]byte, 48)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Logf("tuic recording: auth body: %v", err)
			return
		}
		r.mu.Lock()
		r.auths = append(r.auths, tuicAuthRecord{
			At:    time.Since(r.start),
			UUID:  fmt.Sprintf("%x", body[0:16]),
			Token: fmt.Sprintf("%x", body[16:48]),
		})
		r.mu.Unlock()
		t.Logf("QUICS0-EVIDENCE: tuic recording auth uuid=%x", body[0:16])
	case 0x02: // Packet via stream (quic form): one or more
		// Packet commands may share the stream; the first
		// one's header was already consumed (VER+TYPE), so
		// parse it from the buffered remainder, then loop.
		if !r.handlePacketStream(t, conn, br, true) {
			return
		}
		for {
			h2 := make([]byte, 2)
			if _, err := io.ReadFull(br, h2); err != nil {
				return
			}
			if h2[0] != 0x05 || h2[1] != 0x02 {
				t.Logf("tuic recording: packet stream next header = % x", h2)
				return
			}
			if !r.handlePacketStream(t, conn, br, true) {
				return
			}
		}
	case 0x03: // Dissociate
		b := make([]byte, 2)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		assoc := binary.BigEndian.Uint16(b)
		r.mu.Lock()
		r.dissociates = append(r.dissociates, assoc)
		r.mu.Unlock()
		r.dropAssoc(assoc)
		t.Logf("QUICS0-EVIDENCE: tuic recording dissociate assoc=%d", assoc)
	}
}

// handlePacketStream parses one Packet command body (after
// VER+TYPE) from br and forwards it. The command layout is
// ASSOC_ID | PKT_ID | FRAG_TOTAL | FRAG_ID | SIZE | ADDR |
// DATA(SIZE).
func (r *tuicRecording) handlePacketStream(t *testing.T, conn *quic.Conn, br io.Reader, _ bool) bool {
	fixed := make([]byte, 6)
	if _, err := io.ReadFull(br, fixed); err != nil {
		t.Logf("tuic recording: packet fixed fields: %v", err)
		return false
	}
	var sb [2]byte
	if _, err := io.ReadFull(br, sb[:]); err != nil {
		return false
	}
	size := int(binary.BigEndian.Uint16(sb[:]))
	addr, err := readTuicAddr(br)
	if err != nil {
		t.Logf("tuic recording: packet addr: %v", err)
		return false
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(br, payload); err != nil {
		return false
	}
	pkt := &tuicPacket{
		assocID:   binary.BigEndian.Uint16(fixed[0:2]),
		pktID:     binary.BigEndian.Uint16(fixed[2:4]),
		fragTotal: fixed[4],
		fragID:    fixed[5],
		addr:      addr,
	}
	r.forwardPacket(t, conn, "stream", pkt, payload)
	return true
}

func (r *tuicRecording) handleConnect(t *testing.T, s *quic.Stream) {
	br := &streamReader{s: s}
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 0x05 || head[1] != 0x01 {
		return
	}
	addr, err := readTuicAddr(br)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.connects = append(r.connects, addr)
	r.mu.Unlock()
	t.Logf("QUICS0-EVIDENCE: tuic recording connect to %s (echoing stream)", addr)
	_, _ = io.Copy(s, br)
}

// handlePacket parses one Packet command (datagram payload
// or a whole uni-stream body), records it, and forwards the
// reassembled payload to the echo target.
func (r *tuicRecording) handlePacket(t *testing.T, conn *quic.Conn, channel string, data []byte) {
	pkt, payload, err := parseTuicPacket(data)
	if err != nil {
		t.Logf("tuic recording: packet parse (%s): %v", channel, err)
		return
	}
	r.forwardPacket(t, conn, channel, pkt, payload)
}

// forwardPacket records one parsed packet and forwards its
// payload to the rig echo target.
func (r *tuicRecording) forwardPacket(t *testing.T, conn *quic.Conn, channel string, pkt *tuicPacket, payload []byte) {
	if pkt.fragTotal > 1 {
		// The rig's control-group legs use unfragmented
		// packets; record and drop rather than reassemble.
		t.Logf("tuic recording: fragmented packet assoc=%d frag %d/%d - recorded, not forwarded", pkt.assocID, pkt.fragID, pkt.fragTotal)
		return
	}
	r.mu.Lock()
	r.packets = append(r.packets, tuicPacketRecord{
		At: time.Since(r.start), Channel: channel, AssocID: pkt.assocID,
		Size: len(payload), Target: pkt.addr,
	})
	r.mu.Unlock()
	t.Logf("QUICS0-EVIDENCE: tuic recording packet assoc=%d via %s target=%s size=%d", pkt.assocID, channel, pkt.addr, len(payload))
	a := r.getAssoc(pkt.assocID, conn, channel)
	dst, err := net.ResolveUDPAddr("udp", r.echoAddr)
	if err != nil {
		return
	}
	// The echo target is fixed for the rig; the packet's own
	// address is the client's target, which in these legs is
	// the same echo service.
	_ = dst
	if _, err := a.udp.WriteToUDP(payload, dst); err != nil {
		t.Logf("tuic recording: forward assoc=%d: %v", pkt.assocID, err)
	}
}

func (r *tuicRecording) getAssoc(id uint16, conn *quic.Conn, channel string) *tuicAssoc {
	r.assocMu.Lock()
	defer r.assocMu.Unlock()
	if a, ok := r.assoc[id]; ok {
		return a
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return &tuicAssoc{conn: conn, channel: channel}
	}
	a := &tuicAssoc{conn: conn, channel: channel, udp: udp}
	r.assoc[id] = a
	go r.assocReader(a)
	return a
}

func (r *tuicRecording) dropAssoc(id uint16) {
	r.assocMu.Lock()
	defer r.assocMu.Unlock()
	if a, ok := r.assoc[id]; ok {
		if a.udp != nil {
			_ = a.udp.Close()
		}
		delete(r.assoc, id)
	}
}

// assocReader returns echo replies to the client as Packet
// commands in the session's first-packet form, with the
// reply's source address set to the echo target (the address
// the server actually received the reply from, per SPEC).
func (r *tuicRecording) assocReader(a *tuicAssoc) {
	buf := make([]byte, 65536)
	for {
		n, src, err := a.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		payload := append([]byte(nil), buf[:n]...)
		r.sendPacketBack(a, src.String(), payload)
	}
}

func (r *tuicRecording) sendPacketBack(a *tuicAssoc, srcAddr string, payload []byte) {
	// Find the assoc id for this assoc.
	r.assocMu.Lock()
	var id uint16
	for k, v := range r.assoc {
		if v == a {
			id = k
			break
		}
	}
	r.assocMu.Unlock()
	a.nextPkt++
	frame := buildTuicPacket(id, a.nextPkt, srcAddr, payload)
	switch a.channel {
	case "datagram":
		_ = a.conn.SendDatagram(frame)
	case "stream":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := a.conn.OpenUniStreamSync(ctx)
		if err != nil {
			return
		}
		_, _ = s.Write(frame)
		_ = s.Close()
	}
}

// --- TUIC address + packet codec (SPEC.md, shared rig code) ------------------

func readTuicAddr(r io.Reader) (string, error) {
	tb := make([]byte, 1)
	if _, err := io.ReadFull(r, tb); err != nil {
		return "", err
	}
	var host string
	switch tb[0] {
	case 0xff:
		return "", nil // None: no address, no port
	case 0x00:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x02:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		return "", fmt.Errorf("bad addr type %#x", tb[0])
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(pb[:])), nil
}

func appendTuicAddr(b []byte, addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconvAtoi(portStr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		b = append(b, 0x01)
		b = append(b, ip.To4()...)
	case ip != nil:
		b = append(b, 0x02)
		b = append(b, ip.To16()...)
	default:
		if len(host) > 255 {
			return nil, fmt.Errorf("domain too long")
		}
		b = append(b, 0x00, byte(len(host)))
		b = append(b, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(b, pb[:]...), nil
}

type tuicPacket struct {
	assocID   uint16
	pktID     uint16
	fragTotal uint8
	fragID    uint8
	addr      string
}

// parseTuicPacket parses a full Packet command (starting at
// the VER byte) and returns header + this fragment's payload.
func parseTuicPacket(data []byte) (*tuicPacket, []byte, error) {
	if len(data) < 2 || data[0] != 0x05 || data[1] != 0x02 {
		return nil, nil, fmt.Errorf("not a packet command")
	}
	br := bytes.NewReader(data[2:])
	hdr := make([]byte, 6)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, nil, err
	}
	p := &tuicPacket{
		assocID:   binary.BigEndian.Uint16(hdr[0:2]),
		pktID:     binary.BigEndian.Uint16(hdr[2:4]),
		fragTotal: hdr[4],
		fragID:    hdr[5],
	}
	// SIZE is 2 bytes after the fixed fields? No: SPEC order
	// is ASSOC_ID | PKT_ID | FRAG_TOTAL | FRAG_ID | SIZE |
	// ADDR | DATA — but hdr above only took 6 bytes through
	// FRAG_ID; SIZE follows before ADDR.
	var sb [2]byte
	if _, err := io.ReadFull(br, sb[:]); err != nil {
		return nil, nil, err
	}
	size := int(binary.BigEndian.Uint16(sb[:]))
	addr, err := readTuicAddr(br)
	if err != nil {
		return nil, nil, err
	}
	p.addr = addr
	payload := make([]byte, size)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, nil, err
	}
	return p, payload, nil
}

func buildTuicPacket(assocID, pktID uint16, addr string, payload []byte) []byte {
	b := []byte{0x05, 0x02}
	var hb [6]byte
	binary.BigEndian.PutUint16(hb[0:2], assocID)
	binary.BigEndian.PutUint16(hb[2:4], pktID)
	hb[4] = 1 // FRAG_TOTAL
	hb[5] = 0 // FRAG_ID
	b = append(b, hb[:]...)
	var sb [2]byte
	binary.BigEndian.PutUint16(sb[:], uint16(len(payload)))
	b = append(b, sb[:]...)
	b, _ = appendTuicAddr(b, addr)
	return append(b, payload...)
}
