//go:build with_quic && with_utls && with_wireguard

package quics0

// TUIC probe: a rig-local client assembled from SPEC.md on
// the locked upstream quic-go API. It carries the S0 item 14
// token-candidate exclusion (the TUIC slice's gating item),
// the item 15 relay-form matrix against the real servers,
// and the item 17 failure-timing measurements. Servers:
// A = Itsusinn/tuic v2.5.1 binary, B = sing-box TUIC
// inbound.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	tuicUUIDStr = "00112233-4455-6677-8899-aabbccddeeff"
	tuicPass    = "s0-probe-password"
)

func tuicUUIDBytes(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(tuicUUIDStr, "-", ""))
	if err != nil || len(b) != 16 {
		t.Fatalf("bad uuid: %v", err)
	}
	return b
}

// --- servers -------------------------------------------------------------------

// startTuicA starts server A (Itsusinn/tuic v2.5.1).
func startTuicA(t *testing.T, cert testCert) string {
	t.Helper()
	bin := findBinary(t, "RELAVIA_TUIC_SERVER", "tuic-server")
	port := freeUDPPort(t)
	cfg := fmt.Sprintf(`log_level = "info"
server = "127.0.0.1:%d"
udp_relay_ipv6 = false
zero_rtt_handshake = false
dual_stack = false
auth_timeout = "3s"

[users]
%s = "%s"

[tls]
self_sign = false
certificate = "%s"
private_key = "%s"
alpn = ["h3"]
hostname = "localhost"
`, port, tuicUUIDStr, tuicPass, cert.CertFile, cert.KeyFile)
	confPath := writeConf(t, "tuic-server.toml", cfg)
	runCmd(t, bin, "-c", confPath)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// startTuicB starts server B (sing-box TUIC inbound).
func startTuicB(t *testing.T, cert testCert) string {
	t.Helper()
	port := freeUDPPort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "tuic", "tag": "tuic-in",
			"listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"uuid": tuicUUIDStr, "password": tuicPass}},
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": cert.CertFile,
				"key_path":         cert.KeyFile,
			},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// --- probe client ------------------------------------------------------------------

func dialTuic(t *testing.T, serverAddr string) *quic.Conn {
	t.Helper()
	// ALPN is itself part of the baseline under test:
	// server A is configured with alpn ["h3"], while the
	// sing-box inbound selects no ALPN at all (first CI
	// run: "server did not select an ALPN protocol" from
	// the TLS layer when the probe offered h3). Try h3
	// first, then no ALPN, and log which form the server
	// took.
	var lastErr error
	for _, protos := range [][]string{{"h3"}, nil} {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			NextProtos:         protos,
		}
		conn, err := quic.DialAddr(ctx, serverAddr, tlsConf, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 60 * time.Second})
		cancel()
		if err == nil {
			t.Logf("QUICS0-EVIDENCE: tuic probe dial %s ok with ALPN offered=%v negotiated=%q", serverAddr, protos, conn.ConnectionState().TLS.NegotiatedProtocol)
			t.Cleanup(func() { _ = conn.CloseWithError(0, "probe done") })
			return conn
		}
		lastErr = err
		t.Logf("tuic probe dial %s with ALPN %v failed: %v", serverAddr, protos, err)
	}
	t.Fatalf("tuic probe dial %s: %v", serverAddr, lastErr)
	return nil
}

// tokenFor exports the TUIC token under one label candidate:
// "raw" (16 raw UUID bytes), "string" (canonical 36-char
// form), "hex" (32-char hex form). The context is the raw
// password bytes in all three (S0 item 14 candidate set).
func tokenFor(t *testing.T, conn *quic.Conn, labelMode string, password string) []byte {
	t.Helper()
	uuid := tuicUUIDBytes(t)
	var label []byte
	switch labelMode {
	case "raw":
		label = uuid
	case "string":
		label = []byte(tuicUUIDStr)
	case "hex":
		label = []byte(strings.ReplaceAll(tuicUUIDStr, "-", ""))
	default:
		t.Fatalf("unknown label mode %q", labelMode)
	}
	st := conn.ConnectionState()
	token, err := st.TLS.ExportKeyingMaterial(string(label), []byte(password), 32)
	if err != nil {
		t.Fatalf("exporter (%s label): %v", labelMode, err)
	}
	return token
}

func tuicSendAuth(t *testing.T, conn *quic.Conn, uuid, token []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("open auth stream: %v", err)
	}
	msg := []byte{0x05, 0x00}
	msg = append(msg, uuid...)
	msg = append(msg, token...)
	if _, err := s.Write(msg); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	_ = s.Close()
}

// tuicConnectEcho attempts one Connect relay round trip; a
// nil error means the server accepted the session and
// relayed data (SPEC gives Connect no reply of its own, so
// data return is the only acceptance witness).
func tuicConnectEcho(conn *quic.Conn, target string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open connect stream: %w", err)
	}
	defer s.Close()
	hdr := []byte{0x05, 0x01}
	hdr, err = appendTuicAddr(hdr, target)
	if err != nil {
		return err
	}
	payload := []byte("ping-tuic-s0")
	if _, err := s.Write(append(hdr, payload...)); err != nil {
		return fmt.Errorf("write connect: %w", err)
	}
	_ = s.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(s, buf); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if string(buf) != string(payload) {
		return fmt.Errorf("echo mismatch: %q", buf)
	}
	return nil
}

// --- item 14: token candidate exclusion ---------------------------------------------

func TestQUICS0TUICToken(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	// Server A rejects loopback relay targets by default
	// (measured on CI: its log rejects them, which in the
	// first supplement run masqueraded as token rejection
	// for the one accepted form), so the echo target lives
	// on the primary non-loopback address.
	echo := startTCPEchoOn(t, "")
	addrA := startTuicA(t, cert)
	addrB := startTuicB(t, cert)

	attempt := func(serverAddr string, labelMode string, password string, rawToken []byte) error {
		conn := dialTuic(t, serverAddr)
		defer conn.CloseWithError(0, "attempt done")
		token := rawToken
		if token == nil {
			token = tokenFor(t, conn, labelMode, password)
		}
		tuicSendAuth(t, conn, tuicUUIDBytes(t), token)
		// Authenticate and Connect travel on independent
		// streams; give the server a beat to process the
		// authentication before the first Connect, and
		// retry the Connect once on a fresh stream (a
		// stream refused in the auth race says nothing
		// about the token form).
		time.Sleep(300 * time.Millisecond)
		err := tuicConnectEcho(conn, echo, 9*time.Second)
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			err = tuicConnectEcho(conn, echo, 9*time.Second)
		}
		return err
	}

	// Server A exclusion, in the S0 report's A->B->C order.
	var accepted []string
	for _, mode := range []string{"raw", "string", "hex"} {
		err := attempt(addrA, mode, tuicPass, nil)
		t.Logf("QUICS0-EVIDENCE: tuic token candidate %s vs A: err=%v", mode, err)
		if err == nil {
			accepted = append(accepted, mode)
		}
	}
	// Negative controls: a random token and a token
	// exported under the wrong password must both fail,
	// or "acceptance" above proves nothing.
	randomToken := make([]byte, 32)
	_, _ = rand.Read(randomToken)
	if err := attempt(addrA, "raw", tuicPass, randomToken); err == nil {
		t.Fatal("negative control failed: random token accepted by server A")
	} else {
		t.Logf("QUICS0-EVIDENCE: tuic token negative control (random token) vs A: rejected: %v", err)
	}
	if err := attempt(addrA, "raw", "wrong-password", nil); err == nil {
		t.Fatal("negative control failed: wrong-password token accepted by server A")
	} else {
		t.Logf("QUICS0-EVIDENCE: tuic token negative control (wrong password) vs A: rejected: %v", err)
	}
	if len(accepted) != 1 {
		t.Fatalf("server A accepted %d candidates (%v); token form is NOT uniquely determined - TUIC engine ban stands", len(accepted), accepted)
	}
	winner := accepted[0]
	// Server B cross-check: the same candidate must be
	// accepted, the other two rejected (C-3 guard against
	// server A's private deviation posing as SPEC).
	if err := attempt(addrB, winner, tuicPass, nil); err != nil {
		t.Fatalf("server B rejected the candidate A accepted (%s): %v", winner, err)
	}
	for _, mode := range []string{"raw", "string", "hex"} {
		if mode == winner {
			continue
		}
		if err := attempt(addrB, mode, tuicPass, nil); err == nil {
			t.Fatalf("server B accepted candidate %s, which A rejected - token form not unique across servers", mode)
		}
	}
	t.Logf("QUICS0-EVIDENCE: tuic token form determined: label = %s (unique acceptance at A, cross-checked at B)", winner)
}

// --- item 15: relay forms against the real servers -----------------------------------

type tuicReturn struct {
	Channel string
	Payload []byte
	Addr    string
}

type tuicPacketSink struct {
	mu      sync.Mutex
	byAssoc map[uint16][]tuicReturn
	frags   map[[4]byte][][]byte
	notify  chan struct{}
}

func newTuicPacketSink() *tuicPacketSink {
	return &tuicPacketSink{byAssoc: map[uint16][]tuicReturn{}, frags: map[[4]byte][][]byte{}, notify: make(chan struct{}, 64)}
}

func (s *tuicPacketSink) run(conn *quic.Conn) {
	go func() {
		for {
			d, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			s.ingest("datagram", d)
		}
	}()
	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go func(str *quic.ReceiveStream) {
				_ = str.SetReadDeadline(time.Now().Add(10 * time.Second))
				data, err := io.ReadAll(str)
				if err == nil && len(data) > 0 {
					s.ingest("stream", data)
				}
			}(str)
		}
	}()
}

func (s *tuicPacketSink) ingest(channel string, data []byte) {
	pkt, payload, err := parseTuicPacket(data)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if pkt.fragTotal > 1 {
		var key [4]byte
		binary.BigEndian.PutUint16(key[0:2], pkt.assocID)
		binary.BigEndian.PutUint16(key[2:4], pkt.pktID)
		if s.frags[key] == nil {
			s.frags[key] = make([][]byte, pkt.fragTotal)
		}
		if int(pkt.fragID) < int(pkt.fragTotal) {
			s.frags[key][pkt.fragID] = payload
		}
		full := true
		var joined []byte
		for _, f := range s.frags[key] {
			if f == nil {
				full = false
				break
			}
			joined = append(joined, f...)
		}
		if !full {
			return
		}
		payload = joined
		delete(s.frags, key)
	}
	s.byAssoc[pkt.assocID] = append(s.byAssoc[pkt.assocID], tuicReturn{Channel: channel, Payload: payload, Addr: pkt.addr})
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *tuicPacketSink) waitReturn(assoc uint16, timeout time.Duration) (tuicReturn, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		rs := s.byAssoc[assoc]
		s.mu.Unlock()
		if len(rs) > 0 {
			return rs[0], true
		}
		select {
		case <-s.notify:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return tuicReturn{}, false
}

var tuicPktSeq uint16 = 100

func tuicSendPacket(t *testing.T, conn *quic.Conn, channel string, assoc uint16, target string, payload []byte) {
	t.Helper()
	tuicPktSeq++
	frame := buildTuicPacket(assoc, tuicPktSeq, target, payload)
	switch channel {
	case "datagram":
		if err := conn.SendDatagram(frame); err != nil {
			t.Fatalf("send packet datagram: %v", err)
		}
	case "stream":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := conn.OpenUniStreamSync(ctx)
		if err != nil {
			t.Fatalf("open packet stream: %v", err)
		}
		if _, err := s.Write(frame); err != nil {
			t.Fatalf("write packet stream: %v", err)
		}
		_ = s.Close()
	default:
		t.Fatalf("unknown channel %q", channel)
	}
}

func tuicDissociate(t *testing.T, conn *quic.Conn, assoc uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("open dissociate stream: %v", err)
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], assoc)
	if _, err := s.Write(append([]byte{0x05, 0x03}, b[:]...)); err != nil {
		t.Fatalf("write dissociate: %v", err)
	}
	_ = s.Close()
}

func TestQUICS0TUICRelayForms(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	// Non-loopback targets: server A rejects loopback
	// relay targets by default (measured on CI); server B
	// accepts these too.
	echo1, echoAddr1 := startRecordingUDPEchoOn(t, "")
	echo2, echoAddr2 := startRecordingUDPEchoOn(t, "")
	servers := []struct {
		name string
		addr string
	}{
		{"A-itsusinn", startTuicA(t, cert)},
		{"B-singbox", startTuicB(t, cert)},
	}
	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			// The winning token form is re-derived per
			// server by trying candidate A first (the
			// S0 narrowing); if A-form auth fails the
			// connect echo fails and this leg reports
			// it - item 14's test is the authority.
			openSession := func() (*quic.Conn, *tuicPacketSink) {
				conn := dialTuic(t, srv.addr)
				token := tokenFor(t, conn, "raw", tuicPass)
				tuicSendAuth(t, conn, tuicUUIDBytes(t), token)
				sink := newTuicPacketSink()
				sink.run(conn)
				return conn, sink
			}
			for _, firstForm := range []string{"datagram", "stream"} {
				conn, sink := openSession()
				const assoc = 7
				payload := pattern(400, 0x51)
				tuicSendPacket(t, conn, firstForm, assoc, echoAddr1, payload)
				ret, ok := sink.waitReturn(assoc, 8*time.Second)
				if !ok {
					t.Fatalf("%s: no return for first packet via %s", srv.name, firstForm)
				}
				if string(ret.Payload) != string(payload) {
					t.Fatalf("%s: return payload mismatch via %s", srv.name, firstForm)
				}
				t.Logf("QUICS0-EVIDENCE: tuic %s: first packet via %s returned via %s (same-form=%v, return addr %s)",
					srv.name, firstForm, ret.Channel, ret.Channel == firstForm, ret.Addr)
				_ = conn.CloseWithError(0, "form leg done")
			}
			// Dissociate effectiveness: same assoc,
			// target 1 -> dissociate -> target 2 ->
			// target 1. A fresh server-side socket after
			// dissociate shows up as a new source port
			// at the echo targets.
			conn, sink := openSession()
			const assoc = 9
			tuicSendPacket(t, conn, "datagram", assoc, echoAddr1, pattern(200, 0x52))
			if _, ok := sink.waitReturn(assoc, 8*time.Second); !ok {
				t.Fatalf("%s: dissociate leg: first packet no return", srv.name)
			}
			tuicDissociate(t, conn, assoc)
			time.Sleep(300 * time.Millisecond)
			tuicSendPacket(t, conn, "datagram", assoc, echoAddr2, pattern(200, 0x53))
			// waitReturn returns the first queued return
			// (already consumed above logically); poll
			// the sink count instead.
			deadline := time.Now().Add(8 * time.Second)
			for {
				sink.mu.Lock()
				n := len(sink.byAssoc[assoc])
				sink.mu.Unlock()
				if n >= 2 || time.Now().After(deadline) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			src1 := echo1.sources()
			src2 := echo2.sources()
			t.Logf("QUICS0-EVIDENCE: tuic %s dissociate: echo1 sources=%v echo2 sources=%v", srv.name, src1, src2)
			if len(src1) == 0 || len(src2) == 0 {
				t.Fatalf("%s: dissociate leg: echo target saw no packets (src1=%v src2=%v)", srv.name, src1, src2)
			}
			recycled := src1[0] != src2[0]
			t.Logf("QUICS0-EVIDENCE: tuic %s dissociate: post-dissociate packet used new server socket=%v", srv.name, recycled)
			_ = conn.CloseWithError(0, "dissociate leg done")
		})
	}
}

// --- item 17: failure timing against the real servers --------------------------------

func TestQUICS0TUICFailureTiming(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	servers := []struct {
		name string
		addr string
	}{
		{"A-itsusinn", startTuicA(t, cert)},
		{"B-singbox", startTuicB(t, cert)},
	}
	measure := func(serverAddr string, uuid []byte, password string) (time.Duration, string) {
		var conn *quic.Conn
		var err error
		for _, protos := range [][]string{{"h3"}, nil} {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			tlsConf := &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: protos}
			conn, err = quic.DialAddr(ctx, serverAddr, tlsConf, &quic.Config{EnableDatagrams: true})
			cancel()
			if err == nil {
				break
			}
		}
		if err != nil {
			return 0, fmt.Sprintf("dial failed: %v", err)
		}
		defer conn.CloseWithError(0, "timing done")
		start := time.Now()
		token := tokenFor(t, conn, "raw", password)
		tuicSendAuth(t, conn, uuid, token)
		// A Connect attempt gives the server something
		// to act on; then watch for the server closing
		// the connection.
		done := make(chan error, 1)
		go func() { done <- tuicConnectEcho(conn, echo, 14*time.Second) }()
		select {
		case err := <-done:
			return time.Since(start), fmt.Sprintf("connect echo resolved: %v", err)
		case <-conn.Context().Done():
			return time.Since(start), "connection closed by server"
		case <-time.After(15 * time.Second):
			return time.Since(start), "no close within 15s (silent)"
		}
	}
	unknownUUID := tuicUUIDBytes(t)
	unknownUUID[15] ^= 0xFF
	for _, srv := range servers {
		d, form := measure(srv.addr, tuicUUIDBytes(t), "wrong-password")
		t.Logf("QUICS0-EVIDENCE: tuic %s wrong password: resolved in %v - %s", srv.name, d.Round(time.Millisecond), form)
		d, form = measure(srv.addr, unknownUUID, tuicPass)
		t.Logf("QUICS0-EVIDENCE: tuic %s unknown uuid: resolved in %v - %s", srv.name, d.Round(time.Millisecond), form)
	}
}
