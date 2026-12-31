//go:build with_quic && with_utls && with_wireguard

package diffrig

// VLESS differential rig (spec: docs/自研协议路线-04-vless.md
// section 4). Server A is Xray-core v26.12.22 (black-box
// binary, located via RELAVIA_XRAY or PATH; skips loudly when
// absent), server B is a sing-box VLESS inbound via the rig's
// startBox. The control client is the sing-box VLESS outbound
// driven through a local mixed inbound. The engine under test
// is core/selfdev/vless.
//
// The S0 supplement rig (vless_s0_supplement_test.go) already
// carries the raw-byte client and the UDP round-trip legs
// that closed S0 items 1 and 10; this file is the S1 gate rig
// proper: G1 interop, G2 wire differential, G4 error samples
// (including the fallbacks false-positive veto sample) and
// the composite-plane integration. The request decoder below
// is a rig-local third assembly written from the protocol
// page; it shares no code with the engine or the vector
// generator.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/selfdev/shadowsocks"
	"openproxy/core/selfdev/vless"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

// vlessWrongUUID flips the LAST byte of the rig UUID: per S0
// item 8 the wrong value must land outside bytes 6/7, which
// server A does not compare - a flip there would make the
// sample void against A.
const vlessWrongUUID = "40732040-0000-4000-8000-000000000099"

// --- server A variants ------------------------------------------------

// startXrayVLESSCfg starts server A with a caller-supplied
// streamSettings object (TLS and fallbacks variants).
func startXrayVLESSCfg(t *testing.T, settings map[string]any, stream map[string]any) string {
	t.Helper()
	bin := findXray(t)
	port := freePort(t)
	if stream == nil {
		stream = map[string]any{"network": "tcp"}
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       settings,
			"streamSettings": stream,
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"firewall": []any{map[string]any{"action": "allow"}},
			},
		}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			lines := strings.Split(strings.TrimRight(logBuf.String(), "\n"), "\n")
			if len(lines) > 30 {
				lines = lines[len(lines)-30:]
			}
			t.Logf("xray log (tail):\n%s", strings.Join(lines, "\n"))
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

func startXrayVLESSTLS(t *testing.T, certPath, keyPath string) string {
	t.Helper()
	return startXrayVLESSCfg(t,
		map[string]any{
			"clients":    []any{map[string]any{"id": vlessUUID}},
			"decryption": "none",
		},
		map[string]any{
			"network": "tcp", "security": "tls",
			"tlsSettings": map[string]any{
				"certificates": []any{map[string]any{
					"certificateFile": certPath,
					"keyFile":         keyPath,
				}},
			},
		})
}

// startXrayVLESSFallbacks starts server A with a fallbacks
// rule sending unauthenticated connections to the web server
// at fallbackPort (an ordinary site, no identity marker) -
// the section 4.4 veto-sample server.
func startXrayVLESSFallbacks(t *testing.T, fallbackPort int) string {
	t.Helper()
	return startXrayVLESSCfg(t,
		map[string]any{
			"clients":    []any{map[string]any{"id": vlessUUID}},
			"decryption": "none",
			"fallbacks":  []any{map[string]any{"dest": fallbackPort}},
		}, nil)
}

// --- engine helpers -----------------------------------------------------

func vlessEngineClient(t *testing.T, uuid string) *vless.Client {
	t.Helper()
	c, err := vless.NewClient(vless.Config{UUID: uuid, UDPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func echoViaVLESS(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
	}
	_ = conn.(interface{ CloseWrite() error }).CloseWrite()
	got := make([]byte, len(payload))
	if len(payload) > 0 {
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo (%d bytes): %v", len(payload), err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo corrupted (%d bytes)", len(payload))
		}
	}
}

// decodeVLESSRequest parses a captured client->server stream
// per the protocol page: version(1) || uuid(16) || addons
// length(1) || addons || cmd(1) || port(2 BE) || address type
// || address || payload. Rig-local third assembly.
type rigVLESSRequest struct {
	Version  byte
	UUID     string
	AddonsLn int
	Cmd      byte
	Target   shadowsocks.Addr
	HeaderLn int
	Payload  []byte
}

func decodeVLESSRequest(t *testing.T, stream []byte) *rigVLESSRequest {
	t.Helper()
	if len(stream) < 19 {
		t.Fatalf("captured stream too short for a vless header: %d bytes", len(stream))
	}
	r := &rigVLESSRequest{Version: stream[0]}
	r.UUID = fmt.Sprintf("%x", stream[1:17])
	r.AddonsLn = int(stream[17])
	pos := 18 + r.AddonsLn
	if len(stream) < pos+3 {
		t.Fatalf("captured stream truncated after addons")
	}
	r.Cmd = stream[pos]
	port := int(binary.BigEndian.Uint16(stream[pos+1 : pos+3]))
	pos += 3
	if len(stream) < pos+1 {
		t.Fatalf("captured stream truncated at address type")
	}
	switch stream[pos] {
	case 0x01:
		if len(stream) < pos+1+4 {
			t.Fatalf("captured stream truncated at ipv4 address")
		}
		r.Target = shadowsocks.Addr{Host: net.IP(stream[pos+1 : pos+5]).String(), Port: port}
		pos += 1 + 4
	case 0x02:
		l := int(stream[pos+1])
		if len(stream) < pos+2+l {
			t.Fatalf("captured stream truncated at domain address")
		}
		r.Target = shadowsocks.Addr{Host: string(stream[pos+2 : pos+2+l]), Port: port}
		pos += 2 + l
	case 0x03:
		if len(stream) < pos+1+16 {
			t.Fatalf("captured stream truncated at ipv6 address")
		}
		r.Target = shadowsocks.Addr{Host: net.IP(stream[pos+1 : pos+17]).String(), Port: port}
		pos += 1 + 16
	default:
		t.Fatalf("captured stream: unknown address type 0x%02x", stream[pos])
	}
	r.HeaderLn = pos
	r.Payload = stream[pos:]
	return r
}

// --- G1: interop ---------------------------------------------------------

func TestVLESSRigG1ServerA(t *testing.T) {
	serverAddr := startXrayVLESS(t, "127.0.0.1")
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	client := vlessEngineClient(t, vlessUUID)
	for _, size := range []int{100, 200000} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		conn, err := client.DialTCP(ctx, serverAddr, echoTarget)
		if err != nil {
			cancel()
			t.Fatalf("size %d: dial server A: %v", size, err)
		}
		echoViaVLESS(t, conn, pattern(size, 0x31))
		cancel()
	}
	// Domain target.
	_, port := hostPort(echoAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	conn, err := client.DialTCP(ctx, serverAddr, shadowsocks.Addr{Host: "localhost", Port: port})
	if err != nil {
		cancel()
		t.Fatalf("domain target: dial server A: %v", err)
	}
	echoViaVLESS(t, conn, pattern(1024, 0x32))
	cancel()
	// Control group baseline against the same server.
	socks := startVLESSControlClient(t, serverAddr)
	c := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, c, pattern(4096, 0x33))
	_ = c.Close()
	if !bytes.Equal(got, pattern(4096, 0x33)) {
		t.Fatalf("control group echo against server A corrupted")
	}
}

func TestVLESSRigG1ServerB(t *testing.T) {
	serverAddr := startVLESSServerB(t, "127.0.0.1")
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	client := vlessEngineClient(t, vlessUUID)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	conn, err := client.DialTCP(ctx, serverAddr, echoTarget)
	if err != nil {
		cancel()
		t.Fatalf("dial server B: %v", err)
	}
	echoViaVLESS(t, conn, pattern(65536, 0x41))
	cancel()
	socks := startVLESSControlClient(t, serverAddr)
	c := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, c, pattern(4096, 0x42))
	_ = c.Close()
	if !bytes.Equal(got, pattern(4096, 0x42)) {
		t.Fatalf("control group echo against server B corrupted")
	}
}

// TestVLESSRigG1TLS runs the engine's TLS face against server
// A's TLS inbound (rig CA, SNI localhost), plus the section
// 4.4 certificate negatives: an expired leaf and a wrong-host
// leaf must both fail the dial under strict verification.
func TestVLESSRigG1TLS(t *testing.T) {
	certs := makeRigCerts(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	serverAddr := startXrayVLESSTLS(t, certs.certPath, certs.keyPath)
	client, err := vless.NewClient(vless.Config{
		UUID: vlessUUID, UDPEnabled: true,
		TLS: true, ServerName: "localhost", RootCAs: certs.caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	conn, err := client.DialTCP(ctx, serverAddr, echoTarget)
	if err != nil {
		cancel()
		t.Fatalf("TLS dial server A: %v", err)
	}
	echoViaVLESS(t, conn, pattern(8192, 0x35))
	cancel()

	// allowInsecure=false against an expired certificate and
	// a wrong-host certificate: the TLS handshake must fail.
	for _, tc := range []struct {
		name string
		cert string
	}{
		{"expired", certs.expired},
		{"wrong host", certs.wrongHost},
	} {
		bad := startXrayVLESSTLS(t, tc.cert, certs.keyPath)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, err := client.DialTCP(ctx, bad, echoTarget)
		cancel()
		if err == nil {
			t.Fatalf("%s certificate: engine completed the TLS dial; want failure", tc.name)
		}
		if ke, ok := err.(*kernel.Error); !ok || ke.Kind != kernel.KindHandshakeFailed {
			t.Fatalf("%s certificate: error = %v, want KindHandshakeFailed", tc.name, err)
		}
	}
	// The same expired server with allowInsecure=true is the
	// one allowed success in this group (spec section 4.4).
	lax, err := vless.NewClient(vless.Config{
		UUID: vlessUUID, UDPEnabled: true,
		TLS: true, ServerName: "localhost", RootCAs: certs.caPool, AllowInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := startXrayVLESSTLS(t, certs.expired, certs.keyPath)
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	conn, err = lax.DialTCP(ctx, bad, echoTarget)
	if err != nil {
		cancel()
		t.Fatalf("allowInsecure dial: %v", err)
	}
	echoViaVLESS(t, conn, pattern(1024, 0x36))
	cancel()
}

// --- G2/G3: wire differential -------------------------------------------

// TestVLESSRigG2Wire captures both clients' streams to server
// B through the relay and decodes them with the rig-local
// decoder. VLESS headers carry no randomness, so for the same
// UUID and target the two headers must be BYTE-identical
// (spec section 4.3 layer 3 - this protocol does not get the
// "semantic equivalence" relaxation), and both payloads must
// reassemble exactly.
func TestVLESSRigG2Wire(t *testing.T) {
	serverAddr := startVLESSServerB(t, "127.0.0.1")
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	payload := pattern(40000, 0x51)

	relayAddr, relay := startCaptureRelay(t, serverAddr)
	client := vlessEngineClient(t, vlessUUID)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	conn, err := client.DialTCP(ctx, relayAddr, echoTarget)
	if err != nil {
		cancel()
		t.Fatalf("engine dial via relay: %v", err)
	}
	// No half-close here: the capture relay ends its
	// forwarding when the client side reaches EOF, which
	// would kill the return path mid-echo. The echo target
	// answers as bytes arrive, so a plain write + full read
	// completes the round trip.
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("engine write via relay: %v", err)
	}
	gotEng := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, gotEng); err != nil {
		t.Fatalf("engine read echo via relay: %v", err)
	}
	if !bytes.Equal(gotEng, payload) {
		t.Fatalf("engine echo via relay corrupted")
	}
	_ = conn.Close()
	cancel()
	engStream := waitCaptureStable(t, relay)
	eng := decodeVLESSRequest(t, engStream)
	if eng.Version != 0 || eng.AddonsLn != 0 || eng.Cmd != 0x01 {
		t.Fatalf("engine header: version=%d addons=%d cmd=%#x, want 0/0/0x01", eng.Version, eng.AddonsLn, eng.Cmd)
	}
	if eng.UUID != strings.ReplaceAll(vlessUUID, "-", "") {
		t.Fatalf("engine header uuid = %s, want %s", eng.UUID, vlessUUID)
	}
	if eng.Target != echoTarget {
		t.Fatalf("engine target = %v, want %v", eng.Target, echoTarget)
	}
	if eng.HeaderLn != 26 {
		t.Fatalf("engine header length = %d, want 26 (1+16+1+1+2+1+4 for an IPv4 target)", eng.HeaderLn)
	}
	if !bytes.Equal(eng.Payload, payload) {
		t.Fatalf("engine payload does not reassemble to the sent bytes")
	}

	relayAddr2, relay2 := startCaptureRelay(t, serverAddr)
	socks := startVLESSControlClient(t, relayAddr2)
	c := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, c, payload)
	_ = c.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("control echo corrupted")
	}
	ctrlStream := waitCaptureStable(t, relay2)
	ctrl := decodeVLESSRequest(t, ctrlStream)
	if !bytes.Equal(ctrlStream[:ctrl.HeaderLn], engStream[:eng.HeaderLn]) {
		t.Fatalf("control header bytes %x differ from engine header bytes %x (vless headers are deterministic)",
			ctrlStream[:ctrl.HeaderLn], engStream[:eng.HeaderLn])
	}
	if !bytes.Equal(ctrl.Payload, payload) {
		t.Fatalf("control payload does not reassemble to the sent bytes")
	}
}

// --- G4: error samples ----------------------------------------------------

// TestVLESSRigG4Errors covers the spec section 4.4 error set:
// wrong UUID on both servers (silent drop - no response may
// ever arrive), the adapter-level handshake verdicts, and the
// fallbacks veto sample (wrong UUID against a fallbacks
// server must NOT report success; that is the one-vote veto
// of spec sections 3.2/4.6).
func TestVLESSRigG4Errors(t *testing.T) {
	serverA := startXrayVLESS(t, "127.0.0.1")
	serverB := startVLESSServerB(t, "127.0.0.1")
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	for _, srv := range []struct {
		name string
		addr string
	}{{"server A", serverA}, {"server B", serverB}} {
		bad := vlessEngineClient(t, vlessWrongUUID)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := bad.DialTCP(ctx, srv.addr, echoTarget)
		if err != nil {
			cancel()
			t.Fatalf("%s: wrong-UUID dial should connect at TCP level: %v", srv.name, err)
		}
		_, _ = conn.Write([]byte("probe"))
		_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
		if _, err := conn.Read(make([]byte, 64)); err == nil {
			t.Fatalf("%s: wrong-UUID session produced a response", srv.name)
		}
		_ = conn.Close()
		cancel()
	}

	// Adapter-level verdicts against server B: good UUID OK,
	// wrong UUID not OK.
	probe := startMarkerProbe(t)
	_, portB := hostPort(serverB)
	mkNode := func(id, uuid string) *specnode.Node {
		return &specnode.Node{
			SchemaVersion: "1.0", ID: id, Name: id, Protocol: "vless",
			Server: "127.0.0.1", Port: portB, UDP: true,
			Source: specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
			VLESS:  &specnode.CredVLESS{UUID: uuid},
		}
	}
	sb := singbox.New(singbox.Options{ProbeURL: probe})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probe})
	ctx := context.Background()
	res, err := comp.TestHandshakeNode(ctx, mkNode("10000000-0000-4000-8000-0000000000c1", vlessUUID))
	if err != nil {
		t.Fatalf("handshake (good UUID): %v", err)
	}
	if !res.OK {
		t.Fatalf("handshake (good UUID) not OK: %v", res.Error)
	}
	res, err = comp.TestHandshakeNode(ctx, mkNode("10000000-0000-4000-8000-0000000000c2", vlessWrongUUID))
	if err != nil {
		t.Fatalf("handshake (wrong UUID): %v", err)
	}
	if res.OK {
		t.Fatalf("handshake (wrong UUID) reported OK - false positive")
	}

	// Veto sample: wrong UUID against a fallbacks server. The
	// fallback site answers with an ordinary web page; the
	// self-developed probe must still judge failure (its
	// strict response-header check rejects the page's first
	// byte 'H'). The control group's verdict on the same
	// sample is recorded for the error-layer comparison.
	fbSite := startFallbackSite(t)
	_, fbPort := hostPort(strings.TrimPrefix(fbSite, "http://"))
	fbServer := startXrayVLESSFallbacks(t, fbPort)
	_, fbSrvPort := hostPort(fbServer)
	fbNode := func(id, uuid string) *specnode.Node {
		n := mkNode(id, uuid)
		n.Port = fbSrvPort
		return n
	}
	res, err = comp.TestHandshakeNode(ctx, fbNode("10000000-0000-4000-8000-0000000000c3", vlessWrongUUID))
	if err != nil {
		t.Fatalf("handshake (wrong UUID, fallbacks): %v", err)
	}
	if res.OK {
		t.Fatalf("handshake (wrong UUID, fallbacks) reported OK - VETO: fallbacks false positive")
	}
	// And the good UUID still passes against the fallbacks
	// server (fallbacks must not eat legitimate traffic).
	res, err = comp.TestHandshakeNode(ctx, fbNode("10000000-0000-4000-8000-0000000000c4", vlessUUID))
	if err != nil {
		t.Fatalf("handshake (good UUID, fallbacks server): %v", err)
	}
	if !res.OK {
		t.Fatalf("handshake (good UUID, fallbacks server) not OK: %v", res.Error)
	}
	// Control group on the veto sample, recorded (S0 item 13
	// measured it also fails, via its outbound's incidental
	// response-version check - the run record carries the
	// observed verdict either way).
	sbOnly := singbox.New(singbox.Options{ProbeURL: probe})
	cres, cerr := sbOnly.TestHandshakeNode(ctx, fbNode("10000000-0000-4000-8000-0000000000c5", vlessWrongUUID))
	if cerr != nil {
		t.Logf("control group (wrong UUID, fallbacks): error %v", cerr)
	} else {
		t.Logf("control group (wrong UUID, fallbacks): OK=%v err=%v", cres.OK, cres.Error)
	}
}

// TestVLESSRigG4CorruptResponse feeds the engine rig-local
// fake peers whose response headers are tampered with
// (spec section 4.4 response-tamper group): a wrong version
// byte and an exaggerated Addons length must fail the read,
// while a well-formed non-empty Addons field must be skipped
// with the payload delivered intact.
func TestVLESSRigG4CorruptResponse(t *testing.T) {
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	// fakePeer accepts one connection, drains the request
	// header, then writes the given raw response bytes.
	fakePeer := func(response []byte) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			// Drain: header is 26 bytes for the IPv4 echo
			// target this test uses.
			if _, err := io.ReadFull(c, make([]byte, 26)); err != nil {
				return
			}
			_, _ = c.Write(response)
			// Keep the socket open briefly so the client
			// reads the bytes, not a reset.
			time.Sleep(2 * time.Second)
		}()
		return ln.Addr().String()
	}
	client := vlessEngineClient(t, vlessUUID)
	dialAndRead := func(addr string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := client.DialTCP(ctx, addr, echoTarget)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("x"))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 64))
		return err
	}

	// Version byte 1: must be refused as a protocol error.
	if err := dialAndRead(fakePeer([]byte{0x01, 0x00, 'p', 'a', 'y'})); err == nil {
		t.Fatalf("engine accepted response version byte 1")
	} else if !strings.Contains(err.Error(), "version") {
		t.Fatalf("version tamper error = %v, want a version complaint", err)
	}
	// Addons length 200 with only 3 bytes behind it: the skip
	// must fail, not deliver the addons bytes as payload.
	if err := dialAndRead(fakePeer([]byte{0x00, 0xC8, 0x01, 0x02, 0x03})); err == nil {
		t.Fatalf("engine accepted an exaggerated addons length")
	}
	// Well-formed non-empty Addons: skipped, payload intact.
	{
		addr := fakePeer([]byte{0x00, 0x03, 0x0A, 0x01, 0x62, 'r', 'e', 'a', 'l'})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := client.DialTCP(ctx, addr, echoTarget)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("x"))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read through non-empty addons: %v", err)
		}
		if string(buf) != "real" {
			t.Fatalf("payload after addons = %q, want %q", buf, "real")
		}
	}
}

// --- UDP round trip -------------------------------------------------------

// TestVLESSRigUDPRoundtrip runs the engine's native Cmd=0x02
// sessions against both servers, with per-server asserted
// ladders that respect the S0-measured return ceilings
// (A: 8190 B; B: 16382 B - the ladders stay well inside
// both). The S0 supplement rig already closed the raw-byte
// round trip in CI; this leg proves the ENGINE's framing
// (single-write frames, response-header handling, session
// target semantics) end to end. Where the local sandbox
// blocks UDP loopback the leg skips loudly and runs in CI.
func TestVLESSRigUDPRoundtrip(t *testing.T) {
	echoAddr, ok := udpEchoServer(t)
	if !ok {
		t.Skip("UDP loopback unavailable in this environment - engine UDP round trip runs in CI")
	}
	echoTarget := parseAddr(t, echoAddr)
	for _, srv := range []struct {
		name   string
		addr   string
		ladder []int
	}{
		{"server A (xray)", startXrayVLESS(t, "127.0.0.1"), []int{1, 512, 4096, 8190}},
		{"server B (sing-box)", startVLESSServerB(t, "127.0.0.1"), []int{1, 512, 4096, 8192}},
	} {
		client := vlessEngineClient(t, vlessUUID)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		pc, err := client.DialUDP(ctx, srv.addr)
		if err != nil {
			cancel()
			t.Fatalf("%s: DialUDP: %v", srv.name, err)
		}
		for _, size := range srv.ladder {
			payload := pattern(size, byte(0xB0+size%13))
			if _, err := pc.WriteTo(payload, echoTarget); err != nil {
				t.Fatalf("%s size %d: WriteTo: %v", srv.name, size, err)
			}
			_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 65535)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("%s size %d: ReadFrom: %v", srv.name, size, err)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatalf("%s size %d: echo mismatch (got %d bytes)", srv.name, size, n)
			}
			if from != echoTarget {
				t.Fatalf("%s size %d: responder = %v, want session target %v", srv.name, size, from, echoTarget)
			}
		}
		// Batch: three datagrams written before any read come
		// back as three frames, in order.
		batch := [][]byte{pattern(100, 0xC1), pattern(200, 0xC2), pattern(300, 0xC3)}
		for _, p := range batch {
			if _, err := pc.WriteTo(p, echoTarget); err != nil {
				t.Fatalf("%s batch write: %v", srv.name, err)
			}
		}
		for i, p := range batch {
			_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 65535)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("%s batch %d: ReadFrom: %v", srv.name, i, err)
			}
			if !bytes.Equal(buf[:n], p) {
				t.Fatalf("%s batch %d: echo mismatch (got %d bytes)", srv.name, i, n)
			}
		}
		// Empty datagram: echoed as a zero-length frame and
		// the session survives (S0 item 1).
		if _, err := pc.WriteTo(nil, echoTarget); err != nil {
			t.Fatalf("%s empty datagram write: %v", srv.name, err)
		}
		probe := pattern(512, 0xD1)
		if _, err := pc.WriteTo(probe, echoTarget); err != nil {
			t.Fatalf("%s post-empty write: %v", srv.name, err)
		}
		for {
			_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 65535)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("%s after empty datagram: %v", srv.name, err)
			}
			if n == 0 {
				continue
			}
			if !bytes.Equal(buf[:n], probe) {
				t.Fatalf("%s after empty datagram: echo mismatch (got %d bytes)", srv.name, n)
			}
			break
		}
		_ = pc.Close()
		cancel()
		t.Logf("%s: engine UDP ladder, batch and empty-datagram legs OK", srv.name)
	}
}

// --- composite plane integration -------------------------------------------

func TestVLESSRigPlane(t *testing.T) {
	probeURL := startMarkerProbe(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	serverAddr := startVLESSServerB(t, "127.0.0.1")
	_, portB := hostPort(serverAddr)
	ctx := context.Background()

	node := &specnode.Node{
		SchemaVersion: "1.0", ID: "10000000-0000-4000-8000-0000000000d1", Name: "vless-plane", Protocol: "vless",
		Server: "127.0.0.1", Port: portB, UDP: true,
		Source: specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
		VLESS:  &specnode.CredVLESS{UUID: vlessUUID},
	}
	sb := singbox.New(singbox.Options{ProbeURL: probeURL})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probeURL})
	if err := comp.StartNode(ctx, node, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("composite StartNode (vless, selfdev plane): %v", err)
	}
	defer func() { _ = comp.Stop(ctx) }()
	mixed := comp.MixedAddr()
	if mixed == "" {
		t.Fatalf("plane MixedAddr is empty after StartNode")
	}
	conn := socks5Connect(t, mixed, echoTarget)
	got := echoRoundTrip(t, conn, pattern(8192, 0xA1))
	_ = conn.Close()
	if !bytes.Equal(got, pattern(8192, 0xA1)) {
		t.Fatalf("plane TCP echo corrupted")
	}
}
