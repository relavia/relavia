//go:build with_quic && with_utls && with_wireguard

package diffrig

// VMess differential rig (spec: docs/自研协议路线-03-vmess.md
// section 4). Server A is v2ray-core v5.53.0 (black-box binary,
// located via RELAVIA_V2RAY or PATH; skips loudly when absent),
// server B is a sing-box VMess inbound via the rig's startBox.
// The control client is the sing-box outbound driven through a
// local mixed inbound, mirroring the Trojan rig. The engine
// under test is core/selfdev/vmess.
//
// The wire decoder in this file is a third, rig-local assembly
// written from the protocol page; it shares no code with the
// engine or the vector generator.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/selfdev/shadowsocks"
	"openproxy/core/selfdev/vmess"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

const (
	vmessUUID      = "40732040-0000-4000-8000-000000000001"
	vmessWrongUUID = "7b3224c2-0000-4000-8000-000000000001"
)

// --- servers ------------------------------------------------------

func findV2Ray(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("RELAVIA_V2RAY"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		t.Fatalf("RELAVIA_V2RAY=%s does not exist", p)
	}
	p, err := exec.LookPath("v2ray")
	if err != nil {
		t.Skip("v2ray binary not found (set RELAVIA_V2RAY): server A legs skip")
	}
	return p
}

// startV2Ray starts server A (v2ray-core) with a VMessAEAD
// inbound (alterId 0). When certs is non-nil the inbound is
// wrapped in TLS with the rig leaf certificate.
func startV2Ray(t *testing.T, certs *rigCerts) string {
	t.Helper()
	bin := findV2Ray(t)
	port := freePort(t)
	stream := map[string]any{"network": "tcp"}
	if certs != nil {
		stream["security"] = "tls"
		stream["tlsSettings"] = map[string]any{
			"certificates": []any{map[string]any{
				"certificateFile": certs.certPath,
				"keyFile":         certs.keyPath,
			}},
		}
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "vmess",
			"settings": map[string]any{
				"clients": []any{map[string]any{"id": vmessUUID, "alterId": 0}},
			},
			"streamSettings": stream,
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "v2ray.json")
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
			t.Logf("v2ray log:\n%s", logBuf.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// startVMessServerB starts server B: a sing-box VMess inbound
// (alterId 0) with a direct outbound.
func startVMessServerB(t *testing.T) string {
	t.Helper()
	port := freePort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "vmess", "tag": "vm-in",
			"listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"uuid": vmessUUID, "alterId": 0}},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// startVMessControlClient starts the control group: a sing-box
// mixed inbound whose outbound is a VMess client to serverAddr.
func startVMessControlClient(t *testing.T, serverAddr, uuid, security string) string {
	t.Helper()
	host, port := hostPort(serverAddr)
	cport := freePort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in",
			"listen": "127.0.0.1", "listen_port": cport,
		}},
		"outbounds": []any{
			map[string]any{
				"type": "vmess", "tag": "vm-out",
				"server": host, "server_port": port,
				"uuid": uuid, "security": security, "alter_id": 0,
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "vm-out"},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", cport)
	waitPort(t, addr)
	return addr
}

// --- engine helpers -------------------------------------------------

func vmessEngineClient(t *testing.T, cipherName string) *vmess.Client {
	t.Helper()
	c, err := vmess.NewClient(vmess.Config{UUID: vmessUUID, Cipher: cipherName, UDPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// echoViaVMessEngine runs one TCP echo round trip through the
// engine and asserts byte equality.
func echoViaVMessEngine(t *testing.T, client *vmess.Client, serverAddr string, target shadowsocks.Addr, payload []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, serverAddr, target)
	if err != nil {
		t.Fatalf("engine dial: %v", err)
	}
	defer conn.Close()
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("engine write: %v", err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(25 * time.Second))
	if len(payload) == 0 {
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("engine read: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("empty-payload echo returned %d bytes", len(got))
		}
		return
	}
	// The echo target answers incrementally, so read exactly
	// the payload back without half-closing first (the
	// capture relays cannot forward a FIN half-close).
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("engine read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch")
	}
}

// --- rig-local wire decoder (third assembly) ------------------------

func rigKDF(key []byte, path ...[]byte) []byte {
	type fn func([]byte) []byte
	var cur fn = func(msg []byte) []byte {
		h := hmac.New(sha256.New, []byte("VMess AEAD KDF"))
		h.Write(msg)
		return h.Sum(nil)
	}
	for _, p := range path {
		prev := cur
		k := p
		if len(k) > 64 {
			k = prev(k)
		}
		padded := make([]byte, 64)
		copy(padded, k)
		cur = func(msg []byte) []byte {
			inner := make([]byte, 0, 64+len(msg))
			for i := 0; i < 64; i++ {
				inner = append(inner, padded[i]^0x36)
			}
			inner = prev(append(inner, msg...))
			outer := make([]byte, 0, 64+len(inner))
			for i := 0; i < 64; i++ {
				outer = append(outer, padded[i]^0x5c)
			}
			return prev(append(outer, inner...))
		}
	}
	return cur(key)
}

type rigDecoded struct {
	Opt       byte
	Sec       byte
	Cmd       byte
	Target    shadowsocks.Addr
	ChunkLens []int // plaintext length per chunk, terminating chunk last (0)
	Payload   []byte
}

// decodeVMessRequest opens one captured client->server VMess
// AEAD stream for uuid and returns the instruction semantics
// and the reassembled payload (encrypted ciphers only).
func decodeVMessRequest(t *testing.T, stream []byte, uuidStr string) *rigDecoded {
	t.Helper()
	uuid, err := vmess.ParseUUID(uuidStr)
	if err != nil {
		t.Fatal(err)
	}
	ckh := md5.New()
	ckh.Write(uuid[:])
	ckh.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	ck := ckh.Sum(nil)
	if len(stream) < 42 {
		t.Fatalf("stream too short: %d bytes", len(stream))
	}
	ea := stream[:16]
	block, _ := aes.NewCipher(rigKDF(ck, []byte("AES Auth ID Encryption"))[:16])
	plain := make([]byte, 16)
	block.Decrypt(plain, ea)
	if crc32.ChecksumIEEE(plain[:12]) != binary.BigEndian.Uint32(plain[12:16]) {
		t.Fatalf("EAuID CRC mismatch - stream does not open for this UUID")
	}
	gcm := func(key, nonce []byte) cipher.AEAD {
		b, _ := aes.NewCipher(key)
		g, err := cipher.NewGCMWithNonceSize(b, len(nonce))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	nonce := stream[34:42]
	lk := rigKDF(ck, []byte("VMess Header AEAD Key_Length"), ea, nonce)[:16]
	ln := rigKDF(ck, []byte("VMess Header AEAD Nonce_Length"), ea, nonce)[:12]
	lb, err := gcm(lk, ln).Open(nil, ln, stream[16:34], ea)
	if err != nil {
		t.Fatalf("ALength open: %v", err)
	}
	n := int(binary.BigEndian.Uint16(lb))
	hk := rigKDF(ck, []byte("VMess Header AEAD Key"), ea, nonce)[:16]
	hn := rigKDF(ck, []byte("VMess Header AEAD Nonce"), ea, nonce)[:12]
	ins, err := gcm(hk, hn).Open(nil, hn, stream[42:42+n+16], ea)
	if err != nil {
		t.Fatalf("AHeader open: %v", err)
	}
	f := fnv.New32a()
	f.Write(ins[:len(ins)-4])
	if f.Sum32() != binary.BigEndian.Uint32(ins[len(ins)-4:]) {
		t.Fatalf("instruction FNV mismatch")
	}
	d := &rigDecoded{
		Opt: ins[34], Sec: ins[35] & 0x0F, Cmd: ins[37],
	}
	port := int(binary.BigEndian.Uint16(ins[38:40]))
	switch ins[40] {
	case 0x01:
		d.Target = shadowsocks.Addr{Host: net.IP(ins[41:45]).String(), Port: port}
	case 0x02:
		l := int(ins[41])
		d.Target = shadowsocks.Addr{Host: string(ins[42 : 42+l]), Port: port}
	case 0x03:
		d.Target = shadowsocks.Addr{Host: net.IP(ins[41:57]).String(), Port: port}
	}
	if d.Sec == 0x05 {
		// none: basic-format raw stream after the header.
		d.Payload = stream[42+n+16:]
		return d
	}
	reqIV, reqKey := ins[1:17], ins[17:33]
	var aead cipher.AEAD
	switch d.Sec {
	case 0x03:
		b, _ := aes.NewCipher(reqKey)
		aead, _ = cipher.NewGCM(b)
	case 0x04:
		h1 := md5.Sum(reqKey)
		h2 := md5.Sum(h1[:])
		aead, err = chacha20poly1305.New(append(h1[:], h2[:]...))
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unexpected Sec %#x", d.Sec)
	}
	shake := sha3.NewShake128()
	shake.Write(reqIV)
	data := stream[42+n+16:]
	var count uint16
	for len(data) > 0 {
		if len(data) < 2 {
			t.Fatalf("truncated chunk length")
		}
		var mb [2]byte
		_, _ = io.ReadFull(shake, mb[:])
		l := int(binary.BigEndian.Uint16(data[:2]) ^ binary.BigEndian.Uint16(mb[:]))
		if len(data) < 2+l {
			t.Fatalf("truncated chunk body")
		}
		var cb [2]byte
		binary.BigEndian.PutUint16(cb[:], count)
		cnonce := append(cb[:], reqIV[2:12]...)
		pt, err := aead.Open(nil, cnonce, data[2:2+l], nil)
		if err != nil {
			t.Fatalf("chunk %d open: %v", count, err)
		}
		count++
		d.ChunkLens = append(d.ChunkLens, len(pt))
		d.Payload = append(d.Payload, pt...)
		data = data[2+l:]
	}
	return d
}

// waitCaptureStable polls a capture relay until its buffer
// stops growing (the peer has no deterministic close point
// the relay can key on), then returns the captured bytes.
func waitCaptureStable(t *testing.T, r *captureRelay) []byte {
	t.Helper()
	last := -1
	stable := 0
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		n := r.buf.Len()
		if n > 0 && n == last {
			stable++
			if stable >= 4 {
				return r.buf.Bytes()
			}
		} else {
			stable = 0
		}
		last = n
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("capture never stabilised (last size %d)", last)
	return nil
}

// --- G1: interop ------------------------------------------------------

func TestVMessRigG1ServerA(t *testing.T) {
	serverAddr := startV2Ray(t, nil)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	for _, cipherName := range []string{"aes-128-gcm", "chacha20-poly1305", "none", "auto"} {
		for _, size := range []int{100, 200000} {
			client := vmessEngineClient(t, cipherName)
			echoViaVMessEngine(t, client, serverAddr, echoTarget, pattern(size, 0x31))
		}
	}
	// Domain target.
	client := vmessEngineClient(t, "aes-128-gcm")
	host, port := hostPort(echoAddr)
	_ = host
	echoViaVMessEngine(t, client, serverAddr, shadowsocks.Addr{Host: "localhost", Port: port}, pattern(1024, 0x32))
	// Control group baseline against the same server.
	socks := startVMessControlClient(t, serverAddr, vmessUUID, "aes-128-gcm")
	conn := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, conn, pattern(4096, 0x33))
	_ = conn.Close()
	if !bytes.Equal(got, pattern(4096, 0x33)) {
		t.Fatalf("control group echo against server A corrupted")
	}
}

func TestVMessRigG1ServerB(t *testing.T) {
	serverAddr := startVMessServerB(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	for _, cipherName := range []string{"aes-128-gcm", "chacha20-poly1305", "none", "auto"} {
		client := vmessEngineClient(t, cipherName)
		echoViaVMessEngine(t, client, serverAddr, echoTarget, pattern(65536, 0x41))
	}
	socks := startVMessControlClient(t, serverAddr, vmessUUID, "aes-128-gcm")
	conn := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, conn, pattern(4096, 0x42))
	_ = conn.Close()
	if !bytes.Equal(got, pattern(4096, 0x42)) {
		t.Fatalf("control group echo against server B corrupted")
	}
}

// --- G2/G3: wire structure -------------------------------------------

func TestVMessRigG2Wire(t *testing.T) {
	serverAddr := startVMessServerB(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	payload := pattern(40000, 0x51)

	// Engine stream, captured.
	relayAddr, relay := startCaptureRelay(t, serverAddr)
	client := vmessEngineClient(t, "aes-128-gcm")
	echoViaVMessEngine(t, client, relayAddr, echoTarget, payload)
	<-relay.done
	eng := decodeVMessRequest(t, relay.buf.Bytes(), vmessUUID)
	if eng.Opt != 0x05 || eng.Sec != 0x03 || eng.Cmd != 0x01 {
		t.Fatalf("engine instruction: opt=%#x sec=%#x cmd=%#x, want 0x05/0x03/0x01", eng.Opt, eng.Sec, eng.Cmd)
	}
	if eng.Target != echoTarget {
		t.Fatalf("engine target = %v, want %v", eng.Target, echoTarget)
	}
	if !bytes.Equal(eng.Payload, payload) {
		t.Fatalf("engine payload does not reassemble to the sent bytes")
	}
	for i, l := range eng.ChunkLens {
		if l > vmess.MaxChunkPlaintext {
			t.Fatalf("engine chunk %d plaintext %d exceeds the 15000 cap", i, l)
		}
	}
	if n := len(eng.ChunkLens); n == 0 || eng.ChunkLens[n-1] != 0 {
		t.Fatalf("engine stream lacks the terminating chunk (chunk lens %v)", eng.ChunkLens)
	}

	// Control stream, captured: same semantic expectations
	// (the G2 equivalence class - wire bytes differ by
	// randomness, semantics must not).
	relayAddr2, relay2 := startCaptureRelay(t, serverAddr)
	socks := startVMessControlClient(t, relayAddr2, vmessUUID, "aes-128-gcm")
	conn := socks5Connect(t, socks, echoTarget)
	got := echoRoundTrip(t, conn, payload)
	_ = conn.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("control echo corrupted")
	}
	ctrl := decodeVMessRequest(t, waitCaptureStable(t, relay2), vmessUUID)
	if ctrl.Opt != eng.Opt || ctrl.Sec != eng.Sec || ctrl.Cmd != eng.Cmd || ctrl.Target != eng.Target {
		t.Fatalf("control semantics opt=%#x sec=%#x cmd=%#x target=%v differ from engine's", ctrl.Opt, ctrl.Sec, ctrl.Cmd, ctrl.Target)
	}
	if !bytes.Equal(ctrl.Payload, payload) {
		t.Fatalf("control payload does not reassemble to the sent bytes")
	}
	for i, l := range ctrl.ChunkLens {
		if l > vmess.MaxChunkPlaintext {
			t.Fatalf("control chunk %d plaintext %d exceeds the measured 15000 cap", i, l)
		}
	}
}

// --- G4: error samples -------------------------------------------------

// TestVMessRigG4Errors covers the spec section 4.4 error set:
// wrong UUID (silent drop on both servers), EAuID clock
// offsets at the measured ±120 s window edge, a corrupted
// response byte, and the adapter-level handshake verdicts.
func TestVMessRigG4Errors(t *testing.T) {
	serverA := startV2Ray(t, nil)
	serverB := startVMessServerB(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	// Wrong UUID: the dial succeeds (TCP), the session dies
	// silently - the first read must fail on both servers.
	for _, srv := range []string{serverA, serverB} {
		bad, err := vmess.NewClient(vmess.Config{UUID: vmessWrongUUID, Cipher: "aes-128-gcm", UDPEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := bad.DialTCP(ctx, srv, echoTarget)
		if err != nil {
			t.Fatalf("wrong-UUID dial should connect at TCP level: %v", err)
		}
		// The write itself may already meet a reset (the
		// server drops the connection on the bad header);
		// either way no response may ever arrive.
		_, _ = conn.Write([]byte("probe"))
		_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
		if _, err := conn.Read(make([]byte, 64)); err == nil {
			t.Fatalf("wrong-UUID session against %s produced a response", srv)
		}
		_ = conn.Close()
		cancel()
	}

	// Clock window (spec section 4.4, S0 item 5): +119 s is
	// inside the measured ±120 s window, +121 s is outside.
	for _, tc := range []struct {
		offset time.Duration
		wantOK bool
	}{
		{119 * time.Second, true},
		{121 * time.Second, false},
		{-121 * time.Second, false},
	} {
		off := tc.offset
		client, err := vmess.NewClient(vmess.Config{
			UUID: vmessUUID, Cipher: "aes-128-gcm", UDPEnabled: true,
			Now: func() time.Time { return time.Now().Add(off) },
		})
		if err != nil {
			t.Fatal(err)
		}
		if tc.wantOK {
			echoViaVMessEngine(t, client, serverA, echoTarget, pattern(64, 0x61))
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := client.DialTCP(ctx, serverA, echoTarget)
		if err != nil {
			t.Fatalf("offset %v dial: %v", off, err)
		}
		_, _ = conn.Write([]byte("probe"))
		_ = conn.SetReadDeadline(time.Now().Add(6 * time.Second))
		if _, err := conn.Read(make([]byte, 64)); err == nil {
			t.Fatalf("offset %v session produced a response; want rejection outside the window", off)
		}
		_ = conn.Close()
		cancel()
	}

	// Adapter-level handshake verdicts against server B: the
	// self-developed probe verifies the response V (spec
	// section 3.2); the wrong-UUID node must fail.
	probe := startMarkerProbe(t)
	hostB, portB := hostPort(serverB)
	_ = hostB
	mkNode := func(id, uuid string) *specnode.Node {
		aid := 0
		return &specnode.Node{
			SchemaVersion: "1.0", ID: id, Name: id, Protocol: "vmess",
			Server: "127.0.0.1", Port: portB, UDP: true,
			Source: specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
			VMess:  &specnode.CredVMess{UUID: uuid, AlterId: &aid, Cipher: "aes-128-gcm"},
		}
	}
	sb := singbox.New(singbox.Options{ProbeURL: probe})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probe})
	ctx := context.Background()
	res, err := comp.TestHandshakeNode(ctx, mkNode("10000000-0000-4000-8000-0000000000a1", vmessUUID))
	if err != nil {
		t.Fatalf("handshake (good UUID): %v", err)
	}
	if !res.OK {
		t.Fatalf("handshake (good UUID) not OK: %v", res.Error)
	}
	res, err = comp.TestHandshakeNode(ctx, mkNode("10000000-0000-4000-8000-0000000000a2", vmessWrongUUID))
	if err != nil {
		t.Fatalf("handshake (wrong UUID): %v", err)
	}
	if res.OK {
		t.Fatalf("handshake (wrong UUID) reported OK - false positive")
	}
}

// TestVMessRigG4CorruptResponse flips one byte of the first
// server->client flight; the engine must refuse the response
// (response-header AEAD / V verification), never deliver data.
func TestVMessRigG4CorruptResponse(t *testing.T) {
	serverAddr := startVMessServerB(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		up, err := net.Dial("tcp", serverAddr)
		if err != nil {
			return
		}
		defer up.Close()
		go func() { _, _ = io.Copy(up, c) }()
		// First server->client byte flipped, rest verbatim.
		first := make([]byte, 1)
		if _, err := io.ReadFull(up, first); err != nil {
			return
		}
		first[0] ^= 0xFF
		if _, err := c.Write(first); err != nil {
			return
		}
		_, _ = io.Copy(c, up)
	}()

	client := vmessEngineClient(t, "aes-128-gcm")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, ln.Addr().String(), echoTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 64)); err == nil {
		t.Fatal("engine accepted a response with a corrupted first byte")
	}
}

// --- TLS legs (incl. S0 item 10 ClientHello) ---------------------------

func TestVMessRigTLS(t *testing.T) {
	certs := makeRigCerts(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)

	// Functional leg: VMess+TLS against server A (v2ray with a
	// TLS inbound), full echo.
	serverA := startV2Ray(t, certs)
	_, portA := hostPort(serverA)
	tlsClient, err := vmess.NewClient(vmess.Config{
		UUID: vmessUUID, Cipher: "aes-128-gcm", UDPEnabled: true,
		TLS: true, ServerName: "localhost", RootCAs: certs.caPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	echoViaVMessEngine(t, tlsClient, fmt.Sprintf("localhost:%d", portA), echoTarget, pattern(4096, 0x71))

	// ClientHello leg (S0 item 10): the engine's TLS defaults
	// on the wire, recorded by the rig's TLS recording server
	// (the VMess payload after the handshake is not Trojan -
	// the recording server drops it; the hello is what is
	// being measured).
	rec := startRecordingServer(t, certs.certPath, certs.keyPath, "unused-by-vmess")
	mkTLS := func(sni string, alpn []string) *vmess.Client {
		c, err := vmess.NewClient(vmess.Config{
			UUID: vmessUUID, Cipher: "aes-128-gcm", UDPEnabled: true,
			TLS: true, ServerName: sni, ALPN: alpn, RootCAs: certs.caPool,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ctx := context.Background()
	for _, tc := range []struct {
		addr   string
		client *vmess.Client
	}{
		{rec.addr(), mkTLS("", nil)},
		{rec.addr(), mkTLS("localhost", []string{"h2"})},
		{"localhost:" + portOf(rec.addr()), mkTLS("", nil)},
	} {
		conn, err := tc.client.DialTCP(ctx, tc.addr, echoTarget)
		if err == nil {
			_ = conn.Close()
		}
	}
	rec.mu.Lock()
	hellos := append([]helloRecord(nil), rec.hellos...)
	rec.mu.Unlock()
	if len(hellos) != 3 {
		t.Fatalf("recording server saw %d hellos, want 3", len(hellos))
	}
	if hellos[0].serverName != "" || len(hellos[0].alpn) != 0 {
		t.Fatalf("hello 0 (IP host, unset): SNI=%q ALPN=%v, want empty/none", hellos[0].serverName, hellos[0].alpn)
	}
	if hellos[1].serverName != "localhost" || len(hellos[1].alpn) != 1 || hellos[1].alpn[0] != "h2" {
		t.Fatalf("hello 1 (SNI+ALPN set): SNI=%q ALPN=%v, want localhost/[h2]", hellos[1].serverName, hellos[1].alpn)
	}
	if hellos[2].serverName != "localhost" {
		t.Fatalf("hello 2 (domain host, SNI unset): SNI=%q, want localhost", hellos[2].serverName)
	}
}

// --- UDP -----------------------------------------------------------------

// TestVMessRigUDPEmission measures the Cmd 0x02 emission
// model on the wire (S0 item 6): one connection, instruction
// target = first datagram's target, one datagram per chunk.
func TestVMessRigUDPEmission(t *testing.T) {
	serverAddr := startVMessServerB(t)
	relayAddr, relay := startCaptureRelay(t, serverAddr)
	client := vmessEngineClient(t, "aes-128-gcm")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := client.DialUDP(ctx, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	d1 := pattern(300, 0x81)
	d2 := pattern(120, 0x82)
	t1 := shadowsocks.Addr{Host: "8.8.8.8", Port: 53}
	t2 := shadowsocks.Addr{Host: "example.com", Port: 853}
	if _, err := pc.WriteTo(d1, t1); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(d2, t2); err != nil {
		t.Fatal(err)
	}
	_ = pc.Close()
	dec := decodeVMessRequest(t, waitCaptureStable(t, relay), vmessUUID)
	if dec.Cmd != 0x02 {
		t.Fatalf("instruction cmd = %#x, want 0x02 (UDP)", dec.Cmd)
	}
	if dec.Target != t1 {
		t.Fatalf("instruction target = %v, want first datagram target %v", dec.Target, t1)
	}
	if len(dec.ChunkLens) != 3 || dec.ChunkLens[0] != len(d1) || dec.ChunkLens[1] != len(d2) || dec.ChunkLens[2] != 0 {
		t.Fatalf("chunk lens = %v, want [%d %d 0] (one datagram per chunk + terminating)", dec.ChunkLens, len(d1), len(d2))
	}
	if !bytes.Equal(dec.Payload, append(append([]byte{}, d1...), d2...)) {
		t.Fatalf("datagram payloads do not reassemble")
	}
}

// TestVMessRigUDPRoundtrip runs real UDP echo round trips
// through both servers when the environment permits UDP
// loopback at all (udpEchoServer probes it); in the sandbox
// it skips loudly and the leg runs in CI (S0 item 6 return
// leg).
func TestVMessRigUDPRoundtrip(t *testing.T) {
	echoAddr, ok := udpEchoServer(t)
	if !ok {
		t.Skip("UDP loopback unavailable in this environment - return leg runs in CI")
	}
	echoTarget := parseAddr(t, echoAddr)
	for _, srv := range []struct {
		name string
		addr string
	}{
		{"server B (sing-box)", startVMessServerB(t)},
		{"server A (v2ray)", startV2Ray(t, nil)},
	} {
		client := vmessEngineClient(t, "aes-128-gcm")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		pc, err := client.DialUDP(ctx, srv.addr)
		if err != nil {
			t.Fatal(err)
		}
		payload := pattern(512, 0x91)
		if _, err := pc.WriteTo(payload, echoTarget); err != nil {
			t.Fatalf("%s: write: %v", srv.name, err)
		}
		_ = pc.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 65535)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("%s: read: %v", srv.name, err)
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("%s: UDP echo corrupted", srv.name)
		}
		if from != echoTarget {
			t.Fatalf("%s: reply from %v, want session target %v", srv.name, from, echoTarget)
		}
		_ = pc.Close()
		cancel()
	}
}

// --- plane integration ---------------------------------------------------

// TestVMessRigPlane starts the composite adapter's forwarding
// plane for a VMess node (selfdev policy, manual mode) and
// drives a TCP echo through its mixed inbound via SOCKS5.
func TestVMessRigPlane(t *testing.T) {
	probeURL := startMarkerProbe(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	serverAddr := startVMessServerB(t)
	_, portB := hostPort(serverAddr)
	ctx := context.Background()

	aid := 0
	node := &specnode.Node{
		SchemaVersion: "1.0", ID: "10000000-0000-4000-8000-0000000000b1", Name: "vmess-plane", Protocol: "vmess",
		Server: "127.0.0.1", Port: portB, UDP: true,
		Source: specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
		VMess:  &specnode.CredVMess{UUID: vmessUUID, AlterId: &aid, Cipher: "aes-128-gcm"},
	}
	sb := singbox.New(singbox.Options{ProbeURL: probeURL})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probeURL})
	if err := comp.StartNode(ctx, node, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("composite StartNode (vmess, selfdev plane): %v", err)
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
