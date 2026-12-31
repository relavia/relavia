package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// The fake server in this file is an independent, spec-first
// assembly used only by tests: it parses engine requests per
// the protocol page and answers them, sharing no code with
// the engine's own assembly. If engine and fake server
// disagree, at least one of them is wrong - the frozen vectors
// and the diffrig arbitrate.

const testUUIDStr = "40732040-0000-4000-8000-000000000003"
const testWrongUUIDStr = "40732040-0000-4000-8000-000000000099" // last byte flipped: outside bytes 6/7 (S0 item 8)

type srvRequest struct {
	version byte
	uuid    []byte
	cmd     byte
	target  shadowsocks.Addr
}

// fakeServer accepts one VLESS connection, decodes the
// request, and serves it: for an unregistered UUID it drops
// the connection silently (the observable behaviour of both
// real servers without fallbacks); otherwise it sends the
// response header (version and Addons configurable, to
// exercise the engine's strict parser) and echoes - raw bytes
// for TCP, whole frames for UDP.
type fakeServer struct {
	ln           net.Listener
	respVersion  byte
	respAddons   []byte
	registeredID []byte
}

func startFakeServer(t *testing.T) (*fakeServer, chan *srvRequest, string) {
	t.Helper()
	return startFakeServerCfg(t, nil)
}

// startFakeServerCfg applies cfg to the server before its
// serve goroutine starts, so tests can set the response
// version / Addons without racing the accept loop.
func startFakeServerCfg(t *testing.T, cfg func(*fakeServer)) (*fakeServer, chan *srvRequest, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ParseUUID(testUUIDStr)
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeServer{ln: ln, registeredID: id[:]}
	if cfg != nil {
		cfg(fs)
	}
	reqCh := make(chan *srvRequest, 1)
	go fs.serve(reqCh)
	t.Cleanup(func() { _ = ln.Close() })
	return fs, reqCh, ln.Addr().String()
}

func (fs *fakeServer) serve(reqCh chan<- *srvRequest) {
	conn, err := fs.ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	hdr := make([]byte, 19) // version + uuid + addons len + cmd
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	req := &srvRequest{version: hdr[0], uuid: append([]byte(nil), hdr[1:17]...), cmd: hdr[18]}
	if hdr[17] != 0 {
		return // base form only in this fake: nonzero request Addons unsupported
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	var tb [1]byte
	if _, err := io.ReadFull(conn, tb[:]); err != nil {
		return
	}
	switch tb[0] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		req.target = shadowsocks.Addr{Host: net.IP(b).String(), Port: port}
	case 0x02:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		req.target = shadowsocks.Addr{Host: string(b), Port: port}
	case 0x03:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		req.target = shadowsocks.Addr{Host: net.IP(b).String(), Port: port}
	default:
		return
	}
	reqCh <- req
	if !bytes.Equal(req.uuid, fs.registeredID) {
		return // unregistered UUID: silent drop, no response header
	}
	// Response header: version || addons length || addons.
	resp := []byte{fs.respVersion, byte(len(fs.respAddons))}
	resp = append(resp, fs.respAddons...)
	if req.cmd == CmdUDP {
		if _, err := conn.Write(resp); err != nil {
			return
		}
		for {
			var lb [2]byte
			if _, err := io.ReadFull(conn, lb[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lb[:]))
			payload := make([]byte, n)
			if n > 0 {
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
			}
			out := append(lb[:], payload...)
			if _, err := conn.Write(out); err != nil {
				return
			}
		}
	}
	if _, err := conn.Write(resp); err != nil {
		return
	}
	_, _ = io.Copy(conn, conn) // raw echo until close
}

func testClient(t *testing.T, uuid string) *Client {
	t.Helper()
	c, err := NewClient(Config{UUID: uuid, UDPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEngineEchoRoundTrips(t *testing.T) {
	for _, size := range []int{0, 1, 100, 65536} {
		fs, reqCh, addr := startFakeServer(t)
		_ = fs
		client := testClient(t, testUUIDStr)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		conn, err := client.DialTCP(ctx, addr, shadowsocks.Addr{Host: "example.com", Port: 443})
		if err != nil {
			cancel()
			t.Fatalf("size %d: dial: %v", size, err)
		}
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		if size > 0 {
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("size %d: write: %v", size, err)
			}
		}
		_ = conn.(interface{ CloseWrite() error }).CloseWrite()
		if size > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			got := make([]byte, size)
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("size %d: read: %v", size, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("size %d: payload mismatch", size)
			}
		}
		req := <-reqCh
		if req.version != 0 || req.cmd != CmdTCP || req.target.Host != "example.com" || req.target.Port != 443 {
			t.Errorf("request mismatch: %+v", req)
		}
		_ = conn.Close()
		cancel()
	}
}

func TestEngineRejectsBadResponseVersion(t *testing.T) {
	_, _, addr := startFakeServerCfg(t, func(fs *fakeServer) { fs.respVersion = 0x01 })
	client := testClient(t, testUUIDStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, addr, shadowsocks.Addr{Host: "127.0.0.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("engine accepted a response with version byte 1")
	} else if !errors.Is(err, ErrProtocol) {
		t.Fatalf("error = %v, want ErrProtocol", err)
	}
}

func TestEngineSkipsResponseAddons(t *testing.T) {
	_, _, addr := startFakeServerCfg(t, func(fs *fakeServer) { fs.respAddons = []byte{0x0A, 0x01, 0x62} })
	client := testClient(t, testUUIDStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, addr, shadowsocks.Addr{Host: "127.0.0.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := []byte("through-addons")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read through response addons: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload = %q, want %q (addons must be skipped, not delivered)", got, msg)
	}
}

func TestEngineWrongUUIDDropped(t *testing.T) {
	_, _, addr := startFakeServer(t)
	client := testClient(t, testWrongUUIDStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, addr, shadowsocks.Addr{Host: "127.0.0.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("probe"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("wrong-UUID session produced a response")
	}
}

func TestEngineUDPSession(t *testing.T) {
	_, reqCh, addr := startFakeServer(t)
	client := testClient(t, testUUIDStr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := client.DialUDP(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target := shadowsocks.Addr{Host: "8.8.8.8", Port: 53}
	dgram := []byte("fake-dns-query-bytes")
	if _, err := pc.WriteTo(dgram, target); err != nil {
		t.Fatal(err)
	}
	// A second datagram to a DIFFERENT target still rides the
	// same session (native form has no per-packet address).
	dgram2 := []byte("second-datagram")
	if _, err := pc.WriteTo(dgram2, shadowsocks.Addr{Host: "1.1.1.1", Port: 53}); err != nil {
		t.Fatal(err)
	}
	// An empty datagram is a bare zero-length frame; the
	// session must survive it (S0 item 1).
	if _, err := pc.WriteTo(nil, target); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 8190)
	for i := range big {
		big[i] = byte(i % 253)
	}
	if _, err := pc.WriteTo(big, target); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	for i, want := range [][]byte{dgram, dgram2, {}, big} {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) || from != target {
			t.Fatalf("reply %d = %d bytes from %v, want %d bytes from %v", i, n, from, len(want), target)
		}
	}
	req := <-reqCh
	if req.cmd != CmdUDP || req.target != target {
		t.Fatalf("request = cmd %#x target %v, want UDP to %v", req.cmd, req.target, target)
	}
}

func TestEngineConfigErrors(t *testing.T) {
	kind := func(err error) kernel.Kind {
		var ke *kernel.Error
		if errors.As(err, &ke) {
			return ke.Kind
		}
		return ""
	}
	if _, err := NewClient(Config{UUID: "not-a-uuid"}); kind(err) != kernel.KindInvalidConfig {
		t.Errorf("bad UUID error = %v, want KindInvalidConfig", err)
	}
	if _, err := NewClient(Config{UUID: testUUIDStr, Flow: "xtls-rprx-vision"}); kind(err) != kernel.KindUnsupported {
		t.Errorf("flow error = %v, want KindUnsupported", err)
	}
	// C-5: an unknown encryption string must be refused, never
	// silently treated as none.
	for _, enc := range []string{"mlkem768x25519plus.native.600s.0123456789abcdef", "auto", "garbage"} {
		if _, err := NewClient(Config{UUID: testUUIDStr, Encryption: enc}); kind(err) != kernel.KindUnsupported {
			t.Errorf("encryption %q error = %v, want KindUnsupported", enc, err)
		}
	}
	for _, enc := range []string{"", "none"} {
		if _, err := NewClient(Config{UUID: testUUIDStr, Encryption: enc}); err != nil {
			t.Errorf("encryption %q refused: %v", enc, err)
		}
	}
	c, err := NewClient(Config{UUID: testUUIDStr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialUDP(context.Background(), "127.0.0.1:1"); kind(err) != kernel.KindUnsupported {
		t.Errorf("DialUDP with udp disabled error = %v, want KindUnsupported", err)
	}
	if _, err := EncodeUDPFrame(make([]byte, 65536)); kind(err) != kernel.KindInvalidConfig {
		t.Errorf("oversize frame error = %v, want KindInvalidConfig", err)
	}
}
