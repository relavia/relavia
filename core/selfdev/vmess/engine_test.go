package vmess

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// The fake server in this file is an independent, spec-first
// assembly used only by tests: it opens engine requests and
// answers them per the protocol page, sharing no code with the
// engine's own assembly (the KDF below is a second writing of
// the measured nesting, the header/data codecs are written
// from the spec text). If engine and fake server disagree, at
// least one of them is wrong - the frozen vectors and the
// diffrig arbitrate.

const testUUIDStr = "40732040-0000-4000-8000-000000000001"

func srvKDF(key []byte, path ...[]byte) []byte {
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

func srvCmdKey(uuid []byte) []byte {
	h := md5.New()
	h.Write(uuid)
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	return h.Sum(nil)
}

func srvAEAD(sec byte, key []byte) cipher.AEAD {
	switch sec {
	case 0x03:
		b, _ := aes.NewCipher(key[:16])
		g, _ := cipher.NewGCM(b)
		return g
	case 0x04:
		h1 := md5.Sum(key)
		h2 := md5.Sum(h1[:])
		c, _ := chacha20poly1305.New(append(h1[:], h2[:]...))
		return c
	}
	return nil
}

func srvGCM(key, nonce []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCMWithNonceSize(b, len(nonce))
	return g
}

type srvRequest struct {
	sec     byte
	opt     byte
	cmd     byte
	target  shadowsocks.Addr
	reqIV   []byte
	reqKey  []byte
	respV   byte
}

// fakeServer accepts one VMess connection, decodes the
// request, and echoes: response header (V echoed; badV flips
// it), then every request chunk's plaintext back as response
// chunks, then the terminating chunk. For cipher none it
// echoes the raw stream. It reports the decoded request on
// reqCh.
type fakeServer struct {
	ln   net.Listener
	badV bool
}

func startFakeServer(t *testing.T, badV bool) (*fakeServer, chan *srvRequest, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeServer{ln: ln, badV: badV}
	reqCh := make(chan *srvRequest, 1)
	go fs.serve(reqCh)
	return fs, reqCh, ln.Addr().String()
}

func (fs *fakeServer) close() { _ = fs.ln.Close() }

func (fs *fakeServer) serve(reqCh chan<- *srvRequest) {
	conn, err := fs.ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	uuid, _ := ParseUUID(testUUIDStr)
	ck := srvCmdKey(uuid[:])
	// EAuID
	ea := make([]byte, 16)
	if _, err := io.ReadFull(conn, ea); err != nil {
		return
	}
	block, _ := aes.NewCipher(srvKDF(ck, []byte("AES Auth ID Encryption"))[:16])
	plain := make([]byte, 16)
	block.Decrypt(plain, ea)
	if crc32.ChecksumIEEE(plain[:12]) != binary.BigEndian.Uint32(plain[12:16]) {
		return // authentication failure: silent drop
	}
	// ALength + Nonce + AHeader
	alength := make([]byte, 18)
	if _, err := io.ReadFull(conn, alength); err != nil {
		return
	}
	nonce := make([]byte, 8)
	if _, err := io.ReadFull(conn, nonce); err != nil {
		return
	}
	lk := srvKDF(ck, []byte("VMess Header AEAD Key_Length"), ea, nonce)[:16]
	ln := srvKDF(ck, []byte("VMess Header AEAD Nonce_Length"), ea, nonce)[:12]
	lb, err := srvGCM(lk, ln).Open(nil, ln, alength, ea)
	if err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lb))
	aheader := make([]byte, n+16)
	if _, err := io.ReadFull(conn, aheader); err != nil {
		return
	}
	hk := srvKDF(ck, []byte("VMess Header AEAD Key"), ea, nonce)[:16]
	hn := srvKDF(ck, []byte("VMess Header AEAD Nonce"), ea, nonce)[:12]
	ins, err := srvGCM(hk, hn).Open(nil, hn, aheader, ea)
	if err != nil || len(ins) < 38 {
		return
	}
	f := fnv.New32a()
	f.Write(ins[:len(ins)-4])
	if f.Sum32() != binary.BigEndian.Uint32(ins[len(ins)-4:]) {
		return
	}
	req := &srvRequest{
		reqIV:  ins[1:17],
		reqKey: ins[17:33],
		respV:  ins[33],
		opt:    ins[34],
		sec:    ins[35] & 0x0F,
		cmd:    ins[37],
	}
	port := int(binary.BigEndian.Uint16(ins[38:40]))
	switch ins[40] {
	case 0x01:
		req.target = shadowsocks.Addr{Host: net.IP(ins[41:45]).String(), Port: port}
	case 0x02:
		l := int(ins[41])
		req.target = shadowsocks.Addr{Host: string(ins[42 : 42+l]), Port: port}
	case 0x03:
		req.target = shadowsocks.Addr{Host: net.IP(ins[41:57]).String(), Port: port}
	}
	reqCh <- req

	respKeyB := sha256.Sum256(req.reqKey)
	respIVB := sha256.Sum256(req.reqIV)
	respKey, respIV := respKeyB[:16], respIVB[:16]
	// response header
	v := req.respV
	if fs.badV {
		v ^= 0xFF
	}
	hdrPlain := []byte{v, 0x00, 0x00, 0x00}
	rlk := srvKDF(respKey, []byte("AEAD Resp Header Len Key"))[:16]
	rln := srvKDF(respIV, []byte("AEAD Resp Header Len IV"))[:12]
	rhk := srvKDF(respKey, []byte("AEAD Resp Header Key"))[:16]
	rhn := srvKDF(respIV, []byte("AEAD Resp Header IV"))[:12]
	var hlb [2]byte
	binary.BigEndian.PutUint16(hlb[:], uint16(len(hdrPlain)))
	if _, err := conn.Write(srvGCM(rlk, rln).Seal(nil, rln, hlb[:], nil)); err != nil {
		return
	}
	if _, err := conn.Write(srvGCM(rhk, rhn).Seal(nil, rhn, hdrPlain, nil)); err != nil {
		return
	}
	if req.sec == 0x05 {
		_, _ = io.Copy(conn, conn) // raw echo until close
		return
	}
	// chunk echo
	wAEAD := srvAEAD(req.sec, respKey)
	rAEAD := srvAEAD(req.sec, req.reqKey)
	wShake := sha3.NewShake128()
	wShake.Write(respIV)
	rShake := sha3.NewShake128()
	rShake.Write(req.reqIV)
	nextMask := func(h sha3.ShakeHash) uint16 {
		var b [2]byte
		_, _ = io.ReadFull(h, b[:])
		return binary.BigEndian.Uint16(b[:])
	}
	chunkNonce := func(count uint16, iv []byte) []byte {
		var cb [2]byte
		binary.BigEndian.PutUint16(cb[:], count)
		return append(cb[:], iv[2:12]...)
	}
	var rc, wc uint16
	for {
		var lb2 [2]byte
		if _, err := io.ReadFull(conn, lb2[:]); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint16(lb2[:]) ^ nextMask(rShake))
		sealed := make([]byte, l)
		if _, err := io.ReadFull(conn, sealed); err != nil {
			return
		}
		pt, err := rAEAD.Open(nil, chunkNonce(rc, req.reqIV), sealed, nil)
		if err != nil {
			return
		}
		rc++
		ct := wAEAD.Seal(nil, chunkNonce(wc, respIV), pt, nil)
		wc++
		var ol [2]byte
		binary.BigEndian.PutUint16(ol[:], uint16(len(ct))^nextMask(wShake))
		if _, err := conn.Write(append(ol[:], ct...)); err != nil {
			return
		}
		if len(pt) == 0 {
			return
		}
	}
}

func testClient(t *testing.T, cipherName string) *Client {
	t.Helper()
	c, err := NewClient(Config{UUID: testUUIDStr, Cipher: cipherName, UDPEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEngineEchoRoundTrips(t *testing.T) {
	for _, cipherName := range []string{CipherAESGCM, CipherChaCha, CipherNone, CipherAuto} {
		for _, size := range []int{0, 1, 100, 65536} {
			fs, reqCh, addr := startFakeServer(t, false)
			client := testClient(t, cipherName)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			conn, err := client.DialTCP(ctx, addr, shadowsocks.Addr{Host: "example.com", Port: 443})
			if err != nil {
				cancel()
				fs.close()
				t.Fatalf("%s/%d: dial: %v", cipherName, size, err)
			}
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			if size > 0 {
				if _, err := conn.Write(payload); err != nil {
					t.Fatalf("%s/%d: write: %v", cipherName, size, err)
				}
			}
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
			got := make([]byte, size)
			if size > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := io.ReadFull(conn, got); err != nil {
					t.Fatalf("%s/%d: read: %v", cipherName, size, err)
				}
				if !bytes.Equal(got, payload) {
					t.Fatalf("%s/%d: payload mismatch", cipherName, size)
				}
			}
			req := <-reqCh
			if req.cmd != CmdTCP || req.target.Host != "example.com" || req.target.Port != 443 {
				t.Errorf("%s: instruction mismatch: %+v", cipherName, req.target)
			}
			if cipherName == CipherNone {
				if req.opt != 0x00 || req.sec != secNone {
					t.Errorf("none: opt=%#x sec=%#x, want 0x00/0x05", req.opt, req.sec)
				}
			} else if req.opt != 0x05 {
				t.Errorf("%s: opt=%#x, want 0x05", cipherName, req.opt)
			}
			_ = conn.Close()
			cancel()
			fs.close()
		}
	}
}

func TestEngineRejectsBadResponseV(t *testing.T) {
	fs, _, addr := startFakeServer(t, true)
	defer fs.close()
	client := testClient(t, CipherAESGCM)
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
		t.Fatal("engine accepted a response whose V does not match the request")
	}
}

func TestEngineUDPSession(t *testing.T) {
	fs, reqCh, addr := startFakeServer(t, false)
	defer fs.close()
	client := testClient(t, CipherAESGCM)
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
	// same session (measured model, S0 item 6).
	dgram2 := []byte("second-datagram")
	if _, err := pc.WriteTo(dgram2, shadowsocks.Addr{Host: "1.1.1.1", Port: 53}); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], dgram) || from != target {
		t.Fatalf("reply = %q from %v, want %q from %v", buf[:n], from, dgram, target)
	}
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], dgram2) {
		t.Fatalf("reply 2 = %q, want %q", buf[:n], dgram2)
	}
	req := <-reqCh
	if req.cmd != CmdUDP || req.target != target {
		t.Fatalf("instruction = cmd %#x target %v, want UDP to %v", req.cmd, req.target, target)
	}
}

func TestEngineConfigErrors(t *testing.T) {
	if _, err := NewClient(Config{UUID: "not-a-uuid"}); err == nil {
		t.Error("bad UUID accepted")
	} else if ke, ok := err.(*kernel.Error); !ok || ke.Kind != kernel.KindInvalidConfig {
		t.Errorf("bad UUID error = %v, want KindInvalidConfig", err)
	}
	if _, err := NewClient(Config{UUID: testUUIDStr, Cipher: CipherZero}); err == nil {
		t.Error("zero cipher accepted")
	} else if ke, ok := err.(*kernel.Error); !ok || ke.Kind != kernel.KindUnsupported {
		t.Errorf("zero cipher error = %v, want KindUnsupported", err)
	}
	c, err := NewClient(Config{UUID: testUUIDStr, Cipher: CipherAESGCM})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialUDP(context.Background(), "127.0.0.1:1"); err == nil {
		t.Error("DialUDP accepted with udp disabled")
	} else {
		var ke *kernel.Error
		if !errors.As(err, &ke) || ke.Kind != kernel.KindUnsupported {
			t.Errorf("DialUDP error = %v, want KindUnsupported", err)
		}
	}
}
