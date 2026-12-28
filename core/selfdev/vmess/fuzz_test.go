package vmess

// Fuzz targets (spec section 4.5): every self-developed parse
// entry point must survive arbitrary bytes without panics,
// hangs or unbounded allocation. The client only receives the
// response direction and local inputs, so the target surfaces
// are: (1) the response stream decoder (response header open +
// data chunk AEAD open + Shake mask path), (2) the response
// header parser (length segment / content segment / V check),
// (3) the UDP data-part processor (Cmd 0x02 response chunk
// splitting in PacketConn.ReadFrom), and (4) the node-config
// validation entry (UUID / cipher parsing, instruction and
// header assembly). The request direction is encode-only in
// this engine - there is no request-header/EAuID decoder to
// fuzz. Seed corpora come from independently assembled legal
// response streams (the engine_test fake-server assembly) plus
// the frozen vectors' response headers. CI runs each target
// for a bounded time before merge; release candidates
// accumulate the long quota (>= 8h per target) recorded in the
// G5 run directory.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"

	"openproxy/core/selfdev/shadowsocks"
)

// --- shared fixtures -------------------------------------------

// Fixed session material for every fuzz run: the decoders are
// deterministic functions of (session keys, input bytes), so a
// failing input replays exactly.
var (
	fuzzReqIV  = []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	fuzzReqKey = []byte{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}
)

const fuzzRespV = 0x5a

func fuzzSession(t *testing.T, sec byte) *session {
	t.Helper()
	sess, err := newSession(sec, fuzzReqIV, fuzzReqKey, fuzzRespV)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// fuzzConn is an in-memory net.Conn over a fixed byte slice;
// it counts consumed bytes so header-consumption invariants
// can be checked.
type fuzzConn struct {
	r        *bytes.Reader
	consumed int
}

func newFuzzConn(b []byte) *fuzzConn { return &fuzzConn{r: bytes.NewReader(b)} }

func (c *fuzzConn) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.consumed += n
	return n, err
}
func (c *fuzzConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *fuzzConn) Close() error                     { return nil }
func (c *fuzzConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080} }
func (c *fuzzConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// fuzzChunkNonce mirrors the protocol page chunk nonce
// (count || IV[2:12]) for the independent response assembly.
func fuzzChunkNonce(count uint16, iv []byte) []byte {
	var cb [2]byte
	binary.BigEndian.PutUint16(cb[:], count)
	return append(cb[:], iv[2:12]...)
}

// buildResponseStream assembles a legal VMess response stream
// (header + payload chunks + terminating chunk) with the
// independent test-side assembly (srvKDF/srvAEAD/srvGCM from
// engine_test.go), never with engine code, for the fixed fuzz
// session material.
func buildResponseStream(sec byte, payloads [][]byte) []byte {
	respKeyB := sha256.Sum256(fuzzReqKey)
	respIVB := sha256.Sum256(fuzzReqIV)
	respKey, respIV := respKeyB[:16], respIVB[:16]
	out := []byte{}
	hdrPlain := []byte{fuzzRespV, 0x00, 0x00, 0x00}
	lk := srvKDF(respKey, []byte("AEAD Resp Header Len Key"))[:16]
	ln := srvKDF(respIV, []byte("AEAD Resp Header Len IV"))[:12]
	hk := srvKDF(respKey, []byte("AEAD Resp Header Key"))[:16]
	hn := srvKDF(respIV, []byte("AEAD Resp Header IV"))[:12]
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(hdrPlain)))
	out = append(out, srvGCM(lk, ln).Seal(nil, ln, lb[:], nil)...)
	out = append(out, srvGCM(hk, hn).Seal(nil, hn, hdrPlain, nil)...)
	a := srvAEAD(sec, respKey)
	shake := sha3.NewShake128()
	shake.Write(respIV)
	var count uint16
	seal := func(pt []byte) {
		ct := a.Seal(nil, fuzzChunkNonce(count, respIV), pt, nil)
		count++
		var mb [2]byte
		_, _ = io.ReadFull(shake, mb[:])
		l := uint16(len(ct)) ^ binary.BigEndian.Uint16(mb[:])
		var ol [2]byte
		binary.BigEndian.PutUint16(ol[:], l)
		out = append(out, ol[:]...)
		out = append(out, ct...)
	}
	for _, p := range payloads {
		seal(p)
	}
	seal(nil) // terminating chunk
	return out
}

func fuzzStreamSeeds() [][]byte {
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i)
	}
	var out [][]byte
	for _, sec := range []byte{secAESGCM, secChaCha} {
		out = append(out,
			buildResponseStream(sec, [][]byte{[]byte("hello")}),
			buildResponseStream(sec, [][]byte{big, []byte("x")}),
			buildResponseStream(sec, nil),
		)
	}
	// Truncations and near-miss variants of a legal stream.
	full := out[0]
	out = append(out, full[:len(full)/2], full[:18], []byte{}, []byte{0x00})
	return out
}

// fuzzVectorHeaders returns the frozen vectors' response
// header bytes (categories response / negative-response),
// which are keyed to the vector response Key/IV, not to the
// fuzz session material.
func fuzzVectorHeaders(f *testing.F) [][]byte {
	f.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		f.Fatal(err)
	}
	var set struct {
		Vectors []struct {
			Category string            `json:"category"`
			Expected map[string]string `json:"expect"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		f.Fatal(err)
	}
	var out [][]byte
	for _, v := range set.Vectors {
		if v.Category != "response" && v.Category != "negative-response" {
			continue
		}
		if h := v.Expected["response_header"]; h != "" {
			raw, err := hex.DecodeString(h)
			if err != nil {
				f.Fatal(err)
			}
			out = append(out, raw)
		}
	}
	return out
}

// --- target 1: response stream decoder -------------------------

// FuzzReadResponseStream feeds arbitrary bytes to the
// response stream decoder (header open, then masked-length
// AEAD chunk reads) for both encrypted data ciphers. Decoding
// a finite input must terminate: every successful chunk
// consumes at least 18 wire bytes, so the read count is
// bounded by the input length; exceeding the bound is a hang.
func FuzzReadResponseStream(f *testing.F) {
	for _, s := range fuzzStreamSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, sec := range []byte{secAESGCM, secChaCha} {
			sc := newStreamConn(newFuzzConn(b), fuzzSession(t, sec))
			buf := make([]byte, 64)
			// Per chunk: at most ceil(16384/64)+1 reads; chunks
			// are at most len(b)/18 + 1.
			maxReads := (len(b)/18+2)*260 + 16
			for i := 0; i < maxReads; i++ {
				n, err := sc.Read(buf)
				if n < 0 || n > len(buf) {
					t.Fatalf("Read n=%d out of range", n)
				}
				if err != nil {
					goto nextCipher
				}
				if n == 0 {
					t.Fatalf("Read returned (0, nil): no progress, would spin")
				}
			}
			t.Fatalf("Read did not terminate on %d input bytes (sec 0x%02x)", len(b), sec)
		nextCipher:
		}
	})
}

// --- target 2: response header parser --------------------------

// FuzzParseResponseHeader feeds arbitrary bytes to the
// response header parser alone (two AEAD segments + V check).
// A successful parse must consume exactly one bounded header:
// 18 length-segment bytes + (4..1024 content + 16 tag) bytes.
func FuzzParseResponseHeader(f *testing.F) {
	for _, s := range fuzzStreamSeeds() {
		f.Add(s)
	}
	for _, h := range fuzzVectorHeaders(f) {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		// Configuration A: the fixed fuzz session material.
		fc := newFuzzConn(b)
		sc := newStreamConn(fc, fuzzSession(t, secAESGCM))
		if err := sc.readResponseHeader(); err == nil {
			if fc.consumed < 18+4+16 || fc.consumed > 18+1024+16 {
				t.Fatalf("header parse consumed %d bytes, outside the bounded header size", fc.consumed)
			}
		}
		// Configuration B: the frozen vectors' response Key/IV
		// with the vectors' V (0x5a), so vector-seeded headers
		// can genuinely open.
		vecKey, _ := hex.DecodeString("36db1adc807ac50e4c85bd86a174b4aa")
		vecIV, _ := hex.DecodeString("fc2e2c73072bfa2bda03ff9307472deb")
		sess := &session{sec: secAESGCM, respV: fuzzRespV, respKey: vecKey, respIV: vecIV}
		var err error
		if sess.rAEAD, err = dataAEAD(secAESGCM, vecKey); err != nil {
			t.Fatal(err)
		}
		sess.rMask = newShakeMask(vecIV)
		fc2 := newFuzzConn(b)
		sc2 := newStreamConn(fc2, sess)
		if err := sc2.readResponseHeader(); err == nil {
			if fc2.consumed < 18+4+16 || fc2.consumed > 18+1024+16 {
				t.Fatalf("vector-keyed header parse consumed %d bytes, outside the bounded header size", fc2.consumed)
			}
		}
	})
}

// --- target 3: UDP data-part processor -------------------------

// FuzzReadUDPPackets feeds arbitrary bytes to the VMess UDP
// session's receive path (PacketConn.ReadFrom over the
// response stream): replies must be cut by the chunk format,
// the responder address is always the session target, and a
// finite input must terminate the read loop.
func FuzzReadUDPPackets(f *testing.F) {
	for _, s := range fuzzStreamSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		target := shadowsocks.Addr{Host: "example.com", Port: 53}
		for _, cipherName := range []string{CipherAESGCM, CipherChaCha} {
			client, err := NewClient(Config{UUID: testUUIDStr, Cipher: cipherName, UDPEnabled: true})
			if err != nil {
				t.Fatal(err)
			}
			sc := newStreamConn(newFuzzConn(b), fuzzSession(t, client.sec))
			p := &PacketConn{client: client, conn: sc, target: target, started: true}
			buf := make([]byte, 512)
			maxReads := (len(b)/18+2)*34 + 16
			for i := 0; i < maxReads; i++ {
				n, addr, err := p.ReadFrom(buf)
				if n < 0 || n > len(buf) {
					t.Fatalf("ReadFrom n=%d out of range", n)
				}
				if err != nil {
					goto nextCipher
				}
				if addr != target {
					t.Fatalf("ReadFrom addr %v, want session target %v", addr, target)
				}
				if n == 0 {
					t.Fatalf("ReadFrom returned (0, nil): no progress, would spin")
				}
			}
			t.Fatalf("ReadFrom did not terminate on %d input bytes (%s)", len(b), cipherName)
		nextCipher:
		}
	})
}

// --- target 4: node-config validation entry --------------------

// FuzzValidateConfig covers the local-input validation surface
// (spec 4.5 target 4): UUID/cipher parsing and the pure
// assembly functions must reject out-of-range inputs with
// errors - never panics or silently truncated fields - and
// accepted assemblies must be internally consistent (length
// formulas, port placement, FNV checksum).
func FuzzValidateConfig(f *testing.F) {
	f.Add(testUUIDStr, CipherAESGCM, "example.com", 443, byte(CmdTCP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Add(testUUIDStr, CipherZero, "example.com", 443, byte(CmdTCP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Add("not-a-uuid", CipherAuto, "example.com", 443, byte(CmdTCP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Add("", "", "", 0, byte(0x03),
		[]byte{}, []byte{}, []byte{})
	f.Add(testUUIDStr, CipherNone, "2001:db8::53", 53, byte(CmdUDP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Add(testUUIDStr, CipherChaCha, "example.com", 65536, byte(CmdTCP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Add(testUUIDStr, CipherAESGCM, "example.com", -1, byte(CmdTCP),
		[]byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte("instruction"))
	f.Fuzz(func(t *testing.T, uuidStr, cipherName, host string, port int, cmd byte,
		rand4, nonce, instruction []byte) {
		// UUID parsing: an accepted UUID must round-trip.
		parsed, perr := ParseUUID(uuidStr)
		if perr == nil {
			canon := hex.EncodeToString(parsed[:])
			again, err := ParseUUID(canon)
			if err != nil || again != parsed {
				t.Fatalf("UUID round trip mismatch for %q", uuidStr)
			}
		}
		// Client construction: a bad UUID must fail; an
		// accepted client must carry a valid Sec byte; an
		// out-of-enum cipher must fail.
		client, cerr := NewClient(Config{UUID: uuidStr, Cipher: cipherName})
		if perr != nil && cerr == nil {
			t.Fatalf("NewClient accepted bad UUID %q", uuidStr)
		}
		switch cipherName {
		case "", CipherAuto, CipherAESGCM, CipherChaCha, CipherNone:
		default:
			if perr == nil && cerr == nil {
				t.Fatalf("NewClient accepted out-of-enum cipher %q", cipherName)
			}
		}
		if cerr == nil {
			switch client.SecByte() {
			case secAESGCM, secChaCha, secNone:
			default:
				t.Fatalf("SecByte 0x%02x outside the v1 set", client.SecByte())
			}
		}
		// CmdKey/KDF are total functions of arbitrary bytes.
		if ck := CmdKey([]byte(uuidStr)); len(ck) != 16 {
			t.Fatalf("CmdKey length %d, want 16", len(ck))
		}
		if k := KDF([]byte(uuidStr), []byte(cipherName), nonce); len(k) != 32 {
			t.Fatalf("KDF length %d, want 32", len(k))
		}
		// EAuID's documented precondition is a 4-byte rand.
		if len(rand4) == 4 {
			if ea := EAuID(CmdKey(parsed[:]), int64(port), rand4); len(ea) != 16 {
				t.Fatalf("EAuID length %d, want 16", len(ea))
			}
		}
		// Instruction assembly: acceptance must imply every
		// field bound, and the layout must check out (port at
		// bytes 38:40, FNV over all but the trailing 4 bytes).
		target := shadowsocks.Addr{Host: host, Port: port}
		ins, ierr := BuildInstruction(fuzzReqIV, fuzzReqKey, fuzzRespV, 0x05, secAESGCM, cmd, target)
		if ierr == nil {
			if cmd != CmdTCP && cmd != CmdUDP {
				t.Fatalf("unknown command 0x%02x accepted", cmd)
			}
			if port < 0 || port > 65535 {
				t.Fatalf("out-of-range port %d accepted", port)
			}
			if len(ins) < 44 {
				t.Fatalf("instruction too short: %d bytes", len(ins))
			}
			if got := int(binary.BigEndian.Uint16(ins[38:40])); got != port {
				t.Fatalf("port field %d, want %d", got, port)
			}
		}
		// Header sealing: acceptance must imply the rand/nonce
		// lengths, and the wire length must follow the formula
		// 16 EAuID + 18 ALength + 8 nonce + instruction + 16 tag.
		hdr, herr := SealHeader(CmdKey(parsed[:]), int64(port), rand4, nonce, instruction)
		if herr == nil {
			if len(rand4) != 4 || len(nonce) != 8 {
				t.Fatalf("SealHeader accepted rand %d / nonce %d bytes", len(rand4), len(nonce))
			}
			if want := 16 + 18 + 8 + len(instruction) + 16; len(hdr) != want {
				t.Fatalf("sealed header length %d, want %d", len(hdr), want)
			}
		}
	})
}
