package vless

// Fuzz targets (spec section 4.5): every self-developed parse
// entry point must survive arbitrary bytes without panics,
// hangs or unbounded allocation. The client only receives the
// response direction and local inputs, so the target surfaces
// are: (1) the response header parser (version byte + Addons
// length skip - spec 4.5 surface 1), (2) the response stream
// face built on it (header verification once, sticky failure,
// then raw payload), (3) the UDP data-part processor (native
// Cmd 0x02 length-prefixed frame splitting in
// PacketConn.ReadFrom - spec 4.5 surface 2), and (4) the
// node-config validation entry the request header assembly
// goes through (UUID / flow / encryption parsing, including
// the C-5 rule that an unknown encryption string must never
// be silently treated as none - spec 4.5 surface 3).
//
// Two surfaces deliberately get NO target of their own:
//   - The request direction is encode-only in this engine -
//     there is no request-header decoder to fuzz. The encoder
//     itself (BuildRequestHeader / EncodeUDPFrame) is covered
//     by target 4's consistency invariants instead.
//   - Spec 4.5 surface 4 (Addons field-level serialization)
//     exists only if the engine parses Addons fields; v1
//     length-skips them (S0 item 14 / spec section 2.2), so
//     that surface is merged into target 1, whose success
//     invariant pins the exact skip length.
//
// Seed corpora come from independently assembled legal
// response streams plus the frozen vectors' response streams
// (categories response / response-negative). CI runs each
// target for a bounded time before merge; release candidates
// accumulate the long quota (>= 8h per target) recorded in
// the G5 run directory.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// --- shared fixtures -------------------------------------------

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

// buildResponseStream assembles a legal VLESS response
// stream (version 0 || Addons length || Addons || payload)
// with plain test-side byte assembly, never with engine code.
func buildResponseStream(addons, payload []byte) []byte {
	out := []byte{VersionByte, byte(len(addons))}
	out = append(out, addons...)
	return append(out, payload...)
}

// buildUDPStream assembles a legal native-UDP response
// stream: response header (no Addons) followed by whole
// length-prefixed frames, test-side assembly only.
func buildUDPStream(payloads ...[]byte) []byte {
	out := []byte{VersionByte, 0x00}
	for _, p := range payloads {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
		out = append(out, lb[:]...)
		out = append(out, p...)
	}
	return out
}

func fuzzStreamSeeds() [][]byte {
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i)
	}
	addons255 := make([]byte, 255)
	for i := range addons255 {
		addons255[i] = byte(i)
	}
	out := [][]byte{
		buildResponseStream(nil, []byte("hello")),
		buildResponseStream([]byte{0x0a, 0x01, 0x62}, []byte("world")),
		buildResponseStream(nil, nil),
		buildResponseStream(addons255, []byte("payload-after-max-addons")),
		buildResponseStream(nil, big),
		// Near-miss variants: bad version, an HTTP response's
		// first bytes (the fallbacks false-positive shape),
		// truncations at every header stage.
		{0x01, 0x00, 0x78},
		[]byte("HTTP/1.1 200 OK\r\n\r\n"),
		{0x00},
		{0x00, 0xc8, 0x01, 0x02, 0x03},
		{},
		{0x00, 0x00},
	}
	return out
}

func fuzzUDPSeeds() [][]byte {
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i)
	}
	full := buildUDPStream([]byte("hello"), []byte{}, big, []byte("x"))
	return [][]byte{
		full,
		buildUDPStream([]byte("a")),
		buildUDPStream(),
		full[:len(full)/2],
		// Length prefix promising more than the stream holds.
		{0x00, 0x00, 0xff, 0xff, 0x01, 0x02},
		// Bad response version ahead of otherwise legal frames.
		append([]byte{0x01, 0x00}, full[2:]...),
		{},
		{0x00, 0x00},
	}
}

// fuzzVectorStreams returns the frozen vectors' response
// streams (categories response / negative-response).
func fuzzVectorStreams(f *testing.F) [][]byte {
	f.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		f.Fatal(err)
	}
	var set struct {
		Vectors []struct {
			Category string         `json:"category"`
			Inputs   map[string]any `json:"inputs"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		f.Fatal(err)
	}
	var out [][]byte
	for _, v := range set.Vectors {
		if v.Category != "response" && v.Category != "response-negative" {
			continue
		}
		if s, ok := v.Inputs["stream"].(string); ok && s != "" {
			raw, err := hex.DecodeString(s)
			if err != nil {
				f.Fatal(err)
			}
			out = append(out, raw)
		}
	}
	return out
}

// --- target 1: response header parser --------------------------

// FuzzParseResponseHeader feeds arbitrary bytes to
// ParseResponseHeader alone (spec 4.5 surface 1, with the
// Addons skip of surface 4 merged in). A successful parse
// must consume exactly 2 + Addons-length bytes: the version
// byte, the length byte, and precisely the Addons it skips -
// never a payload byte more or less. Parsing is a pure
// function of the input: a second parse of the same bytes
// must agree on outcome and consumption.
func FuzzParseResponseHeader(f *testing.F) {
	for _, s := range fuzzStreamSeeds() {
		f.Add(s)
	}
	for _, s := range fuzzVectorStreams(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fc := newFuzzConn(b)
		err := ParseResponseHeader(fc)
		if err == nil {
			if len(b) < 2 || b[0] != VersionByte {
				t.Fatalf("parse accepted input with version byte missing/not zero: % x", b)
			}
			if want := 2 + int(b[1]); fc.consumed != want {
				t.Fatalf("header parse consumed %d bytes, want exactly %d (2 + addons %d)", fc.consumed, want, b[1])
			}
		}
		fc2 := newFuzzConn(b)
		err2 := ParseResponseHeader(fc2)
		if (err == nil) != (err2 == nil) || fc2.consumed != fc.consumed {
			t.Fatalf("parse not deterministic: first (%v, %d consumed), second (%v, %d)", err, fc.consumed, err2, fc2.consumed)
		}
	})
}

// --- target 2: response stream face ----------------------------

// FuzzReadResponseStream feeds arbitrary bytes to the stream
// face (streamConn.Read): the response header is verified
// once, payload follows raw. Reading a finite input must
// terminate, never yield more payload bytes than the input
// holds, never return (0, nil), and once a read fails the
// failure is sticky - the next read fails with the same
// error instead of converting the failure into data.
func FuzzReadResponseStream(f *testing.F) {
	for _, s := range fuzzStreamSeeds() {
		f.Add(s)
	}
	for _, s := range fuzzVectorStreams(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sc := newStreamConn(newFuzzConn(b))
		buf := make([]byte, 64)
		total := 0
		// Every successful read consumes at least one input
		// byte, so len(b)+2 reads always suffice to finish.
		for i := 0; i < len(b)+4; i++ {
			n, err := sc.Read(buf)
			if n < 0 || n > len(buf) {
				t.Fatalf("Read n=%d out of range", n)
			}
			total += n
			if total > len(b) {
				t.Fatalf("Read yielded %d payload bytes from %d input bytes", total, len(b))
			}
			if err != nil {
				n2, err2 := sc.Read(buf)
				if err2 == nil || n2 != 0 {
					t.Fatalf("read after failure returned (%d, %v), want sticky failure", n2, err2)
				}
				if err2.Error() != err.Error() {
					t.Fatalf("sticky failure changed: first %v, then %v", err, err2)
				}
				return
			}
			if n == 0 {
				t.Fatalf("Read returned (0, nil): no progress, would spin")
			}
		}
		t.Fatalf("Read did not terminate on %d input bytes", len(b))
	})
}

// --- target 3: UDP data-part processor -------------------------

// FuzzReadUDPPackets feeds arbitrary bytes to the UDP
// session's receive path (PacketConn.ReadFrom over the
// response stream): replies must be cut by the native frame
// format, the responder address is always the session
// target, and a finite input must terminate the read loop.
// A zero-length frame is a legal empty datagram (measured,
// S0 item 1), so (0, nil) is allowed here - the termination
// bound is what guards against spinning: every successful
// ReadFrom consumes at least the 2 frame-length bytes.
func FuzzReadUDPPackets(f *testing.F) {
	for _, s := range fuzzUDPSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		client, err := NewClient(Config{UUID: testUUIDStr, UDPEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		target := shadowsocks.Addr{Host: "example.com", Port: 53}
		sc := newStreamConn(newFuzzConn(b))
		p := &PacketConn{client: client, conn: sc, target: target, started: true}
		buf := make([]byte, 512)
		maxReads := len(b)/2 + 4
		for i := 0; i < maxReads; i++ {
			n, addr, err := p.ReadFrom(buf)
			if n < 0 || n > len(buf) {
				t.Fatalf("ReadFrom n=%d out of range", n)
			}
			if err != nil {
				return
			}
			if addr != target {
				t.Fatalf("ReadFrom addr %v, want session target %v", addr, target)
			}
		}
		t.Fatalf("ReadFrom did not terminate on %d input bytes", len(b))
	})
}

// --- target 4: node-config validation entry --------------------

// FuzzValidateConfig covers the local-input validation
// surface the request header assembly goes through (spec 4.5
// surface 3): UUID/flow/encryption parsing and the pure
// assembly functions must reject out-of-scope inputs with the
// right error Kind - never panics, never silently truncated
// or downgraded fields - and accepted assemblies must be
// internally consistent (length formulas, port placement,
// address type). The C-5 invariant is one-vote-veto grade:
// an encryption string outside {"", "none"} must be refused
// with KindUnsupported, never accepted as plaintext.
func FuzzValidateConfig(f *testing.F) {
	f.Add(testUUIDStr, "", "", "example.com", 443, byte(CmdTCP), []byte("payload"))
	f.Add(testUUIDStr, "", "none", "example.com", 53, byte(CmdUDP), []byte{})
	f.Add(testUUIDStr, "xtls-rprx-vision", "", "example.com", 443, byte(CmdTCP), []byte("x"))
	f.Add(testUUIDStr, "", "mlkem768x25519plus.native.600s.0123456789abcdef", "example.com", 443, byte(CmdTCP), []byte("x"))
	f.Add(testUUIDStr, "", "auto", "example.com", 443, byte(CmdTCP), []byte("x"))
	f.Add("not-a-uuid", "", "", "example.com", 443, byte(CmdTCP), []byte("x"))
	f.Add("", "", "", "", 0, byte(0x03), []byte{})
	f.Add(testUUIDStr, "", "", "2001:db8::53", 53, byte(CmdUDP), []byte("x"))
	f.Add(testUUIDStr, "", "", "127.0.0.1", 65536, byte(CmdTCP), []byte("x"))
	f.Add(testUUIDStr, "", "", "example.com", -1, byte(CmdTCP), []byte("x"))
	f.Fuzz(func(t *testing.T, uuidStr, flow, encryption, host string, port int, cmd byte, payload []byte) {
		// UUID parsing: an accepted UUID must round-trip.
		parsed, perr := ParseUUID(uuidStr)
		if perr == nil {
			canon := hex.EncodeToString(parsed[:])
			again, err := ParseUUID(canon)
			if err != nil || again != parsed {
				t.Fatalf("UUID round trip mismatch for %q", uuidStr)
			}
		}
		// Client construction: classification must match the
		// field that is wrong, and a fully in-scope config
		// must be accepted carrying the exact UUID bytes.
		client, cerr := NewClient(Config{UUID: uuidStr, Flow: flow, Encryption: encryption})
		switch {
		case perr != nil:
			if cerr == nil || kernel.KindOf(cerr) != kernel.KindInvalidConfig {
				t.Fatalf("bad UUID %q: NewClient err = %v, want KindInvalidConfig", uuidStr, cerr)
			}
		case flow != "":
			if cerr == nil || kernel.KindOf(cerr) != kernel.KindUnsupported {
				t.Fatalf("flow %q: NewClient err = %v, want KindUnsupported", flow, cerr)
			}
		case encryption != "" && encryption != "none":
			if cerr == nil || kernel.KindOf(cerr) != kernel.KindUnsupported {
				t.Fatalf("encryption %q silently accepted (C-5): NewClient err = %v, want KindUnsupported", encryption, cerr)
			}
		default:
			if cerr != nil {
				t.Fatalf("in-scope config rejected: %v", cerr)
			}
			if client.UUID() != parsed {
				t.Fatalf("client UUID %x, want parsed %x", client.UUID(), parsed)
			}
		}
		// Request header assembly: acceptance must imply
		// every field bound, and the layout must check out
		// (version 0, UUID at 1:17, Addons length 0 at 17,
		// cmd at 18, port big-endian at 19:21, address type
		// at 21 - the port precedes the address, spec 2.2).
		target := shadowsocks.Addr{Host: host, Port: port}
		hdr, herr := BuildRequestHeader(parsed[:], cmd, target)
		if herr == nil {
			if cmd != CmdTCP && cmd != CmdUDP {
				t.Fatalf("unknown command 0x%02x accepted", cmd)
			}
			if port < 0 || port > 65535 {
				t.Fatalf("out-of-range port %d accepted", port)
			}
			addrLen := 0
			var wantType byte
			if ip := net.ParseIP(host); ip != nil {
				if ip.To4() != nil {
					addrLen, wantType = 5, 0x01
				} else {
					addrLen, wantType = 17, 0x03
				}
			} else {
				if len(host) == 0 || len(host) > 255 {
					t.Fatalf("out-of-range domain %q accepted", host)
				}
				addrLen, wantType = 2+len(host), 0x02
			}
			if len(hdr) != 21+addrLen {
				t.Fatalf("header length %d, want %d", len(hdr), 21+addrLen)
			}
			if hdr[0] != VersionByte || !bytes.Equal(hdr[1:17], parsed[:]) || hdr[17] != 0x00 || hdr[18] != cmd {
				t.Fatalf("header prefix malformed: % x", hdr[:19])
			}
			if got := int(binary.BigEndian.Uint16(hdr[19:21])); got != port {
				t.Fatalf("port field %d, want %d", got, port)
			}
			if hdr[21] != wantType {
				t.Fatalf("address type 0x%02x, want 0x%02x for host %q", hdr[21], wantType, host)
			}
		}
		// UDP frame assembly: acceptance must imply the
		// payload fits the 16-bit length, and the frame must
		// be exactly prefix + payload in one piece.
		frame, ferr := EncodeUDPFrame(payload)
		if ferr == nil {
			if len(payload) > MaxUDPPayload {
				t.Fatalf("oversize payload %d bytes accepted", len(payload))
			}
			if len(frame) != 2+len(payload) || int(binary.BigEndian.Uint16(frame[:2])) != len(payload) || !bytes.Equal(frame[2:], payload) {
				t.Fatalf("frame malformed for %d-byte payload", len(payload))
			}
		} else if len(payload) <= MaxUDPPayload {
			t.Fatalf("in-range payload %d bytes rejected: %v", len(payload), ferr)
		}
	})
}
