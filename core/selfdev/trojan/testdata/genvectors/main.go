// Command genvectors generates the Trojan self-development test
// vector set (docs/自研协议路线-02-trojan.md §2.2, §5) into
// ../vectors.json.
//
// Every password in this file is a TEST-ONLY value generated for
// this vector set; none of them protects any real traffic.
//
// This generator is INDEPENDENT of the self-developed Trojan
// engine: it assembles headers and UDP packets from the spec text
// with Go standard library only, and must never share assembly
// code with the engine (spec §5 dual-source rule; §0 red line).
// Expected values are cross-checked by the independent Python
// implementation in ../crosscheck.py.
//
// Regeneration must be byte-identical: if a regenerated file
// differs from the committed one, either the generator or an
// expectation changed - both are reviewable events, never silent
// ones (vector files are append-only; changed expectations get
// new IDs, see the checklist's maintenance rules).
//
// Run from this directory:
//
//	go run . [-out ../vectors.json]
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

type vector struct {
	ID       string         `json:"id"`
	Priority string         `json:"priority"`
	Category string         `json:"category"`
	Method   string         `json:"method,omitempty"`
	Inputs   map[string]any `json:"inputs"`
	Expected map[string]any `json:"expected"`
	Sources  []string       `json:"sources"`
	Notes    string         `json:"notes,omitempty"`
	// Withdrawn marks an expectation that was found wrong
	// after freezing (append-only discipline: the original
	// bytes stay in the file, the marker records why they must
	// not be asserted, and a new vector ID carries the
	// corrected expectation).
	Withdrawn string `json:"withdrawn,omitempty"`
}

type vectorFile struct {
	Version int      `json:"version"`
	Note    string   `json:"note"`
	Vectors []vector `json:"vectors"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

// --- Sources (each P0 vector carries at least two) -----------------

const (
	// Spec text: trojan-gfw protocol page, as pinned by the
	// route spec §2.1 / §2.2 (S0-verified 2026-12-11).
	srcSpec = "Trojan spec §2.2 (trojan-gfw protocol page)"
	// Independent Python re-implementation in ../crosscheck.py
	// (hashlib.sha224 + hand-rolled header/UDP assembly).
	srcPythonAuth   = "Python hashlib.sha224 crosscheck (crosscheck.py)"
	srcPythonHeader = "Python independent header assembly (crosscheck.py)"
	srcPythonUDP    = "Python independent UDP packet assembly (crosscheck.py)"
	srcPythonReject = "Python crosscheck.py (independent encoder rejects)"
	// Live interop is NOT run yet: the rig half belongs to the
	// main task. Recorded as pending, never claimed as passed.
	srcLivePending = "live interop vs trojan-go v0.10.6 / sing-box v1.14.4 (rig, pending)"
	// Negative / config vectors.
	srcSpecConfig = "Trojan spec §2.3 (KindInvalidConfig)"
	srcSpecNegUDP = "Trojan spec §4.4 (malformed UDP packet decode)"
)

// --- Spec assembly (independent implementation, stdlib only) ------

// sha224Hex returns the lowercase hex of SHA224(password UTF-8
// bytes): the Trojan authentication string, 56 hex chars.
func sha224Hex(password string) string {
	h := sha256.New224()
	h.Write([]byte(password))
	return hex.EncodeToString(h.Sum(nil))
}

// encodeAddr encodes a target address in SOCKS5 form:
// 0x01 + 4B IPv4, 0x03 + 1B length + domain, 0x04 + 16B IPv6.
func encodeAddr(host string) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append([]byte{0x01}, v4...), nil
		}
		return append([]byte{0x04}, ip.To16()...), nil
	}
	b := []byte(host)
	if len(b) == 0 || len(b) > 255 {
		return nil, fmt.Errorf("domain length %d out of range 1..255", len(b))
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("domain label %q length %d out of range 1..63", label, len(label))
		}
	}
	return append([]byte{0x03, byte(len(b))}, b...), nil
}

// buildHeader assembles a Trojan TCP request header:
// authHex + CRLF + CMD + ATYP + address + port BE + CRLF.
// Password must be non-empty; port must fit in 2 bytes.
func buildHeader(password string, cmd byte, host string, port int) ([]byte, error) {
	if password == "" {
		return nil, fmt.Errorf("empty password")
	}
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range 0..65535", port)
	}
	addr, err := encodeAddr(host)
	if err != nil {
		return nil, err
	}
	out := []byte(sha224Hex(password))
	out = append(out, 0x0d, 0x0a, cmd)
	out = append(out, addr...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	out = append(out, pb[:]...)
	out = append(out, 0x0d, 0x0a)
	return out, nil
}

// buildUDPPacket assembles one Trojan UDP packet:
// ATYP + address + port BE + length BE (payload only) + CRLF + payload.
func buildUDPPacket(host string, port int, payload []byte) ([]byte, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range 0..65535", port)
	}
	if len(payload) > 65535 {
		return nil, fmt.Errorf("payload length %d exceeds 2-byte length field", len(payload))
	}
	addr, err := encodeAddr(host)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, addr...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	out = append(out, pb[:]...)
	binary.BigEndian.PutUint16(pb[:], uint16(len(payload)))
	out = append(out, pb[:]...)
	out = append(out, 0x0d, 0x0a)
	out = append(out, payload...)
	return out, nil
}

// payloadPattern is the deterministic payload generator used by
// the UDP vectors: payload[i] = byte((i*7+3) & 0xff).
func payloadPattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte((i*7 + 3) & 0xff)
	}
	return p
}

func main() {
	out := flag.String("out", "../vectors.json", "output path")
	flag.Parse()

	vf := vectorFile{
		Version: 1,
		Note:    "TEST-ONLY vector set for the self-developed Trojan engine. All passwords in this file are dedicated test values, never used by any real node.",
	}
	vf.Vectors = append(vf.Vectors, authVectors()...)
	vf.Vectors = append(vf.Vectors, headerVectors()...)
	vf.Vectors = append(vf.Vectors, udpVectors()...)
	vf.Vectors = append(vf.Vectors, negativeVectors()...)

	data, err := json.MarshalIndent(vf, "", " ")
	if err != nil {
		panic(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %d vectors to %s\n", len(vf.Vectors), *out)
}

// --- A. Auth vectors: password -> SHA224 hex ------------------------

func authVectors() []vector {
	var vs []vector
	add := func(id, password, notes string) {
		auth := sha224Hex(password)
		if len(auth) != 56 {
			panic("auth hex length != 56 for " + id)
		}
		vs = append(vs, vector{ID: id, Priority: "P0", Category: "auth",
			Inputs: map[string]any{
				"password":    password,
				"passwordHex": hx([]byte(password)),
			},
			Expected: map[string]any{"sha224Hex": auth},
			Sources:  []string{srcSpec, srcPythonAuth},
			Notes:    notes})
	}

	add("A-01", "trojan-test-001", "") // TEST-ONLY
	add("A-02", strings.Repeat("0123456789", 8), "80 ASCII characters.")
	add("A-03", "密码测试-🔑-trojan", "Non-ASCII password; SHA224 input is the password's UTF-8 bytes.")
	add("A-04", "p@ss w0rd!# $%^&*", "Spaces and special characters.")
	add("A-05", "x", "Single-character password.")
	add("A-06", strings.Repeat("L", 200), "200-character password.")
	return vs
}

// --- H. TCP header vectors ------------------------------------------

const (
	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03
)

const pwA01 = "trojan-test-001" // TEST-ONLY (A-01)
const pwA03 = "密码测试-🔑-trojan"   // TEST-ONLY (A-03)

// pwA02 is the A-02 password: "0123456789" repeated 8 times (80 chars).
var pwA02 = strings.Repeat("0123456789", 8) // TEST-ONLY (A-02)

func headerVectors() []vector {
	var vs []vector
	add := func(id, prio, password, passwordRef, cmdName string, cmd byte, host string, port int, notes string) {
		hdr, err := buildHeader(password, cmd, host, port)
		if err != nil {
			panic(id + ": " + err.Error())
		}
		vs = append(vs, vector{ID: id, Priority: prio, Category: "header",
			Inputs: map[string]any{
				"password":    password,
				"passwordRef": passwordRef,
				"cmd":         cmdName,
				"cmdByte":     int(cmd),
				"host":        host,
				"port":        port,
			},
			Expected: map[string]any{
				"authHex":   sha224Hex(password),
				"headerHex": hx(hdr),
				"totalLen":  len(hdr),
			},
			Sources: []string{srcSpec, srcPythonHeader, srcLivePending},
			Notes:   notes})
	}

	add("H-01", "P0", pwA01, "A-01", "CONNECT", cmdConnect, "203.0.113.7", 443, "IPv4 target.")
	add("H-02", "P0", pwA01, "A-01", "CONNECT", cmdConnect, "example.com", 80, "Domain target.")
	add("H-03", "P0", pwA01, "A-01", "CONNECT", cmdConnect, "2001:db8::1", 8080, "IPv6 target.")
	add("H-04", "P0", pwA01, "A-01", "CONNECT", cmdConnect, "a", 80, "Single-character domain.")
	add("H-05", "P0", pwA01, "A-01", "CONNECT", cmdConnect, strings.Repeat("b", 63), 443, "63-character single-label domain (label length boundary).")
	add("H-06", "P0", pwA01, "A-01", "CONNECT", cmdConnect,
		strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 63)+"."+strings.Repeat("e", 63),
		443, "255-character domain: 4 x 63-char labels + 3 dots = 255 bytes total including dots; the 1-byte length field counts the full domain string including dots.")
	add("H-07", "P0", pwA01, "A-01", "UDP_ASSOCIATE", cmdUDPAssociate, "192.0.2.1", 53, "UDP ASSOCIATE header (same layout, CMD 0x03).")
	add("H-08", "P0", pwA02, "A-02", "CONNECT", cmdConnect, "198.51.100.23", 8443, "IPv4 target with the 80-char password (A-02).")
	add("H-09", "P0", pwA03, "A-03", "CONNECT", cmdConnect, "example.com", 80, "Domain target with the non-ASCII password (A-03); auth input is UTF-8 bytes.")
	add("H-10", "P1", pwA01, "A-01", "CONNECT", cmdConnect, "127.0.0.1", 0, "Port 0 encodes as 0x0000; the wire format is well-defined, server-side acceptance is a rig question.")
	add("H-11", "P0", pwA01, "A-01", "CONNECT", cmdConnect, "::1", 443, "IPv6 loopback target.")
	return vs
}

// --- U. UDP packet vectors ------------------------------------------

func udpVectors() []vector {
	var vs []vector
	add := func(id, host string, port int, payload []byte, notes string) {
		pkt, err := buildUDPPacket(host, port, payload)
		if err != nil {
			panic(id + ": " + err.Error())
		}
		vs = append(vs, vector{ID: id, Priority: "P0", Category: "udp",
			Inputs: map[string]any{
				"host":           host,
				"port":           port,
				"payload":        hx(payload),
				"payloadLen":     len(payload),
				"payloadPattern": "payload[i]=byte((i*7+3)&0xff)",
			},
			Expected: map[string]any{
				"packetHex":   hx(pkt),
				"lengthField": len(payload),
				"totalLen":    len(pkt),
			},
			Sources: []string{srcSpec, srcPythonUDP, srcLivePending},
			Notes:   notes})
	}

	add("U-01", "8.8.8.8", 53, []byte("hello"), "Small IPv4 payload.")
	add("U-02", "example.com", 53, []byte{}, "Empty payload: length field 0, no bytes after CRLF. Whether a zero-length packet is accepted is undetermined by the spec (route spec §6 item 2); acceptance is decided by trojan-go live test, the encoding itself is fixed here.")
	add("U-03", "2001:db8::53", 53, payloadPattern(512), "IPv6 target, 512-byte deterministic payload.")
	add("U-04", "192.0.2.200", 1234, payloadPattern(1024), "1024-byte deterministic payload.")
	add("U-05", "10.0.0.1", 9, []byte{0x00}, "Single zero byte payload.")
	return vs
}

// --- N. Negative vectors (expected failure is the expectation) ------

func negativeVectors() []vector {
	var vs []vector
	addCfg := func(id string, inputs map[string]any, reason, notes string) {
		vs = append(vs, vector{ID: id, Priority: "P0", Category: "negative",
			Inputs:   inputs,
			Expected: map[string]any{"kind": "KindInvalidConfig", "reason": reason},
			Sources:  []string{srcSpecConfig, srcPythonReject},
			Notes:    notes})
	}

	addCfg("N-01", map[string]any{"password": ""},
		"empty password",
		"Empty password is a parser-level counterexample (route spec §2.3); the engine must reject with KindInvalidConfig before any dial.")
	addCfg("N-02", map[string]any{"host": strings.Repeat("a", 256), "hostLen": 256, "port": 443},
		"domain length 256 exceeds the 1-byte length field maximum 255 and cannot be encoded",
		"Single 256-byte label: exceeds both the 255-byte domain cap and the 63-byte label cap.")
	addCfg("N-03", map[string]any{"host": "example.com", "port": 65536},
		"port 65536 does not fit in the 2-byte big-endian port field",
		"")
	addCfg("N-04", map[string]any{"host": "example.com", "port": -1},
		"negative port cannot be encoded",
		"")

	// N-05..N-08 are malformed UDP packets (decoder input):
	// the packet bytes are hand-assembled here so the length
	// field / ATYP can lie; the expected outcome is a decode
	// failure, never a panic and never silent resync.
	malformed := func(id, host string, port int, raw []byte, failStage, notes string) {
		vs = append(vs, vector{ID: id, Priority: "P0", Category: "negative",
			Inputs: map[string]any{
				"packetHex": hx(raw),
				"host":      host,
				"port":      port,
			},
			Expected: map[string]any{"kind": "protocol_error", "failStage": failStage},
			Sources:  []string{srcSpecNegUDP, srcLivePending},
			Notes:    notes})
	}
	// N-05: length field 10, only 3 payload bytes present.
	{
		addr, err := encodeAddr("8.8.8.8")
		if err != nil {
			panic(err)
		}
		raw := append([]byte{}, addr...)
		raw = append(raw, 0x00, 0x35)       // port 53
		raw = append(raw, 0x00, 0x0a)       // length field 10
		raw = append(raw, 0x0d, 0x0a)       // CRLF
		raw = append(raw, []byte("abc")...) // only 3 payload bytes
		malformed("N-05", "8.8.8.8", 53, raw,
			"UDP packet decode: length field 10 exceeds the 3 available payload bytes",
			"Truncated payload: the decoder must fail, not wait forever or resync on the short bytes.")
	}
	// N-06: length field 0, but 4 payload bytes follow.
	{
		addr, err := encodeAddr("8.8.8.8")
		if err != nil {
			panic(err)
		}
		raw := append([]byte{}, addr...)
		raw = append(raw, 0x00, 0x35)        // port 53
		raw = append(raw, 0x00, 0x00)        // length field 0
		raw = append(raw, 0x0d, 0x0a)        // CRLF
		raw = append(raw, []byte("abcd")...) // 4 trailing bytes
		malformed("N-06", "8.8.8.8", 53, raw,
			"UDP packet decode: length field 0 but 4 trailing payload bytes present",
			"Per route spec §4.4 the expected outcome is protocol_error. Adjudication note: whether a decoder must treat the trailing bytes as the next packet or as an error is decided by the trojan-go live test; this vector records the spec §4.4 expectation.")
	}
	// N-07: unknown ATYP 0x02.
	{
		raw := []byte{0x02, 0x01, 0x02, 0x03, 0x04, 0x00, 0x35, 0x00, 0x00, 0x0d, 0x0a}
		malformed("N-07", "", 53, raw,
			"UDP packet decode: unknown ATYP 0x02",
			"Only ATYP 0x01/0x03/0x04 are defined; any other value must fail the decode.")
	}
	// N-08: ATYP 0x01 (IPv4) but the address is truncated to 2 bytes.
	{
		raw := []byte{0x01, 0x08, 0x08}
		malformed("N-08", "", 0, raw,
			"UDP packet decode: ATYP 0x01 address truncated after 2 of 4 bytes",
			"Truncated address header: the decoder must fail, not read past the packet boundary.")
	}
	return vs
}
