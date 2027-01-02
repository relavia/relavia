// Command genvectors generates the frozen Hysteria2 vector
// set (testdata/vectors.json) for the self-developed
// Hysteria2 engine (spec: docs/自研协议路线-05-quic家族-
// hysteria2-tuic.md section 6).
//
// It is an INDEPENDENT assembly written from the protocol
// page text (Hysteria 2 Protocol Specification) and the S0
// measured facts: it imports nothing from the engine package
// (no frame assembly, no Salamander transform, no varint
// helper is shared), so an encoding mistake made in one
// implementation cannot silently agree with itself. The
// second independent source is testdata/crosscheck.py
// (Python, stdlib only), which recomputes every deterministic
// expectation from the same inputs.
//
// All credential-looking values are TEST-ONLY values,
// generated for this vector set; they must never be used on
// a real server (spec section 0, red line 4).
//
// Usage: go run ./genvectors > ../vectors.json
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/crypto/blake2b"
)

// --- QUIC varint, written from RFC 9000 section 16 ---------

func varint(v uint64) []byte {
	switch {
	case v < 64:
		return []byte{byte(v)}
	case v < 16384:
		return []byte{0x40 | byte(v>>8), byte(v)}
	case v < 1073741824:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(v))
		b[0] |= 0x80
		return b
	default:
		b := make([]byte, 8)
		binary.BigEndian.PutUint64(b, v)
		b[0] |= 0xC0
		return b
	}
}

// --- Salamander, from the protocol page ---------------------

func salamander(password string, salt, payload []byte) []byte {
	h, _ := blake2b.New(32, nil)
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(salt)
	ks := h.Sum(nil)
	out := make([]byte, len(payload))
	for i := range payload {
		out[i] = payload[i] ^ ks[i%len(ks)]
	}
	return append(append([]byte{}, salt...), out...)
}

// --- TCPRequest / UDPMessage, from the protocol page --------

func tcpRequest(addr string, padding []byte) []byte {
	out := varint(0x401)
	out = append(out, varint(uint64(len(addr)))...)
	out = append(out, addr...)
	out = append(out, varint(uint64(len(padding)))...)
	return append(out, padding...)
}

func udpMessage(session uint32, packet uint16, fragID, fragCount byte, addr string, payload []byte) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[0:4], session)
	binary.BigEndian.PutUint16(out[4:6], packet)
	out[6] = fragID
	out[7] = fragCount
	out = append(out, varint(uint64(len(addr)))...)
	out = append(out, addr...)
	return append(out, payload...)
}

func tcpResponse(status byte, msg string, padding []byte) []byte {
	out := []byte{status}
	out = append(out, varint(uint64(len(msg)))...)
	out = append(out, msg...)
	out = append(out, varint(uint64(len(padding)))...)
	return append(out, padding...)
}

// --- vector file ----------------------------------------------

type vector struct {
	ID       string         `json:"id"`
	Priority string         `json:"priority"`
	Category string         `json:"category"`
	Inputs   map[string]any `json:"inputs"`
	Expect   map[string]any `json:"expect"`
	Sources  []string       `json:"sources"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func seq(n int, start byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func main() {
	src2 := []string{"protocol page text + S0 measured facts; this generator", "python crosscheck.py (independent)"}
	srcS0 := []string{"S0 report item 9 hand computation (Python hashlib, first source)", "this generator (second source)", "python crosscheck.py (third source)"}
	var vs []vector
	add := func(v vector) { vs = append(vs, v) }

	// Salamander: S-1/S-2 are the S0 hand-computed vectors,
	// frozen verbatim.
	salt1 := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	pay1 := seq(40, 0)
	add(vector{ID: "S-1", Priority: "P0", Category: "salamander",
		Inputs:  map[string]any{"password": "s0-salamander-test-password", "salt": hx(salt1), "payload": hx(pay1)},
		Expect:  map[string]any{"wire": "0123456789abcdef2991938afa3e52b67412f6b24f6bcf12e6b9cfa27bdd9f6e80b8f018cdab4db009b1b3aada1e7296"},
		Sources: srcS0})
	salt2 := make([]byte, 8)
	add(vector{ID: "S-2", Priority: "P0", Category: "salamander",
		Inputs:  map[string]any{"password": "s0-salamander-test-password", "salt": hx(salt2), "payload": "c0"},
		Expect:  map[string]any{"wire": "000000000000000065"},
		Sources: srcS0})
	salt3 := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}
	pay3 := seq(100, 0x40)
	add(vector{ID: "S-3", Priority: "P0", Category: "salamander",
		Inputs:  map[string]any{"password": "s1-vector-obfs-password", "salt": hx(salt3), "payload": hx(pay3)},
		Expect:  map[string]any{"wire": hx(salamander("s1-vector-obfs-password", salt3, pay3))},
		Sources: src2})

	// QUIC varint boundaries.
	for i, tc := range []uint64{0, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903} {
		add(vector{ID: fmt.Sprintf("V-%02d", i+1), Priority: "P0", Category: "varint",
			Inputs:  map[string]any{"value": tc},
			Expect:  map[string]any{"bytes": hx(varint(tc))},
			Sources: src2})
	}

	// TCPRequest.
	pad := []byte{0xAA, 0xBB, 0xCC}
	add(vector{ID: "T-01", Priority: "P0", Category: "tcprequest",
		Inputs:  map[string]any{"host": "127.0.0.1", "port": 8388, "padding": hx(pad)},
		Expect:  map[string]any{"bytes": hx(tcpRequest("127.0.0.1:8388", pad))},
		Sources: src2})
	add(vector{ID: "T-02", Priority: "P0", Category: "tcprequest",
		Inputs:  map[string]any{"host": "example.com", "port": 443, "padding": ""},
		Expect:  map[string]any{"bytes": hx(tcpRequest("example.com:443", nil))},
		Sources: src2})
	add(vector{ID: "T-03", Priority: "P0", Category: "tcprequest",
		Inputs:  map[string]any{"host": "::1", "port": 1080, "padding": hx(seq(20, 0x70))},
		Expect:  map[string]any{"bytes": hx(tcpRequest("[::1]:1080", seq(20, 0x70)))},
		Sources: src2})

	// TCPResponse (parse-side expectations).
	add(vector{ID: "R-01", Priority: "P0", Category: "tcpresponse",
		Inputs:  map[string]any{"wire": hx(tcpResponse(0x00, "", []byte{1, 2, 3, 4}))},
		Expect:  map[string]any{"status": 0, "message": ""},
		Sources: src2})
	add(vector{ID: "R-02", Priority: "P0", Category: "tcpresponse",
		Inputs:  map[string]any{"wire": hx(tcpResponse(0x01, "dial tcp: connection refused", nil))},
		Expect:  map[string]any{"status": 1, "message": "dial tcp: connection refused"},
		Sources: src2})
	add(vector{ID: "R-03", Priority: "P0", Category: "tcpresponse-negative",
		Inputs:  map[string]any{"wire": "01"}, // status byte only: truncated
		Expect:  map[string]any{"error": true},
		Sources: src2})
	add(vector{ID: "R-04", Priority: "P0", Category: "tcpresponse-negative",
		Inputs:  map[string]any{"wire": hx([]byte{0x00, 0x40 | 0x3F, 0xFF})}, // claims a 16383-byte message, delivers none
		Expect:  map[string]any{"error": true},
		Sources: src2})

	// UDPMessage.
	add(vector{ID: "U-01", Priority: "P0", Category: "udpmessage",
		Inputs:  map[string]any{"session": 4242, "packet": 7, "fragID": 0, "fragCount": 1, "addr": "127.0.0.1:5353", "payload": hx(seq(64, 0x20))},
		Expect:  map[string]any{"bytes": hx(udpMessage(4242, 7, 0, 1, "127.0.0.1:5353", seq(64, 0x20)))},
		Sources: src2})
	add(vector{ID: "U-02", Priority: "P0", Category: "udpmessage",
		Inputs:  map[string]any{"session": 305419896, "packet": 65535, "fragID": 2, "fragCount": 3, "addr": "dns.example:53", "payload": hx(seq(33, 0x50))},
		Expect:  map[string]any{"bytes": hx(udpMessage(305419896, 65535, 2, 3, "dns.example:53", seq(33, 0x50)))},
		Sources: src2})
	add(vector{ID: "U-03", Priority: "P0", Category: "udpmessage",
		Inputs:  map[string]any{"session": 1, "packet": 0, "fragID": 0, "fragCount": 1, "addr": "[2001:db8::1]:443", "payload": ""},
		Expect:  map[string]any{"bytes": hx(udpMessage(1, 0, 0, 1, "[2001:db8::1]:443", nil))},
		Sources: src2})
	// Negative UDPMessage parses.
	add(vector{ID: "U-04", Priority: "P0", Category: "udpmessage-negative",
		Inputs:  map[string]any{"wire": hx(udpMessage(9, 9, 3, 3, "127.0.0.1:53", []byte{1}))}, // fragID == fragCount
		Expect:  map[string]any{"error": true},
		Sources: src2})
	add(vector{ID: "U-05", Priority: "P0", Category: "udpmessage-negative",
		Inputs:  map[string]any{"wire": hx(udpMessage(9, 9, 0, 0, "127.0.0.1:53", []byte{1}))}, // fragCount 0
		Expect:  map[string]any{"error": true},
		Sources: src2})
	badAddr := append([]byte{}, udpMessage(9, 9, 0, 1, "127.0.0.1:53", []byte{1})...)
	// Rewrite the address-length varint (offset 8) to claim
	// 63 bytes while only a handful follow.
	badAddr[8] = 0x3F
	add(vector{ID: "U-06", Priority: "P0", Category: "udpmessage-negative",
		Inputs:  map[string]any{"wire": hx(badAddr)},
		Expect:  map[string]any{"error": true},
		Sources: src2})
	add(vector{ID: "U-07", Priority: "P0", Category: "udpmessage-negative",
		Inputs:  map[string]any{"wire": "00112233445566"}, // shorter than the 8-byte fixed head
		Expect:  map[string]any{"error": true},
		Sources: src2})

	// /auth header set (structural expectations; the padding
	// VALUE is random, only its length domain is pinned -
	// spec section 6, structure-determined class).
	add(vector{ID: "A-01", Priority: "P0", Category: "auth",
		Inputs: map[string]any{"auth": "s1-vector-auth-value"},
		Expect: map[string]any{
			"method": "POST", "path": "/auth", "host": "hysteria",
			"hysteria-auth": "s1-vector-auth-value", "hysteria-cc-rx": "0",
			"padding-min": 128, "padding-max": 512,
		},
		Sources: src2})

	out := map[string]any{"version": 1, "vectors": vs}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
