// Command genvectors generates the frozen VLESS test vectors
// (testdata/vectors.json) for the self-developed VLESS engine.
//
// It is an INDEPENDENT implementation written from the public
// protocol page (Project X developer docs, VLESS protocol)
// and the project spec (docs/自研协议路线-04-vless.md
// sections 2.2 and 5), with the byte facts pinned by S0 black-
// box measurement (version byte 0; port before address; 2-byte
// big-endian UDP length counting the payload itself). It
// shares no assembly code with the self-developed engine in
// core/selfdev/vless (spec section 5 dual-source rule): the
// engine is checked against these vectors, never the other
// way round. Every expectation is additionally cross-checked
// by ../crosscheck.py (a second independent implementation in
// Python, standard library only) - see ../README.md.
//
// All UUIDs and payloads are TEST-ONLY values, generated from
// fixed seeds so regeneration is byte-identical.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

type vector struct {
	ID       string         `json:"id"`
	Priority string         `json:"priority"`
	Category string         `json:"category"`
	Inputs   map[string]any `json:"inputs"`
	Expect   map[string]any `json:"expect"`
	Sources  []string       `json:"sources"`
}

const srcSpec = "spec section 2.2 + S0 measured facts; this generator"
const srcPy = "python crosscheck.py (independent)"

func hx(b []byte) string { return hex.EncodeToString(b) }

func uuidBytes(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		panic("bad test uuid")
	}
	return b
}

// header assembles a request header straight from the
// protocol page layout: version(1) || uuid(16) || addons
// length(1) || command(1) || port(2 BE) || address type(1) ||
// address. Version is 0 per S0 item 2 measurement.
func header(uuid []byte, cmd int, host string, port int) []byte {
	out := []byte{0x00}
	out = append(out, uuid...)
	out = append(out, 0x00, byte(cmd))
	out = append(out, byte(port>>8), byte(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x03)
			out = append(out, ip.To16()...)
		}
	} else {
		out = append(out, 0x02, byte(len(host)))
		out = append(out, host...)
	}
	return out
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i%251)
	}
	return b
}

func main() {
	uuidA := "40732040-0000-4000-8000-000000000003"
	uuidB := "00112233-4455-6677-8899-aabbccddeeff"
	var vs []vector
	add := func(v vector) { vs = append(vs, v) }

	// --- UUID parsing --------------------------------------
	for _, tc := range []struct {
		id, in string
	}{
		{"U-01", uuidA},
		{"U-02", strings.ReplaceAll(uuidA, "-", "")},
		{"U-03", uuidB},
	} {
		add(vector{ID: tc.id, Priority: "P0", Category: "uuid",
			Inputs:  map[string]any{"uuid": tc.in},
			Expect:  map[string]any{"bytes": hx(uuidBytes(tc.in))},
			Sources: []string{srcSpec, srcPy}})
	}

	// --- Request headers -----------------------------------
	req := func(id, uuid string, cmd int, host string, port int) {
		add(vector{ID: id, Priority: "P0", Category: "request",
			Inputs:  map[string]any{"uuid": hx(uuidBytes(uuid)), "cmd": cmd, "host": host, "port": port},
			Expect:  map[string]any{"header": hx(header(uuidBytes(uuid), cmd, host, port))},
			Sources: []string{srcSpec, srcPy}})
	}
	req("H-01", uuidA, 0x01, "127.0.0.1", 8388)                     // TCP, IPv4
	req("H-02", uuidA, 0x01, "example.com", 443)                    // TCP, domain
	req("H-03", uuidA, 0x01, "2001:db8::1", 443)                    // TCP, IPv6
	req("H-04", uuidA, 0x02, "8.8.8.8", 53)                         // UDP, IPv4
	req("H-05", uuidB, 0x02, "dns.example.org", 53)                 // UDP, domain, UUID with marked bytes 6/7
	req("H-06", uuidA, 0x01, "a", 80)                               // domain length 1
	req("H-07", uuidA, 0x01, strings.Repeat("a", 63)+".com", 65535) // domain length 67, port max
	req("H-08", uuidA, 0x01, strings.Repeat("b", 255), 0)           // domain length 255, port 0
	req("H-09", uuidA, 0x01, "0.0.0.0", 0)                          // IPv4 zero, port 0
	req("H-10", uuidB, 0x02, "::1", 53)                             // UDP, IPv6 loopback

	// --- UDP frames ----------------------------------------
	frame := func(id string, payload []byte) {
		wire := []byte{byte(len(payload) >> 8), byte(len(payload))}
		wire = append(wire, payload...)
		add(vector{ID: id, Priority: "P0", Category: "udp-frame",
			Inputs:  map[string]any{"payload": hx(payload)},
			Expect:  map[string]any{"frame": hx(wire)},
			Sources: []string{srcSpec, srcPy}})
	}
	frame("F-01", nil)                 // empty datagram: bare zero length
	frame("F-02", []byte{0xAB})        // 1 byte
	frame("F-03", pattern(300, 0x40))  // mid-size
	frame("F-04", pattern(8190, 0x50)) // server A's measured return ceiling size

	// --- Response headers (positive) -----------------------
	resp := func(id string, addons, payload []byte) {
		stream := []byte{0x00, byte(len(addons))}
		stream = append(stream, addons...)
		stream = append(stream, payload...)
		add(vector{ID: id, Priority: "P0", Category: "response",
			Inputs:  map[string]any{"stream": hx(stream)},
			Expect:  map[string]any{"payload": hx(payload), "addons_len": len(addons)},
			Sources: []string{srcSpec, srcPy}})
	}
	resp("S-01", nil, []byte("hello"))                      // base form: N=0
	resp("S-02", []byte{0x0A, 0x01, 0x62}, []byte("world")) // non-empty Addons skipped by length
	resp("S-03", nil, nil)                                  // header only, no payload yet
	resp("S-04", pattern(255, 0x60), pattern(64, 0x70))     // maximal Addons length 255

	// --- Response headers (negative) -----------------------
	neg := func(id string, stream []byte, stage string) {
		add(vector{ID: id, Priority: "P0", Category: "response-negative",
			Inputs:  map[string]any{"stream": hx(stream)},
			Expect:  map[string]any{"stage": stage},
			Sources: []string{srcSpec, srcPy}})
	}
	neg("N-01", []byte{0x01, 0x00, 'x'}, "version")                // version 1 rejected (S0 item 2)
	neg("N-02", []byte{0x48, 0x54, 0x54, 0x50}, "version")         // 'H': a fallbacks HTTP answer's first byte
	neg("N-03", []byte{0x00}, "truncated")                         // EOF before the Addons length byte
	neg("N-04", []byte{0x00, 0xC8, 0x01, 0x02, 0x03}, "truncated") // Addons length 200, only 3 bytes follow
	neg("N-05", nil, "truncated")                                  // empty stream

	set := map[string]any{"version": 1, "vectors": vs}
	raw, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		panic(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile("../vectors.json", raw, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %d vectors\n", len(vs))
}
