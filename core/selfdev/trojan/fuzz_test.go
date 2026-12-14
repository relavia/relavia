package trojan

// Fuzz targets (spec section 4.5): every self-developed parse
// entry point must survive arbitrary bytes without panics,
// hangs or unbounded allocation. The client only receives the
// post-TLS response direction and local inputs, so the target
// surfaces are: the UDP packet decoder (buffer view), the UDP
// stream splitter (PacketConn.ReadFrom, length-driven), the
// SOCKS5 address parser shared by both, and the local-input
// validation path (config / request header / UDP encode).
// The standard library TLS and HTTP parsers are explicitly out
// of scope (spec 4.5). Seed corpora come from the frozen
// vectors (legal UDP packets + the malformed negative set).
// CI runs each target for a bounded time before merge; release
// candidates accumulate the long quota (>= 8h per target)
// recorded in the differential run log.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"openproxy/core/selfdev/shadowsocks"
)

// fuzzSeedPackets returns the frozen vector packets: legal UDP
// datagrams (category "udp") and malformed ones (negative
// vectors carrying a packetHex).
func fuzzSeedPackets(f *testing.F) [][]byte {
	f.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		f.Fatal(err)
	}
	var set struct {
		Vectors []struct {
			Category string `json:"category"`
			Inputs   struct {
				Packet string `json:"packetHex"`
			} `json:"inputs"`
			Expected struct {
				PacketHex string `json:"packetHex"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		f.Fatal(err)
	}
	var out [][]byte
	for _, v := range set.Vectors {
		for _, h := range []string{v.Expected.PacketHex, v.Inputs.Packet} {
			if h == "" {
				continue
			}
			raw, err := hex.DecodeString(h)
			if err != nil {
				f.Fatal(err)
			}
			out = append(out, raw)
		}
	}
	if len(out) == 0 {
		f.Fatal("no seed packets in vector set")
	}
	return out
}

// FuzzDecodeUDPPacket feeds arbitrary bytes to the single-packet
// (buffer) UDP decoder - the largest self-developed parse
// surface on the receive path.
func FuzzDecodeUDPPacket(f *testing.F) {
	for _, pkt := range fuzzSeedPackets(f) {
		f.Add(pkt)
	}
	f.Add([]byte{})
	f.Add([]byte{0x01})
	f.Add([]byte{0x03, 0x00, 0x00, 0x35, 0x00, 0x00, 0x0d, 0x0a})
	f.Fuzz(func(t *testing.T, b []byte) {
		addr, payload, consumed, err := decodePacket(b)
		if err != nil {
			return
		}
		if consumed <= 0 || consumed > len(b) {
			t.Fatalf("consumed %d out of range for %d input bytes", consumed, len(b))
		}
		if len(payload) > maxUDPPayload {
			t.Fatalf("payload %d exceeds length field", len(payload))
		}
		// Round trip: a decoded packet that re-encodes must
		// decode again to the same payload. (An empty domain
		// host decodes but is not encodable; that is the one
		// allowed asymmetry.)
		pkt, err := EncodeUDPPacket(addr, payload)
		if err != nil {
			return
		}
		_, payload2, consumed2, err := decodePacket(pkt)
		if err != nil {
			t.Fatalf("re-encoded packet failed to decode: %v", err)
		}
		if consumed2 != len(pkt) || !bytes.Equal(payload, payload2) {
			t.Fatalf("round trip mismatch: consumed %d/%d payload equal=%v",
				consumed2, len(pkt), bytes.Equal(payload, payload2))
		}
	})
}

// FuzzReadUDPStream feeds arbitrary byte streams to the UDP
// channel splitter (PacketConn.ReadFrom): packets must be cut
// by the length field, never resynchronised onto misaligned
// bytes, and a malformed packet must error rather than panic
// or loop. The read buffer is deliberately small so the
// length-exceeds-buffer branch is exercised too.
func FuzzReadUDPStream(f *testing.F) {
	seeds := fuzzSeedPackets(f)
	for _, pkt := range seeds {
		f.Add(pkt)
	}
	if len(seeds) >= 2 {
		// Two legal packets back to back, and a zero-length
		// packet followed by another packet (stream view:
		// the trailing bytes are the next packet).
		f.Add(append(append([]byte{}, seeds[0]...), seeds[1]...))
	}
	f.Add([]byte{})
	f.Add([]byte{0x03, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		const bufSize = 512
		// Buffer-view cross-check for the first packet: when
		// decodePacket accepts the head of the stream and the
		// payload fits the read buffer, the stream splitter
		// must agree on address and payload.
		wantAddr, wantPayload, _, wantErr := decodePacket(b)
		pc := &PacketConn{reader: bufio.NewReader(bytes.NewReader(b))}
		buf := make([]byte, bufSize)
		for i := 0; i < 128; i++ {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 0 || n > bufSize {
				t.Fatalf("ReadFrom n=%d out of range", n)
			}
			if i == 0 && wantErr == nil && len(wantPayload) <= bufSize {
				if addr != wantAddr || !bytes.Equal(buf[:n], wantPayload) {
					t.Fatalf("stream/buffer decode disagree: stream %v %q, buffer %v %q",
						addr, buf[:n], wantAddr, wantPayload)
				}
			}
		}
		t.Fatalf("ReadFrom did not terminate on %d input bytes", len(b))
	})
}

// FuzzParseAddr feeds arbitrary bytes to the SOCKS5 address
// parser shared by the UDP decoder and the stream splitter.
func FuzzParseAddr(f *testing.F) {
	f.Add([]byte{0x01, 127, 0, 0, 1, 0x00, 0x50})
	f.Add([]byte{0x03, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x01, 0xbb})
	f.Add([]byte{0x04, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53, 0x00, 0x35})
	f.Add([]byte{0x03, 0x00, 0x00, 0x35})
	f.Add([]byte{0x02, 1, 2, 3, 4, 0x00, 0x35})
	f.Add([]byte{0x04})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		addr, n, err := parseAddr(b)
		if err != nil {
			return
		}
		if n <= 0 || n > len(b) {
			t.Fatalf("consumed %d out of range for %d input bytes", n, len(b))
		}
		if addr.Port < 0 || addr.Port > 65535 {
			t.Fatalf("port %d out of range", addr.Port)
		}
		// A parsed address that re-encodes must parse back to
		// the same host and port. Two allowed asymmetries:
		// an empty domain decodes but is not encodable, and a
		// domain string that itself parses as an IP literal
		// (e.g. "000:0000::000") re-encodes in IP form and
		// comes back canonicalised ("::") - same address,
		// different spelling.
		enc, err := encodeAddr(addr)
		if err != nil {
			return
		}
		addr2, n2, err := parseAddr(enc)
		if err != nil {
			t.Fatalf("re-encoded address failed to parse: %v", err)
		}
		if n2 != len(enc) || addr2.Port != addr.Port {
			t.Fatalf("round trip mismatch: %v (%d) vs %v (%d)", addr, n, addr2, n2)
		}
		if ip := net.ParseIP(addr.Host); ip != nil {
			if ip2 := net.ParseIP(addr2.Host); ip2 == nil || !ip.Equal(ip2) {
				t.Fatalf("round trip IP mismatch: %v vs %v", addr, addr2)
			}
		} else if addr2.Host != addr.Host {
			t.Fatalf("round trip host mismatch: %v vs %v", addr, addr2)
		}
	})
}

// FuzzBuildRequestHeader covers the local-input validation
// surface (spec 4.5 target 4): node config (password), request
// header assembly (command / target) and UDP packet encoding
// (payload size) must reject out-of-range inputs with errors,
// never panics or silently truncated fields.
func FuzzBuildRequestHeader(f *testing.F) {
	f.Add("trojan-test-001", byte(CmdConnect), "example.com", 443, []byte("hello"))
	f.Add("trojan-test-001", byte(CmdUDPAssociate), "0.0.0.0", 0, []byte{})
	f.Add("", byte(CmdConnect), "example.com", 443, []byte{})
	f.Add("trojan-test-001", byte(0x02), "example.com", 443, []byte{})
	f.Add("trojan-test-001", byte(CmdConnect), "example.com", 65536, []byte{})
	f.Add("trojan-test-001", byte(CmdConnect), "example.com", -1, []byte{})
	f.Add("trojan-test-001", byte(CmdConnect), "2001:db8::53", 53, []byte{0x00})
	f.Fuzz(func(t *testing.T, password string, cmd byte, host string, port int, payload []byte) {
		client, err := NewClient(Config{Password: password})
		if password == "" {
			if err == nil {
				t.Fatalf("empty password accepted")
			}
		} else {
			if err != nil {
				t.Fatalf("NewClient rejected non-empty password: %v", err)
			}
			if len(client.Auth()) != 56 {
				t.Fatalf("auth hex length %d, want 56 (SHA224 hex)", len(client.Auth()))
			}
		}
		target := shadowsocks.Addr{Host: host, Port: port}
		header, err := BuildRequestHeader(AuthHex(password), cmd, target)
		if err == nil {
			if cmd != CmdConnect && cmd != CmdUDPAssociate {
				t.Fatalf("unknown command 0x%02x accepted", cmd)
			}
			if port < 0 || port > 65535 {
				t.Fatalf("out-of-range port %d accepted", port)
			}
			if !bytes.HasSuffix(header, []byte{0x0d, 0x0a}) {
				t.Fatalf("header missing trailing CRLF")
			}
			prefix := append([]byte(AuthHex(password)), 0x0d, 0x0a, cmd)
			if !bytes.HasPrefix(header, prefix) {
				t.Fatalf("header prefix mismatch")
			}
		}
		pkt, err := EncodeUDPPacket(target, payload)
		if len(payload) > maxUDPPayload && err == nil {
			t.Fatalf("oversize payload %d accepted", len(payload))
		}
		if err != nil {
			return
		}
		_, got, consumed, err := decodePacket(pkt)
		if err != nil {
			t.Fatalf("encoded packet failed to decode: %v", err)
		}
		if consumed != len(pkt) || !bytes.Equal(got, payload) {
			t.Fatalf("encode/decode round trip mismatch")
		}
	})
}
