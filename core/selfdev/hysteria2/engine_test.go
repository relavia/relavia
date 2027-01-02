package hysteria2

import (
	"context"
	"errors"
	"strings"
	"testing"

	"openproxy/core/kernel"
)

// TestNewClientValidation is the configuration-refusal
// matrix (spec section 3.4): out-of-scope shapes are
// refused at construction, each with its own reason - the
// composite adapter routes those nodes to sing-box, and a
// forced selfdev policy surfaces these errors verbatim.
func TestNewClientValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr string // substring; empty means construction must succeed
		kind    kernel.Kind
	}{
		{"bare", Config{Auth: "a"}, "", ""},
		{"empty auth", Config{}, "auth is empty", kernel.KindInvalidConfig},
		{"salamander", Config{Auth: "a", ObfsType: "salamander", ObfsPassword: "p"}, "", ""},
		{"salamander no password", Config{Auth: "a", ObfsType: "salamander"},
			"requires an obfs password", kernel.KindInvalidConfig},
		{"gecko out of scope", Config{Auth: "a", ObfsType: "gecko", ObfsPassword: "p"},
			"out of scope", kernel.KindUnsupported},
		{"unknown obfs out of scope", Config{Auth: "a", ObfsType: "reed", ObfsPassword: "p"},
			"out of scope", kernel.KindUnsupported},
		{"pin garbage", Config{Auth: "a", PinSHA256: "not-a-pin"},
			"matches neither", kernel.KindInvalidConfig},
		{"pin hex DER", Config{Auth: "a", PinSHA256: strings.Repeat("ab", 32)}, "", ""},
		{"pin hex DER colon", Config{Auth: "a", PinSHA256: strings.TrimSuffix(strings.Repeat("ab:", 32), ":")}, "", ""},
		// base64 of 32 zero bytes: the SPKI-dialect shape.
		{"pin base64 SPKI", Config{Auth: "a", PinSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "", ""},
		{"pin base64 wrong size", Config{Auth: "a", PinSHA256: "AAAA"},
			"matches neither", kernel.KindInvalidConfig},
	}
	for _, tc := range cases {
		_, err := NewClient(tc.cfg)
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: construction succeeded, want refusal %q", tc.name, tc.wantErr)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.wantErr)
		}
		var kerr *kernel.Error
		if ok := errors.As(err, &kerr); !ok || kerr.Kind != tc.kind {
			t.Errorf("%s: error kind = %v, want %v", tc.name, err, tc.kind)
		}
	}
}

// TestReassembler covers the fragment reassembly rules:
// out-of-order completion, duplicate drop, inconsistent
// count drop, and the immediate path for unfragmented
// messages.
func TestReassembler(t *testing.T) {
	r := newUDPReassembler()
	mk := func(fragID, count uint8, payload string) *udpMessage {
		return &udpMessage{SessionID: 7, PacketID: 3, FragID: fragID, FragCount: count,
			Addr: "127.0.0.1:53", Payload: []byte(payload)}
	}
	if _, _, done := r.feed(mk(1, 3, "BB")); done {
		t.Fatal("fragment 1/3 completed the packet")
	}
	if _, _, done := r.feed(mk(1, 3, "BB")); done {
		t.Fatal("duplicate fragment completed the packet")
	}
	if _, _, done := r.feed(mk(2, 3, "CC")); done {
		t.Fatal("fragment 2/3 completed the packet")
	}
	full, addr, done := r.feed(mk(0, 3, "AA"))
	if !done || string(full) != "AABBCC" || addr != "127.0.0.1:53" {
		t.Fatalf("reassembled = %q, %q, %v", full, addr, done)
	}
	// Inconsistent fragment count for a pending key: dropped,
	// no panic, no completion.
	r2 := newUDPReassembler()
	_, _, _ = r2.feed(mk(0, 2, "AA"))
	if _, _, done := r2.feed(&udpMessage{SessionID: 7, PacketID: 3, FragID: 1, FragCount: 5,
		Addr: "127.0.0.1:53", Payload: []byte("ZZZZZ")}); done {
		t.Fatal("inconsistent-count fragment completed a packet")
	}
	// Unfragmented passes straight through.
	r3 := newUDPReassembler()
	full, _, done = r3.feed(mk(0, 1, "solo"))
	if !done || string(full) != "solo" {
		t.Fatalf("unfragmented = %q, %v", full, done)
	}
}

// TestDialUDPDisabled: a node model with udp=false refuses
// before any network activity (spec section 3.4).
func TestDialUDPDisabled(t *testing.T) {
	c, err := NewClient(Config{Auth: "a", UDPEnabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialUDP(context.Background(), "127.0.0.1:1"); err == nil ||
		!strings.Contains(err.Error(), "disables UDP") {
		t.Fatalf("DialUDP on udp=false node = %v", err)
	}
}

// TestSplitPayload pins the fragmentation splitter's edges.
func TestSplitPayload(t *testing.T) {
	if got := splitPayload(nil, 1000); len(got) != 1 || len(got[0]) != 0 {
		t.Fatalf("empty payload split = %v", got)
	}
	got := splitPayload(make([]byte, 2500), 1000)
	if len(got) != 3 || len(got[2]) != 500 {
		t.Fatalf("2500/1000 split sizes = %d parts", len(got))
	}
}
