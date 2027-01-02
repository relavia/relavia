package hysteria2

import (
	"crypto/rand"
	"io"
	"net"

	"golang.org/x/crypto/blake2b"
)

// Salamander obfs (spec section 3.2, protocol page
// algorithm, verified word-for-word in S0 item 9): every UDP
// datagram on the wire is
//
//	[8B random salt][obfuscated payload]
//
// where the keystream is BLAKE2b-256(password bytes || salt)
// - password FIRST, salt second; the S0 hand-computed
// vectors pin the order - and obfuscation is
// payload[i] ^= keystream[i % 32]. The transform is
// stateless and per-packet; there is no handshake and no
// negotiation. A packet that does not decode to a valid QUIC
// packet is dropped by the receiver (the QUIC stack does
// that itself once deobfuscation yields garbage - a wrong
// obfs password is therefore indistinguishable from a
// nonexistent server, S0 item 9's measured 5s silence).

// SalamanderKeystream derives the 32-byte keystream for one
// packet. It is a pure function so the frozen vector set can
// check it offline; the vector generator must not import it
// (spec section 6: independent assembly).
func SalamanderKeystream(password string, salt []byte) []byte {
	h, _ := blake2b.New(32, nil)
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(salt)
	return h.Sum(nil)
}

// SalamanderTransform XORs payload with the keystream,
// repeating the 32-byte keystream. Pure; see above.
func SalamanderTransform(password string, salt, payload []byte) []byte {
	ks := SalamanderKeystream(password, salt)
	out := make([]byte, len(payload))
	for i, b := range payload {
		out[i] = b ^ ks[i%32]
	}
	return out
}

// salamanderConn wraps a PacketConn with the Salamander
// transform, for injection into the QUIC base layer
// (quicbase.Config.WrapPacketConn).
type salamanderConn struct {
	net.PacketConn
	password string
	// fixedSalt, when non-nil, is used as the salt of the
	// FIRST outgoing packet only. Test-only seam: it lets
	// the rig compare wire bytes against the frozen
	// vectors. Production leaves it nil (fresh random salt
	// per packet).
	fixedSalt []byte
	sentFirst bool
}

func newSalamanderConn(pc net.PacketConn, password string) *salamanderConn {
	return &salamanderConn{PacketConn: pc, password: password}
}

func (c *salamanderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	salt := make([]byte, 8)
	if c.fixedSalt != nil && !c.sentFirst {
		copy(salt, c.fixedSalt)
	} else if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	c.sentFirst = true
	wire := make([]byte, 0, 8+len(p))
	wire = append(wire, salt...)
	wire = append(wire, SalamanderTransform(c.password, salt, p)...)
	if _, err := c.PacketConn.WriteTo(wire, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *salamanderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	if n < 8 {
		// Too short to carry a salt: not a Salamander
		// packet. Report zero bytes so the QUIC stack
		// drops it (its own invalid-packet path), rather
		// than inventing a local error the stack would
		// treat as fatal.
		return 0, addr, io.ErrUnexpectedEOF
	}
	salt := append([]byte(nil), p[:8]...)
	copy(p, SalamanderTransform(c.password, salt, p[8:n]))
	return n - 8, addr, nil
}
