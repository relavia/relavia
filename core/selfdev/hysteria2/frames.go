package hysteria2

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"

	"openproxy/core/selfdev/shadowsocks"
)

// Wire formats (spec section 3.2). All integers the protocol
// calls "varint" are QUIC variable-length integers (RFC
// 9000 section 16: 2-bit length prefix, 1/2/4/8-byte forms).
// These helpers are the engine's own; the vector generator
// implements the same encoding independently (spec
// section 6).

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], v)
		tmp[0] |= 0xC0
		return append(b, tmp[:]...)
	}
}

// readVarint reads one QUIC varint from a byte reader.
func readVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch first >> 6 {
	case 0:
		return uint64(first & 0x3F), nil
	case 1:
		b2, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		return uint64(first&0x3F)<<8 | uint64(b2), nil
	case 2:
		rest := make([]byte, 3)
		for i := range rest {
			b, err := r.ReadByte()
			if err != nil {
				return 0, err
			}
			rest[i] = b
		}
		return uint64(first&0x3F)<<24 | uint64(rest[0])<<16 | uint64(rest[1])<<8 | uint64(rest[2]), nil
	default:
		rest := make([]byte, 7)
		for i := range rest {
			b, err := r.ReadByte()
			if err != nil {
				return 0, err
			}
			rest[i] = b
		}
		v := uint64(first & 0x3F)
		for _, b := range rest {
			v = v<<8 | uint64(b)
		}
		return v, nil
	}
}

// parseVarint parses one QUIC varint from the head of b,
// returning the value and the number of bytes consumed.
func parseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	need := 1 << (b[0] >> 6)
	if len(b) < need {
		return 0, 0, io.ErrUnexpectedEOF
	}
	switch need {
	case 1:
		return uint64(b[0] & 0x3F), 1, nil
	case 2:
		return uint64(b[0]&0x3F)<<8 | uint64(b[1]), 2, nil
	case 4:
		return uint64(b[0]&0x3F)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), 4, nil
	default:
		v := uint64(b[0] & 0x3F)
		for _, c := range b[1:8] {
			v = v<<8 | uint64(c)
		}
		return v, 8, nil
	}
}

// tcpRequestID is the TCPRequest message ID (spec 3.2).
const tcpRequestID = 0x401

// BuildTCPRequest assembles a TCPRequest (spec section 3.2):
//
//	[varint] 0x401 || [varint] address length ||
//	[bytes] "host:port" || [varint] padding length ||
//	[bytes] padding
//
// The padding content comes from the caller so the vector
// set can pin it; production passes fresh random bytes. A
// pure function of its inputs (see SalamanderKeystream for
// why that matters).
func BuildTCPRequest(target shadowsocks.Addr, padding []byte) []byte {
	addr := hostPort(target)
	out := make([]byte, 0, 8+len(addr)+len(padding))
	out = appendVarint(out, tcpRequestID)
	out = appendVarint(out, uint64(len(addr)))
	out = append(out, addr...)
	out = appendVarint(out, uint64(len(padding)))
	return append(out, padding...)
}

// tcpResponse is one parsed TCPResponse head.
type tcpResponse struct {
	Status  byte
	Message string
}

// parseTCPResponse consumes one TCPResponse from r (spec
// section 3.2): status(1) || message length(varint) ||
// message || padding length(varint) || padding. After an OK
// status the stream is the target connection's raw bytes;
// after Error the server closes the stream. Length fields
// are sanity-bounded before allocation: a peer that claims
// a gigantic message is a protocol violation, not an
// allocation instruction (fuzz surface, spec section 5.5).
func parseTCPResponse(r io.Reader) (*tcpResponse, error) {
	br, ok := r.(io.ByteReader)
	if !ok {
		br = byteReaderWrapper{r}
	}
	var st [1]byte
	if _, err := io.ReadFull(r, st[:]); err != nil {
		return nil, fmt.Errorf("%w: read TCPResponse status: %v", ErrProtocol, err)
	}
	msgLen, err := readVarint(br)
	if err != nil {
		return nil, fmt.Errorf("%w: read TCPResponse message length: %v", ErrProtocol, err)
	}
	if msgLen > 1<<16 {
		return nil, fmt.Errorf("%w: TCPResponse message length %d out of bounds", ErrProtocol, msgLen)
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, fmt.Errorf("%w: read TCPResponse message: %v", ErrProtocol, err)
	}
	padLen, err := readVarint(br)
	if err != nil {
		return nil, fmt.Errorf("%w: read TCPResponse padding length: %v", ErrProtocol, err)
	}
	if padLen > 1<<20 {
		return nil, fmt.Errorf("%w: TCPResponse padding length %d out of bounds", ErrProtocol, padLen)
	}
	if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
		return nil, fmt.Errorf("%w: skip TCPResponse padding: %v", ErrProtocol, err)
	}
	return &tcpResponse{Status: st[0], Message: string(msg)}, nil
}

type byteReaderWrapper struct{ io.Reader }

func (w byteReaderWrapper) ReadByte() (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(w.Reader, b[:])
	return b[0], err
}

// --- UDPMessage --------------------------------------------------

// udpMessage is one parsed UDPMessage (spec section 3.2):
//
//	[uint32] Session ID || [uint16] Packet ID ||
//	[uint8] Fragment ID || [uint8] Fragment count ||
//	[varint] address length || [bytes] address || payload
//
// On the return path the address is the SOURCE address of
// the relayed datagram (same field, direction-dependent
// meaning - spec section 3.2); the parser returns it
// verbatim and the session layer interprets it per
// direction.
type udpMessage struct {
	SessionID uint32
	PacketID  uint16
	FragID    uint8
	FragCount uint8
	Addr      string
	Payload   []byte
}

// BuildUDPMessage assembles one UDPMessage. Pure; see
// BuildTCPRequest.
func BuildUDPMessage(sessionID uint32, packetID uint16, fragID, fragCount uint8, addr string, payload []byte) []byte {
	out := make([]byte, 0, 8+len(addr)+4+len(payload))
	var fixed [8]byte
	binary.BigEndian.PutUint32(fixed[0:4], sessionID)
	binary.BigEndian.PutUint16(fixed[4:6], packetID)
	fixed[6] = fragID
	fixed[7] = fragCount
	out = append(out, fixed[:]...)
	out = appendVarint(out, uint64(len(addr)))
	out = append(out, addr...)
	return append(out, payload...)
}

// ParseUDPMessage parses one datagram's UDPMessage. Every
// field is bounds-checked against the actual datagram: a
// contradictory fragment field or an exaggerated address
// length is a parse failure (the caller drops the packet),
// never a panic and never a misaligned delivery (spec
// section 5.4 malformed-return group; fuzz surface section
// 5.5 item 2).
func ParseUDPMessage(d []byte) (*udpMessage, error) {
	if len(d) < 8 {
		return nil, fmt.Errorf("%w: UDPMessage shorter than its 8-byte fixed head (%d bytes)", ErrProtocol, len(d))
	}
	m := &udpMessage{
		SessionID: binary.BigEndian.Uint32(d[0:4]),
		PacketID:  binary.BigEndian.Uint16(d[4:6]),
		FragID:    d[6],
		FragCount: d[7],
	}
	if m.FragCount == 0 {
		return nil, fmt.Errorf("%w: UDPMessage fragment count 0", ErrProtocol)
	}
	if m.FragID >= m.FragCount {
		return nil, fmt.Errorf("%w: UDPMessage fragment id %d >= count %d", ErrProtocol, m.FragID, m.FragCount)
	}
	alen, n, err := parseVarint(d[8:])
	if err != nil {
		return nil, fmt.Errorf("%w: UDPMessage address length: %v", ErrProtocol, err)
	}
	if alen > uint64(len(d)-8-n) {
		return nil, fmt.Errorf("%w: UDPMessage address length %d exceeds datagram (%d bytes left)", ErrProtocol, alen, len(d)-8-n)
	}
	m.Addr = string(d[8+n : 8+n+int(alen)])
	m.Payload = d[8+n+int(alen):]
	return m, nil
}

// udpReassembler reassembles fragmented UDPMessages. State
// is bounded: an incomplete packet holds at most fragLimit
// bytes and at most maxPending packets are tracked; beyond
// that the oldest incomplete state is evicted (datagrams
// are unreliable - eviction loses a packet, never memory).
type udpReassembler struct {
	pending map[[6]byte]*udpPartial
	order   [][6]byte
}

type udpPartial struct {
	frags [][]byte
	have  int
	bytes int
	addr  string
}

const (
	udpFragPayloadLimit = 1 << 20 // per-packet reassembly cap (1 MiB)
	udpMaxPending       = 256
)

func newUDPReassembler() *udpReassembler {
	return &udpReassembler{pending: map[[6]byte]*udpPartial{}}
}

// feed ingests one parsed message and returns the completed
// packet (payload, source address) when its last fragment
// arrives. Unfragmented messages complete immediately.
func (r *udpReassembler) feed(m *udpMessage) ([]byte, string, bool) {
	if m.FragCount == 1 {
		return m.Payload, m.Addr, true
	}
	var key [6]byte
	binary.BigEndian.PutUint32(key[0:4], m.SessionID)
	binary.BigEndian.PutUint16(key[4:6], m.PacketID)
	p := r.pending[key]
	if p == nil {
		if len(r.pending) >= udpMaxPending {
			oldest := r.order[0]
			r.order = r.order[1:]
			delete(r.pending, oldest)
		}
		p = &udpPartial{frags: make([][]byte, m.FragCount), addr: m.Addr}
		r.pending[key] = p
		r.order = append(r.order, key)
	}
	if m.FragCount != uint8(len(p.frags)) || int(m.FragID) >= len(p.frags) || p.frags[m.FragID] != nil {
		return nil, "", false // inconsistent or duplicate fragment: drop
	}
	if p.bytes+len(m.Payload) > udpFragPayloadLimit {
		delete(r.pending, key)
		return nil, "", false
	}
	cp := append([]byte(nil), m.Payload...)
	p.frags[m.FragID] = cp
	p.have++
	p.bytes += len(cp)
	if p.have < len(p.frags) {
		return nil, "", false
	}
	full := make([]byte, 0, p.bytes)
	for _, f := range p.frags {
		full = append(full, f...)
	}
	delete(r.pending, key)
	return full, p.addr, true
}

// parseAddrString converts a wire "host:port" string back to
// the engine's address type (return-path source addresses).
func parseAddrString(s string) (shadowsocks.Addr, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return shadowsocks.Addr{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return shadowsocks.Addr{}, fmt.Errorf("bad port in address %q", s)
	}
	return shadowsocks.Addr{Host: host, Port: port}, nil
}

// randomTCPPadding produces the TCPRequest padding: random
// length in [16, 144) bytes of random content. The protocol
// only requires the field to exist and be ignorable.
func randomTCPPadding() []byte {
	var lb [1]byte
	if _, err := rand.Read(lb[:]); err != nil {
		return nil
	}
	out := make([]byte, 16+int(lb[0])%128)
	_, _ = rand.Read(out)
	return out
}
