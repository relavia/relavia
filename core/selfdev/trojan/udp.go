package trojan

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// UDP packet framing (spec section 2.2): each datagram on a
// UDP ASSOCIATE channel is
//
//	ATYP || target address || target port u16be || length u16be || CRLF || payload
//
// where length counts only the payload bytes (not the CRLF;
// spec section 6 item 2: the spec text gives no definition, the
// table layout is the authority). The receiver must split
// packets by the length field, never by TLS record boundaries.
// A length-0 packet carries no payload; in a single-packet
// buffer, bytes trailing a length-0 packet are a protocol error
// (see decodePacket), while on the stream they are simply the
// next packet - the two views are kept distinct on purpose.

const maxUDPPayload = 65535

// EncodeUDPPacket assembles one UDP datagram for the channel.
// It is a pure function of its inputs so the frozen vector set
// can check it offline; the vector generator must not import
// this function (spec section 5: independent assembly).
func EncodeUDPPacket(target shadowsocks.Addr, payload []byte) ([]byte, error) {
	if len(payload) > maxUDPPayload {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "trojan.EncodeUDPPacket",
			fmt.Sprintf("udp payload %d bytes exceeds the 16-bit length field", len(payload)), nil)
	}
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(addr)+2+2+len(payload))
	out = append(out, addr...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	out = append(out, lb[:]...)
	out = append(out, 0x0D, 0x0A)
	out = append(out, payload...)
	return out, nil
}

// decodePacket parses one UDP datagram from the head of b,
// returning the target, the payload, and the number of bytes
// consumed. It is the single-packet (buffer) view: the caller
// owns the buffer, so a length field that runs past the end of
// the buffer, an unknown address type, a bad CRLF, or bytes
// trailing a length-0 packet are all protocol errors - the
// decoder never silently resyncs onto misaligned bytes.
func decodePacket(b []byte) (shadowsocks.Addr, []byte, int, error) {
	addr, n, err := parseAddr(b)
	if err != nil {
		return shadowsocks.Addr{}, nil, 0, err
	}
	rest := b[n:]
	if len(rest) < 4 {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("%w: truncated udp packet length/crlf", ErrProtocol)
	}
	length := int(binary.BigEndian.Uint16(rest[:2]))
	if rest[2] != 0x0D || rest[3] != 0x0A {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("%w: udp packet missing CRLF after length", ErrProtocol)
	}
	body := rest[4:]
	if len(body) < length {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("%w: udp length %d exceeds available %d bytes", ErrProtocol, length, len(body))
	}
	if length == 0 && len(body) > 0 {
		return shadowsocks.Addr{}, nil, 0, fmt.Errorf("%w: zero-length udp packet with trailing bytes", ErrProtocol)
	}
	return addr, body[:length], n + 4 + length, nil
}

// parseAddr decodes one SOCKS5 address from the head of b,
// returning the address and the number of bytes consumed.
func parseAddr(b []byte) (shadowsocks.Addr, int, error) {
	if len(b) < 1 {
		return shadowsocks.Addr{}, 0, fmt.Errorf("%w: truncated address header", ErrProtocol)
	}
	var host string
	var n int
	switch b[0] {
	case 0x01:
		if len(b) < 1+4+2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("%w: truncated ipv4 address", ErrProtocol)
		}
		host = net.IP(b[1:5]).String()
		n = 1 + 4
	case 0x04:
		if len(b) < 1+16+2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("%w: truncated ipv6 address", ErrProtocol)
		}
		host = net.IP(b[1:17]).String()
		n = 1 + 16
	case 0x03:
		if len(b) < 2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("%w: truncated domain address", ErrProtocol)
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return shadowsocks.Addr{}, 0, fmt.Errorf("%w: truncated domain address", ErrProtocol)
		}
		host = string(b[2 : 2+l])
		n = 2 + l
	default:
		return shadowsocks.Addr{}, 0, fmt.Errorf("%w: unknown address type 0x%02x", ErrProtocol, b[0])
	}
	port := int(binary.BigEndian.Uint16(b[n : n+2]))
	return shadowsocks.Addr{Host: host, Port: port}, n + 2, nil
}

// PacketConn is one UDP ASSOCIATE session: a TLS connection
// whose datagrams are framed per EncodeUDPPacket. It satisfies
// the same WriteTo/ReadFrom shape as the Shadowsocks packet
// session so the forwarding plane can serve both engines
// through one interface. It is safe for concurrent use by one
// reader and one writer.
type PacketConn struct {
	conn   net.Conn
	reader *bufio.Reader

	writeMu sync.Mutex
	closed  bool
	closeMu sync.Mutex
}

// DialUDP opens a UDP ASSOCIATE session to the Trojan server
// at serverAddr. The associate header is written during the
// dial; the returned session carries datagrams to any target
// on that channel.
func (c *Client) DialUDP(ctx context.Context, serverAddr string) (*PacketConn, error) {
	tconn, err := c.dialTLS(ctx, serverAddr)
	if err != nil {
		return nil, err
	}
	header, err := BuildRequestHeader(c.authHex, CmdUDPAssociate, shadowsocks.Addr{Host: "0.0.0.0", Port: 0})
	if err != nil {
		_ = tconn.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = tconn.SetWriteDeadline(dl)
	}
	if _, err := tconn.Write(header); err != nil {
		_ = tconn.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "trojan.DialUDP",
			"write trojan udp associate header", err)
	}
	_ = tconn.SetWriteDeadline(time.Time{})
	return &PacketConn{conn: tconn, reader: bufio.NewReader(tconn)}, nil
}

// WriteTo sends one datagram to target on the channel.
func (p *PacketConn) WriteTo(payload []byte, target shadowsocks.Addr) (int, error) {
	pkt, err := EncodeUDPPacket(target, payload)
	if err != nil {
		return 0, err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.conn.Write(pkt); err != nil {
		return 0, kernel.NewError(kernel.KindHandshakeFailed, "trojan.PacketConn.WriteTo",
			"write trojan udp packet", err)
	}
	return len(payload), nil
}

// ReadFrom reads one datagram from the channel, returning the
// payload length and the responder's address. A malformed
// packet is a protocol error and the session is left unusable
// afterwards (the stream cannot be resynchronised - the caller
// must open a new session).
func (p *PacketConn) ReadFrom(b []byte) (int, shadowsocks.Addr, error) {
	// Read the address header first: its length depends on the
	// address type, so peek the type byte, then the full header.
	peek, err := p.reader.Peek(1)
	if err != nil {
		return 0, shadowsocks.Addr{}, err
	}
	var hdrLen int
	switch peek[0] {
	case 0x01:
		hdrLen = 1 + 4 + 2
	case 0x04:
		hdrLen = 1 + 16 + 2
	case 0x03:
		lb, err := p.reader.Peek(2)
		if err != nil {
			return 0, shadowsocks.Addr{}, err
		}
		hdrLen = 2 + int(lb[1]) + 2
	default:
		return 0, shadowsocks.Addr{}, fmt.Errorf("%w: unknown address type 0x%02x", ErrProtocol, peek[0])
	}
	hdr := make([]byte, hdrLen)
	if _, err := readFull(p.reader, hdr); err != nil {
		return 0, shadowsocks.Addr{}, err
	}
	addr, _, err := parseAddr(hdr)
	if err != nil {
		return 0, shadowsocks.Addr{}, err
	}
	var lb [4]byte
	if _, err := readFull(p.reader, lb[:]); err != nil {
		return 0, shadowsocks.Addr{}, err
	}
	length := int(binary.BigEndian.Uint16(lb[:2]))
	if lb[2] != 0x0D || lb[3] != 0x0A {
		return 0, shadowsocks.Addr{}, fmt.Errorf("%w: udp packet missing CRLF after length", ErrProtocol)
	}
	if length > len(b) {
		return 0, shadowsocks.Addr{}, fmt.Errorf("%w: udp payload %d bytes exceeds read buffer %d", ErrProtocol, length, len(b))
	}
	if length == 0 {
		return 0, addr, nil
	}
	if _, err := readFull(p.reader, b[:length]); err != nil {
		return 0, shadowsocks.Addr{}, err
	}
	return length, addr, nil
}

func readFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// Close closes the underlying TLS connection.
func (p *PacketConn) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.conn.Close()
}

// LocalAddr reports the local address of the TLS connection.
func (p *PacketConn) LocalAddr() net.Addr { return p.conn.LocalAddr() }

// SetDeadline sets read and write deadlines on the session.
func (p *PacketConn) SetDeadline(t time.Time) error { return p.conn.SetDeadline(t) }

// SetReadDeadline sets the read deadline on the session.
func (p *PacketConn) SetReadDeadline(t time.Time) error { return p.conn.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the session.
func (p *PacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }
