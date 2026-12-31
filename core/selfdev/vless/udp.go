package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// MaxUDPPayload is the largest datagram the native form can
// frame: the 2-byte length prefix counts the payload itself
// (spec section 2.2, S0 item 1). Larger datagrams are refused
// locally with KindInvalidConfig - they cannot be expressed
// on the wire at all.
//
// What this engine deliberately does NOT do is enforce any
// server's return ceiling: those are per-server measured
// properties (server A drops returns above 8190 B silently,
// server B truncates at 16382 B; spec section 2.2), the
// engine cannot know which server a node points at, and
// pretending the path is reliable above a ceiling would be
// exactly the kind of quiet approximation the spec forbids.
// Datagrams are sent whole, in one frame, in one write.
const MaxUDPPayload = 65535

// EncodeUDPFrame assembles one native Cmd=0x02 datagram
// frame: 2-byte big-endian length (counting the payload
// itself) || payload. It is a pure function of its input so
// the frozen vector set can check it offline; the vector
// generator must not import this function (spec section 5).
func EncodeUDPFrame(payload []byte) ([]byte, error) {
	if len(payload) > MaxUDPPayload {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.EncodeUDPFrame",
			fmt.Sprintf("udp payload %d bytes exceeds the 16-bit frame length", len(payload)), nil)
	}
	out := make([]byte, 0, 2+len(payload))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	out = append(out, lb[:]...)
	return append(out, payload...), nil
}

// PacketConn is a VLESS UDP packet session (Cmd 0x02, native
// form). Per the measured connection model (spec section 2.2,
// S0 item 1), the whole session is ONE VLESS connection: the
// request header carries the session's only target, and every
// datagram - whatever target later WriteTo calls name -
// travels as one length-prefixed frame on that connection.
// The native form carries no per-packet address in either
// direction, so the responder address ReadFrom reports is the
// session target, the only source identity the format has.
//
// The connection is established lazily on the first WriteTo,
// because the packet-session interface hands DialUDP no
// target and the request header requires one.
type PacketConn struct {
	client     *Client
	serverAddr string
	ctx        context.Context

	mu      sync.Mutex
	conn    *streamConn
	target  shadowsocks.Addr
	started bool
	closed  bool
}

// DialUDP prepares a UDP packet session to the VLESS server.
// It performs no network activity (see PacketConn). When the
// node model disables UDP it refuses with KindUnsupported
// (spec section 2.2).
func (c *Client) DialUDP(ctx context.Context, serverAddr string) (*PacketConn, error) {
	if !c.cfg.UDPEnabled {
		return nil, kernel.NewError(kernel.KindUnsupported, "vless.DialUDP",
			"node model disables UDP for this node (udp=false)", nil)
	}
	return &PacketConn{client: c, serverAddr: serverAddr, ctx: ctx}, nil
}

// ensure dials the session connection on first use, fixing
// the header target to the first datagram's target.
func (p *PacketConn) ensure(target shadowsocks.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	if p.started {
		return nil
	}
	conn, err := p.client.openStream(p.ctx, p.serverAddr, CmdUDP, target)
	if err != nil {
		return err
	}
	p.conn = conn
	p.target = target
	p.started = true
	return nil
}

// WriteTo sends one datagram as exactly one frame in exactly
// one write: server B's packet reader is segment-sensitive
// (S0 item 1 supplement: a length prefix and payload arriving
// as separate writes close the session with "short buffer"),
// so the frame is assembled whole and written whole. The
// first call fixes the session target (see PacketConn); later
// calls' targets do not enter the wire format.
func (p *PacketConn) WriteTo(payload []byte, target shadowsocks.Addr) (int, error) {
	frame, err := EncodeUDPFrame(payload)
	if err != nil {
		return 0, err
	}
	if err := p.ensure(target); err != nil {
		return 0, err
	}
	if _, err := p.conn.raw.Write(frame); err != nil {
		return 0, kernel.NewError(kernel.KindHandshakeFailed, "vless.PacketConn.WriteTo",
			"write vless udp frame", err)
	}
	return len(payload), nil
}

// ReadFrom reads the next reply datagram. The responder
// address is the session target (see PacketConn). If the
// frame is larger than b, the excess is discarded - ordinary
// datagram semantics, the same a real UDP socket applies.
func (p *PacketConn) ReadFrom(b []byte) (int, shadowsocks.Addr, error) {
	p.mu.Lock()
	started := p.started
	conn := p.conn
	target := p.target
	p.mu.Unlock()
	if !started {
		return 0, shadowsocks.Addr{}, errors.New("vless: UDP session not started (no datagram written yet)")
	}
	frame, err := conn.readFrame()
	if err != nil {
		return 0, target, err
	}
	return copy(b, frame), target, nil
}

// Close ends the session by closing the underlying
// connection (the native form has no termination frame).
func (p *PacketConn) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.conn != nil {
		return p.conn.Close()
	}
	return nil
}

// SetDeadline applies to the underlying connection once the
// session exists; before the first WriteTo there is nothing
// to apply it to and the call is a no-op.
func (p *PacketConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		return p.conn.SetDeadline(t)
	}
	return nil
}
