package vmess

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// PacketConn is a VMess UDP packet session (Cmd 0x02). Per
// the measured connection model (spec section 2.2, S0 item
// 6), the whole session is ONE VMess connection: the
// instruction header carries the FIRST datagram's target, and
// every datagram - whatever target later WriteTo calls name -
// travels as data chunks on that connection, one datagram per
// chunk (datagrams above the chunk cap are split, as the
// control group splits them). Replies are response chunks,
// one datagram per chunk; the responder address reported is
// the session target, the only address the VMess UDP format
// carries.
//
// The connection is established lazily on the first WriteTo,
// because the packet-session interface hands DialUDP no
// target and the VMess instruction header requires one.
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

// DialUDP prepares a UDP packet session to the VMess server.
// It performs no network activity (see PacketConn). When the
// node model disables UDP it refuses with KindUnsupported
// (spec section 2.2).
func (c *Client) DialUDP(ctx context.Context, serverAddr string) (*PacketConn, error) {
	if !c.cfg.UDPEnabled {
		return nil, kernel.NewError(kernel.KindUnsupported, "vmess.DialUDP",
			"node model disables UDP for this node (udp=false)", nil)
	}
	return &PacketConn{client: c, serverAddr: serverAddr, ctx: ctx}, nil
}

// ensure dials the session connection on first use, fixing
// the instruction target to the first datagram's target.
func (p *PacketConn) ensure(target shadowsocks.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	if p.started {
		return nil
	}
	raw, sess, err := p.client.openSession(p.ctx, p.serverAddr, CmdUDP, target)
	if err != nil {
		return err
	}
	p.conn = newStreamConn(raw, sess)
	p.target = target
	p.started = true
	return nil
}

// WriteTo sends one datagram. The first call fixes the
// session target (see PacketConn); later calls' targets do
// not enter the wire format, per the measured model.
func (p *PacketConn) WriteTo(payload []byte, target shadowsocks.Addr) (int, error) {
	if err := p.ensure(target); err != nil {
		return 0, err
	}
	if p.client.sec == secNone {
		// Basic-format raw stream: no datagram framing exists
		// on the wire for cipher none; bytes are written as-is.
		return p.conn.raw.Write(payload)
	}
	// One datagram per chunk for datagrams within the chunk
	// cap; larger datagrams are split at the cap (the peer
	// reassembles the stream of chunks into datagrams by its
	// own rules - spec section 2.2, S0 item 6).
	written := 0
	for {
		n := len(payload) - written
		if n > MaxChunkPlaintext {
			n = MaxChunkPlaintext
		}
		wire, err := p.conn.sess.encodeChunk(payload[written : written+n])
		if err != nil {
			return written, err
		}
		if _, err := p.conn.raw.Write(wire); err != nil {
			return written, err
		}
		written += n
		if written >= len(payload) {
			return written, nil
		}
	}
}

// ReadFrom reads the next reply datagram. The responder
// address is the session target (see PacketConn). For cipher
// none it returns whatever one raw read delivers.
func (p *PacketConn) ReadFrom(b []byte) (int, shadowsocks.Addr, error) {
	p.mu.Lock()
	started := p.started
	conn := p.conn
	target := p.target
	p.mu.Unlock()
	if !started {
		return 0, shadowsocks.Addr{}, errors.New("vmess: UDP session not started (no datagram written yet)")
	}
	if p.client.sec == secNone {
		n, err := conn.Read(b)
		return n, target, err
	}
	for {
		if len(conn.rbuf) == 0 {
			if conn.rEOF {
				return 0, target, io.EOF
			}
			if !conn.rHeader {
				if err := conn.readResponseHeader(); err != nil {
					return 0, target, err
				}
			}
			plain, err := conn.readChunk()
			if err == io.EOF {
				conn.rEOF = true
				return 0, target, io.EOF
			}
			if err != nil {
				return 0, target, err
			}
			conn.rbuf = plain
		}
		n := copy(b, conn.rbuf)
		conn.rbuf = conn.rbuf[n:]
		return n, target, nil
	}
}

// Close ends the session (best-effort terminating chunk,
// then the underlying connection).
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
