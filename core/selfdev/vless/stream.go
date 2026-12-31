package vless

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// streamConn is one VLESS connection's stream face. Writes
// pass through untouched (after the request header, a TCP
// command's data is a raw stream - the protocol adds no
// framing). Reads first consume and strictly verify the
// response header (ParseResponseHeader) before yielding any
// payload byte: that verification is the spec section 3.2
// identity predicate's protocol half, so it runs exactly
// once, on the first read, and its failure is sticky.
//
// The reader is buffered because the response header arrives
// merged with the first payload write on measured servers
// (S0 item 4): parsing must not consume one payload byte too
// many, and must not assume the header arrives as its own
// segment.
type streamConn struct {
	raw net.Conn
	r   *bufio.Reader

	rmu        sync.Mutex
	headerDone bool
	headerErr  error
}

func newStreamConn(raw net.Conn) *streamConn {
	return &streamConn{raw: raw, r: bufio.NewReader(raw)}
}

// ensureHeader runs the one-time response-header verification.
func (c *streamConn) ensureHeader() error {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if !c.headerDone {
		c.headerDone = true
		c.headerErr = ParseResponseHeader(c.r)
	}
	return c.headerErr
}

// Read yields payload bytes, verifying the response header
// before the first one. A header failure is returned on every
// subsequent read as well (sticky), never converted into data.
func (c *streamConn) Read(b []byte) (int, error) {
	if err := c.ensureHeader(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

// Write passes payload through to the underlying connection.
func (c *streamConn) Write(b []byte) (int, error) { return c.raw.Write(b) }

// readFrame reads one native UDP data-part frame (2-byte
// big-endian length counting the payload itself, spec section
// 2.2) after the response header. It is the UDP session's read
// path (udp.go). A frame is returned whole or not at all; the
// caller owns datagram-buffer semantics.
func (c *streamConn) readFrame() ([]byte, error) {
	if err := c.ensureHeader(); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c.r, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(c.r, payload); err != nil {
			return nil, fmt.Errorf("%w: truncated udp frame payload (%d bytes): %v", ErrProtocol, n, err)
		}
	}
	return payload, nil
}

func (c *streamConn) Close() error                       { return c.raw.Close() }
func (c *streamConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// CloseWrite half-closes the write side when the underlying
// connection supports it (the forwarding plane and the rigs
// use it to signal end of request while still reading).
func (c *streamConn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
