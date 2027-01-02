package hysteria2

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// streamConn is one Hysteria2 TCP face: a QUIC bidirectional
// stream whose head carries the TCPResponse. Reads consume
// and check the response head exactly once, before any
// payload byte is yielded: an Error status is a sticky
// failure, never payload (the response-tamper discipline of
// spec section 5.4). The reader is buffered because the
// response head and the first payload bytes may arrive in
// one stream read.
type streamConn struct {
	raw        *quic.Stream
	r          *bufio.Reader
	localAddr  net.Addr
	remoteAddr net.Addr

	rmu        sync.Mutex
	headerDone bool
	headerErr  error
}

func newStreamConn(raw *quic.Stream, local, remote net.Addr) *streamConn {
	return &streamConn{raw: raw, r: bufio.NewReader(raw), localAddr: local, remoteAddr: remote}
}

func (c *streamConn) ensureHeader() error {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if !c.headerDone {
		c.headerDone = true
		resp, err := parseTCPResponse(c.r)
		if err != nil {
			c.headerErr = err
		} else if resp.Status != 0x00 {
			c.headerErr = kernel.NewError(kernel.KindNetwork, "hysteria2.stream",
				fmt.Sprintf("server returned TCPResponse error: %s", resp.Message), nil)
		}
	}
	return c.headerErr
}

func (c *streamConn) Read(b []byte) (int, error) {
	if err := c.ensureHeader(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

func (c *streamConn) Write(b []byte) (int, error) { return c.raw.Write(b) }

// Close ends both directions: a QUIC stream's Close only
// finishes the write side, so the read side is cancelled
// explicitly - the net.Conn contract the forwarding plane
// expects.
func (c *streamConn) Close() error {
	c.raw.CancelRead(0)
	return c.raw.Close()
}

// CloseWrite half-closes the write side (the plane and the
// rigs use it to signal end of request while still reading).
func (c *streamConn) CloseWrite() error { return c.raw.Close() }

func (c *streamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *streamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// DialTCP connects to target through the node's Hysteria2
// server at serverAddr: it ensures the shared authenticated
// QUIC session, opens one bidirectional stream per TCP
// connection (spec section 3.2) and writes the TCPRequest.
// The TCPResponse head is verified on first read (see
// streamConn), so a server-side refusal surfaces on Read,
// in the same shape as the other engines' response checks.
func (c *Client) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	sess, err := c.ensureSession(ctx, serverAddr)
	if err != nil {
		return nil, err
	}
	str, err := sess.base.OpenStreamSync(ctx)
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "hysteria2.DialTCP",
			"open QUIC stream", err)
	}
	req := BuildTCPRequest(target, randomTCPPadding())
	if _, err := str.Write(req); err != nil {
		_ = str.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "hysteria2.DialTCP",
			"write TCPRequest", err)
	}
	qc := sess.base.QUIC()
	return newStreamConn(str, qc.LocalAddr(), qc.RemoteAddr()), nil
}
