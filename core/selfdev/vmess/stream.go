package vmess

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"openproxy/core/kernel"
)

// streamConn is the plaintext stream face of one VMess TCP
// session (Cmd 0x01). Writes are encoded as data chunks
// (spec section 2.2 standard format); reads first verify the
// response header - its length and content segments must open
// under the response keys and the echoed response V must
// equal the request's (spec section 3.2) - then decode chunks.
//
// For cipher none the session is the basic-format raw stream:
// payload bytes pass through unframed in both directions after
// the (still AEAD-authenticated) headers.
type streamConn struct {
	raw  net.Conn
	sess *session

	wmu     sync.Mutex
	wEnded  bool // terminating chunk sent
	rHeader bool // response header consumed and verified
	rbuf    []byte
	rEOF    bool

	closeOnce sync.Once
}

func newStreamConn(raw net.Conn, sess *session) *streamConn {
	return &streamConn{raw: raw, sess: sess}
}

// --- writing ----------------------------------------------------

// encodeChunk seals one plaintext chunk into wire form:
// masked length || AEAD ciphertext (plaintext + tag). The
// caller caps the plaintext at MaxChunkPlaintext. An empty
// plaintext produces the terminating chunk.
func (s *session) encodeChunk(plain []byte) ([]byte, error) {
	nonce := chunkNonce(s.wCount, s.reqIV)
	sealed := s.wAEAD.Seal(nil, nonce, plain, nil)
	s.wCount++
	l := uint16(len(sealed)) ^ s.wMask.next()
	out := make([]byte, 0, 2+len(sealed))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], l)
	out = append(out, lb[:]...)
	return append(out, sealed...), nil
}

func (c *streamConn) Write(b []byte) (int, error) {
	if c.sess.sec == secNone {
		return c.raw.Write(b)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wEnded {
		return 0, net.ErrClosed
	}
	written := 0
	for len(b) > 0 {
		n := len(b)
		if n > MaxChunkPlaintext {
			n = MaxChunkPlaintext
		}
		wire, err := c.sess.encodeChunk(b[:n])
		if err != nil {
			return written, err
		}
		if _, err := c.raw.Write(wire); err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

// endChunks sends the terminating empty chunk exactly once
// (encrypted ciphers only).
func (c *streamConn) endChunks() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wEnded || c.sess.sec == secNone {
		c.wEnded = true
		return nil
	}
	c.wEnded = true
	wire, err := c.sess.encodeChunk(nil)
	if err != nil {
		return err
	}
	_, err = c.raw.Write(wire)
	return err
}

// CloseWrite signals end of the request stream: the
// terminating chunk for encrypted ciphers, then the
// underlying connection's write side where supported.
func (c *streamConn) CloseWrite() error {
	err := c.endChunks()
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		if cerr := cw.CloseWrite(); err == nil {
			err = cerr
		}
	}
	return err
}

// Close ends the session: best-effort terminating chunk, then
// the underlying connection.
func (c *streamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.endChunks()
		err = c.raw.Close()
	})
	return err
}

// --- reading ----------------------------------------------------

// readResponseHeader consumes and verifies the response
// header: the length segment must AEAD-open under the
// response keys and the content's response V must equal the
// request's (spec section 3.2). A dynamic-port command
// (Cmd 0x01) is parsed and ignored (spec section 1.3, S0
// item 7). Failures are authentication-class:
// KindHandshakeFailed (spec section 3.4).
func (c *streamConn) readResponseHeader() error {
	s := c.sess
	lk, ln, hk, hn := respKeys(s.respKey, s.respIV)
	lenAEAD, err := cipher.NewGCMWithNonceSize(aesCipher(lk), 12)
	if err != nil {
		return err
	}
	lenSeg := make([]byte, 18)
	if _, err := io.ReadFull(c.raw, lenSeg); err != nil {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			"read vmess response length segment", err)
	}
	lb, err := lenAEAD.Open(nil, ln, lenSeg, nil)
	if err != nil {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			"open vmess response length segment (authentication failed)", err)
	}
	n := int(binary.BigEndian.Uint16(lb))
	if n < 4 || n > 1024 {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			fmt.Sprintf("vmess response header length %d out of range", n), ErrProtocol)
	}
	hdrAEAD, err := cipher.NewGCMWithNonceSize(aesCipher(hk), 12)
	if err != nil {
		return err
	}
	sealed := make([]byte, n+16)
	if _, err := io.ReadFull(c.raw, sealed); err != nil {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			"read vmess response header content", err)
	}
	plain, err := hdrAEAD.Open(nil, hn, sealed, nil)
	if err != nil {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			"open vmess response header content (authentication failed)", err)
	}
	if plain[0] != s.respV {
		return kernel.NewError(kernel.KindHandshakeFailed, "vmess.readResponse",
			"vmess response V does not match the request", ErrProtocol)
	}
	// plain[1] = response Opt, plain[2] = Cmd, plain[3] = M.
	// Cmd 0x01 (dynamic port, M content bytes follow inside
	// plain) is parsed and ignored; unknown commands are
	// ignored the same way for forward compatibility - the
	// content is already authenticated and length-bounded.
	_ = plain[2]
	_ = plain[3]
	c.rHeader = true
	return nil
}

// readChunk reads and opens the next response chunk. It
// returns io.EOF on the terminating chunk.
func (c *streamConn) readChunk() ([]byte, error) {
	s := c.sess
	var lb [2]byte
	if _, err := io.ReadFull(c.raw, lb[:]); err != nil {
		return nil, err
	}
	l := int(binary.BigEndian.Uint16(lb[:]) ^ s.rMask.next())
	if l < 16 || l-16 > protocolMaxChunkPlaintext {
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "vmess.readChunk",
			fmt.Sprintf("vmess response chunk length %d out of range", l), ErrProtocol)
	}
	sealed := make([]byte, l)
	if _, err := io.ReadFull(c.raw, sealed); err != nil {
		return nil, err
	}
	plain, err := s.rAEAD.Open(nil, chunkNonce(s.rCount, s.respIV), sealed, nil)
	if err != nil {
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "vmess.readChunk",
			"open vmess response chunk (authentication failed)", err)
	}
	s.rCount++
	if len(plain) == 0 {
		return nil, io.EOF
	}
	return plain, nil
}

func (c *streamConn) Read(b []byte) (int, error) {
	if !c.rHeader {
		if err := c.readResponseHeader(); err != nil {
			return 0, err
		}
		if c.sess.sec == secNone {
			return c.raw.Read(b)
		}
	}
	if c.sess.sec == secNone {
		return c.raw.Read(b)
	}
	for len(c.rbuf) == 0 {
		if c.rEOF {
			return 0, io.EOF
		}
		plain, err := c.readChunk()
		if err == io.EOF {
			c.rEOF = true
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		c.rbuf = plain
	}
	n := copy(b, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// --- net.Conn boilerplate ---------------------------------------

func (c *streamConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
