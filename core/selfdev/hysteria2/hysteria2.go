// Package hysteria2 is the project's self-developed
// Hysteria2 client engine (spec: docs/自研协议路线-05-quic
// 家族-hysteria2-tuic.md sections 1.3 and 3.2), the first
// slice of the QUIC family batch. It implements the v1
// scope: HTTP/3 /auth authentication, TCP over QUIC streams,
// UDP over QUIC datagrams (UDPMessage with fragmentation),
// Salamander obfs, and certificate pinning - riding on the
// shared QUIC base layer (core/selfdev/quicbase, upstream
// quic-go v0.61.0), never a self-developed QUIC.
//
// Out of v1 scope, refused or routed away by the composite
// adapter and never approximated here (spec section 1.5):
// Brutal congestion control (the unified model carries no
// bandwidth fields - this engine sends Hysteria-CC-RX: 0,
// the protocol's own "unknown" value, and runs the stack's
// built-in CUBIC-family sender), port hopping (extraPorts),
// Gecko obfs, 0-RTT (structurally off in the base layer).
//
// Measured facts this code is built on (S0, all black-box or
// public-document; see docs/自研协议路线-05-quic家族-S0核对
// 报告.md):
//   - the control group's /auth header set carries
//     Hysteria-CC-RX: 0 in every server configuration, and
//     Hysteria-Padding always, at random lengths (item 6);
//   - server A answers wrong credentials with 404 (no
//     masquerade), and a 200 answer is an authentication
//     failure, never a success: 233 is the only success
//     verdict (items 6, and spec section 4.2);
//   - the single-datagram frame ceiling is a negotiated
//     per-connection property (item 8: frame 1227 B refused
//     on A, 1424 B on B), so the UDP sender fragments by a
//     conservative chunk and learns the real ceiling from
//     the stack's too-large signal instead of hard-coding
//     one; above the relay ceilings the servers diverge -
//     A drops oversize packets silently, B truncates at
//     exactly 4096 - which are server properties the engine
//     does not paper over;
//   - a fully silent connection is dropped by server A at
//     ~31s of no network activity (item 8), which is why the
//     base layer runs a 15s keep-alive;
//   - the pin value may be in either of two dialects (item
//     11); the base layer discriminates by encoding form
//     (see quicbase/pin.go).
//
// Credentials (auth string, obfs password) are never logged
// (spec section 0, red line 4). Test values in this
// package's tests are TEST-ONLY.
package hysteria2

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/quic-go/quic-go/http3"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/quicbase"
	"openproxy/core/selfdev/shadowsocks"
)

// AuthStatusOK is the only /auth success verdict: 233 HyOK
// (spec section 3.2). Any other status - including a
// perfectly ordinary 200 from a masquerade site or a reverse
// proxy - is an authentication failure.
const AuthStatusOK = 233

// ErrProtocol marks a structurally invalid peer message
// (bad TCPResponse, malformed UDPMessage, ...).
var ErrProtocol = errors.New("hysteria2: protocol violation")

// Config carries the Hysteria2 node parameters the engine
// consumes (spec section 3.4).
type Config struct {
	// Auth is the node's credential.auth, sent verbatim as
	// the Hysteria-Auth header (a userpass-shaped string is
	// one opaque auth string to the client).
	Auth string
	// ObfsType: "" (none) or "salamander". Any other value
	// is refused with KindUnsupported (gecko has no model
	// expression and is out of v1 scope, spec section 1.5).
	ObfsType string
	// ObfsPassword is required when ObfsType is set.
	ObfsPassword string
	// UDPEnabled mirrors the node model's udp switch: when
	// false, DialUDP refuses with KindUnsupported.
	UDPEnabled bool
	// ServerName / ALPN / AllowInsecure / PinSHA256 are the
	// node's TLS face (spec section 3.4). ALPN empty means
	// the protocol default ["h3"] (S0 item 4: the control
	// group offers h3 unconditionally for this protocol).
	ServerName    string
	ALPN          []string
	AllowInsecure bool
	PinSHA256     string
	// RootCAs overrides the system roots. Test-only wiring.
	RootCAs *x509.CertPool
}

// Client is a Hysteria2 client engine bound to one node's
// parameters. It is safe for concurrent use. Unlike the TCP-
// family engines it is stateful: all streams and datagrams
// of a node ride ONE QUIC connection (the protocol's own
// model), established lazily on first use, authenticated
// once, and re-established as a whole when it dies - sessions
// never migrate across connections (spec section 4.2: the
// session ID space is per-connection; silently reconnecting
// and reusing it would cross-talk).
type Client struct {
	cfg Config

	mu   sync.Mutex
	sess *session
}

// session is one established, authenticated QUIC connection.
type session struct {
	base   *quicbase.Conn
	h3     *http3.ClientConn
	udpOK  bool       // server's Hysteria-UDP answer
	ccRx   string     // server's Hysteria-CC-RX answer (recorded, never obeyed as a rate: non-Brutal, spec 3.2)
	router *udpRouter // datagram demultiplexer, started at establishment
}

// NewClient validates the node parameters and builds a
// Client. Error classification (spec section 4.4): empty
// auth or a salamander without password is
// KindInvalidConfig; an obfs type outside the v1 scope is
// KindUnsupported; a pin in neither dialect is
// KindInvalidConfig (via the base layer's parser).
func NewClient(cfg Config) (*Client, error) {
	if cfg.Auth == "" {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "hysteria2.NewClient",
			"hysteria2 auth is empty", nil)
	}
	switch cfg.ObfsType {
	case "":
	case "salamander":
		if cfg.ObfsPassword == "" {
			return nil, kernel.NewError(kernel.KindInvalidConfig, "hysteria2.NewClient",
				"hysteria2 salamander obfs requires an obfs password", nil)
		}
	default:
		return nil, kernel.NewError(kernel.KindUnsupported, "hysteria2.NewClient",
			"obfs type is out of scope for the self-developed engine: "+cfg.ObfsType, nil)
	}
	if cfg.PinSHA256 != "" {
		if _, err := quicbase.PinDialect(cfg.PinSHA256); err != nil {
			return nil, err
		}
	}
	return &Client{cfg: cfg}, nil
}

// baseConfig translates the engine config into the base
// layer's, injecting the Salamander wrap when obfs is on.
func (c *Client) baseConfig() quicbase.Config {
	alpn := c.cfg.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	bc := quicbase.Config{
		ServerName:    c.cfg.ServerName,
		ALPN:          alpn,
		AllowInsecure: c.cfg.AllowInsecure,
		PinSHA256:     c.cfg.PinSHA256,
		RootCAs:       c.cfg.RootCAs,
	}
	if c.cfg.ObfsType == "salamander" {
		pw := c.cfg.ObfsPassword
		bc.WrapPacketConn = func(pc net.PacketConn) net.PacketConn {
			return newSalamanderConn(pc, pw)
		}
	}
	return bc
}

// ensureSession returns the live authenticated session,
// establishing (and authenticating) a fresh connection when
// there is none or the old one has closed.
func (c *Client) ensureSession(ctx context.Context, serverAddr string) (*session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		if c.sess.base.Context().Err() == nil {
			return c.sess, nil
		}
		_ = c.sess.base.Close()
		c.sess = nil
	}
	base, err := quicbase.Dial(ctx, serverAddr, c.baseConfig())
	if err != nil {
		return nil, err
	}
	sess := &session{base: base, h3: (&http3.Transport{}).NewClientConn(base.QUIC()), router: newUDPRouter()}
	if err := c.authenticate(ctx, sess); err != nil {
		_ = base.Close()
		return nil, err
	}
	go sess.router.run(sess)
	c.sess = sess
	return sess, nil
}

// authenticate performs the HTTP/3 /auth exchange on a fresh
// connection (spec section 3.2). Success is exactly: status
// 233. The server's CC-RX answer is recorded but never turns
// this client into a fixed-rate sender (non-Brutal scope).
// buildAuthRequest assembles the /auth request (spec
// section 3.2 and S0 item 7): POST https://hysteria/auth,
// Hysteria-Auth verbatim, Hysteria-CC-RX always "0" (this
// client makes no receive-bandwidth claim in non-Brutal
// scope), Hysteria-Padding a random string the server
// ignores. A pure assembly so the vector set can pin the
// header set offline (category "auth").
func buildAuthRequest(ctx context.Context, auth string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Hysteria-Auth", auth)
	req.Header.Set("Hysteria-CC-RX", "0")
	req.Header.Set("Hysteria-Padding", randomPadding(128, 512))
	return req, nil
}

func (c *Client) authenticate(ctx context.Context, sess *session) error {
	req, err := buildAuthRequest(ctx, c.cfg.Auth)
	if err != nil {
		return kernel.NewError(kernel.KindInternal, "hysteria2.authenticate", "build /auth request", err)
	}
	resp, err := sess.h3.RoundTrip(req)
	if err != nil {
		return kernel.NewError(kernel.KindHandshakeFailed, "hysteria2.authenticate",
			"/auth round trip failed", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != AuthStatusOK {
		return kernel.NewError(kernel.KindHandshakeFailed, "hysteria2.authenticate",
			fmt.Sprintf("/auth answered status %d, want %d (HyOK)", resp.StatusCode, AuthStatusOK), nil)
	}
	sess.udpOK = strings.EqualFold(resp.Header.Get("Hysteria-Udp"), "true")
	sess.ccRx = resp.Header.Get("Hysteria-Cc-Rx")
	return nil
}

// AuthInfo reports the outcome of a successful /auth.
type AuthInfo struct {
	UDPEnabled bool   // server-side UDP relay support (Hysteria-UDP)
	ServerCCRx string // server's Hysteria-CC-RX answer, verbatim
}

// Authenticate dials and authenticates against the server,
// then closes the connection. It is the handshake face the
// composite adapter's probe uses (spec section 4.2: QUIC
// connected + /auth 233 is this protocol's own success
// verdict, no external identity predicate needed).
func (c *Client) Authenticate(ctx context.Context, serverAddr string) (*AuthInfo, error) {
	base, err := quicbase.Dial(ctx, serverAddr, c.baseConfig())
	if err != nil {
		return nil, err
	}
	defer base.Close()
	sess := &session{base: base, h3: (&http3.Transport{}).NewClientConn(base.QUIC())}
	if err := c.authenticate(ctx, sess); err != nil {
		return nil, err
	}
	return &AuthInfo{UDPEnabled: sess.udpOK, ServerCCRx: sess.ccRx}, nil
}

// ServerUDP reports whether the current session's server
// agreed to relay UDP, establishing the session if needed.
func (c *Client) ServerUDP(ctx context.Context, serverAddr string) (bool, error) {
	sess, err := c.ensureSession(ctx, serverAddr)
	if err != nil {
		return false, err
	}
	return sess.udpOK, nil
}

// Close drops the current connection, if any. Sessions on it
// fail as a whole (spec section 4.2); nothing is silently
// re-established underneath an in-flight stream.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil {
		err := c.sess.base.Close()
		c.sess = nil
		return err
	}
	return nil
}

// randomPadding returns a random alphanumeric string whose
// length is uniform in [minLen, maxLen). Padding content is
// semantically void (both sides must ignore it); only its
// presence and length domain are protocol-visible.
func randomPadding(minLen, maxLen int) string {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxLen-minLen)))
	length := minLen
	if err == nil {
		length += int(n.Int64())
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		return strings.Repeat("x", length)
	}
	for i, b := range raw {
		raw[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(raw)
}

// hostPort renders a target the way the protocol carries it:
// one "host:port" string (spec section 3.2).
func hostPort(t shadowsocks.Addr) string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}
